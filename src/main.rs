use std::ffi::c_void;
use std::io::ErrorKind;
use std::mem::{size_of, zeroed};
use std::net::{TcpListener, TcpStream};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tungstenite::{accept_hdr, Error as WsError, Message};
use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    HidD_GetAttributes, HidD_GetManufacturerString, HidD_GetProductString, HIDD_ATTRIBUTES,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, WPARAM,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_TIME_CRITICAL,
};
use windows_sys::Win32::UI::Input::{
    GetRawInputData, GetRawInputDeviceInfoW, GetRawInputDeviceList, RegisterRawInputDevices,
    HRAWINPUT, RAWINPUT, RAWINPUTDEVICE, RAWINPUTDEVICELIST, RAWINPUTHEADER, RIDEV_DEVNOTIFY,
    RIDEV_INPUTSINK, RIDI_DEVICENAME, RID_INPUT, RIM_TYPEMOUSE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW, HWND_MESSAGE,
    MSG, WM_INPUT, WM_INPUT_DEVICE_CHANGE, WNDCLASSW,
};

const BIND_ADDR: &str = "127.0.0.1:47291";
const MAX_QUEUE: usize = 65536;

struct MouseDevice {
    id: String,
    name: String,
    vid: u16,
    pid: u16,
}

struct Sample {
    t_us: u64,
    dx: i32,
    dy: i32,
}

struct SharedState {
    qpc_freq: i64,
    qpc_start: i64,
    streaming: AtomicBool,
    target_handle: AtomicUsize,
    last_active_handle: AtomicUsize,
    device_ver: AtomicU64,
    client_gen: AtomicU64,
    queue: Mutex<Vec<Sample>>,
}

static STATE: OnceLock<SharedState> = OnceLock::new();

fn state() -> &'static SharedState {
    STATE.get().expect("state")
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

fn parse_hex_tag(s: &str, tag: &str) -> u16 {
    let upper = s.to_ascii_uppercase();
    if let Some(pos) = upper.find(tag) {
        let start = pos + tag.len();
        if start + 4 <= upper.len() {
            if let Ok(val) = u16::from_str_radix(&upper[start..start + 4], 16) {
                return val;
            }
        }
    }
    0
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

fn query_hid_info(path_wide: &[u16]) -> (String, u16, u16) {
    let mut name = String::new();
    let mut vid = 0u16;
    let mut pid = 0u16;

    unsafe {
        let handle = CreateFileW(
            path_wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            let mut attrs = HIDD_ATTRIBUTES {
                Size: size_of::<HIDD_ATTRIBUTES>() as u32,
                VendorID: 0,
                ProductID: 0,
                VersionNumber: 0,
            };
            if HidD_GetAttributes(handle, &mut attrs) != 0 {
                vid = attrs.VendorID;
                pid = attrs.ProductID;
            }

            let mut prod = [0u16; 128];
            if HidD_GetProductString(
                handle,
                prod.as_mut_ptr() as *mut c_void,
                (prod.len() * 2) as u32,
            ) != 0
            {
                name = wide_to_string(&prod);
            }

            if name.is_empty() {
                let mut mfg = [0u16; 128];
                if HidD_GetManufacturerString(
                    handle,
                    mfg.as_mut_ptr() as *mut c_void,
                    (mfg.len() * 2) as u32,
                ) != 0
                {
                    name = wide_to_string(&mfg);
                }
            }

            CloseHandle(handle);
        }
    }

    (name, vid, pid)
}

fn enumerate_mice() -> Vec<MouseDevice> {
    let mut out = Vec::new();
    let mut count = 0u32;
    let item_size = size_of::<RAWINPUTDEVICELIST>() as u32;

    unsafe {
        if GetRawInputDeviceList(null_mut(), &mut count, item_size) == u32::MAX || count == 0 {
            return out;
        }
        let mut list = vec![zeroed::<RAWINPUTDEVICELIST>(); count as usize];
        let got = GetRawInputDeviceList(list.as_mut_ptr(), &mut count, item_size);
        if got == u32::MAX {
            return out;
        }

        for item in list.iter().take(got as usize) {
            if item.dwType != RIM_TYPEMOUSE {
                continue;
            }
            let hdev: HANDLE = item.hDevice;
            if hdev.is_null() {
                continue;
            }

            let mut chars = 0u32;
            GetRawInputDeviceInfoW(hdev, RIDI_DEVICENAME, null_mut(), &mut chars);
            if chars == 0 || chars > 2048 {
                continue;
            }
            let mut path_wide = vec![0u16; chars as usize + 1];
            let res = GetRawInputDeviceInfoW(
                hdev,
                RIDI_DEVICENAME,
                path_wide.as_mut_ptr() as *mut c_void,
                &mut chars,
            );
            if res == u32::MAX {
                continue;
            }
            let path = wide_to_string(&path_wide);
            if path.to_ascii_uppercase().contains("RDP_MOU") {
                continue;
            }

            let (mut name, mut vid, mut pid) = query_hid_info(&path_wide);
            if vid == 0 {
                vid = parse_hex_tag(&path, "VID_");
            }
            if pid == 0 {
                pid = parse_hex_tag(&path, "PID_");
            }
            if name.is_empty() {
                if vid != 0 || pid != 0 {
                    name = format!("HID Mouse {:04X}:{:04X}", vid, pid);
                } else {
                    name = "HID Mouse".to_string();
                }
            }

            out.push(MouseDevice {
                id: format!("{:x}", hdev as usize),
                name,
                vid,
                pid,
            });
        }
    }

    out
}

fn devices_json(list: &[MouseDevice]) -> String {
    let mut s = String::from("{\"type\":\"devices\",\"devices\":[");
    for (i, d) in list.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str("{\"id\":\"");
        s.push_str(&d.id);
        s.push_str("\",\"name\":\"");
        s.push_str(&escape_json(&d.name));
        s.push_str("\",\"vid\":");
        s.push_str(&d.vid.to_string());
        s.push_str(",\"pid\":");
        s.push_str(&d.pid.to_string());
        s.push('}');
    }
    s.push_str("]}");
    s
}

fn batch_json(samples: &[Sample]) -> String {
    let mut s = String::with_capacity(24 + samples.len() * 20);
    s.push_str("{\"type\":\"batch\",\"s\":[");
    for (i, p) in samples.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&p.t_us.to_string());
        s.push(',');
        s.push_str(&p.dx.to_string());
        s.push(',');
        s.push_str(&p.dy.to_string());
    }
    s.push_str("]}");
    s
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_INPUT => {
            let mut now = 0i64;
            QueryPerformanceCounter(&mut now);
            let st = state();

            let mut size = 0u32;
            let hdr_size = size_of::<RAWINPUTHEADER>() as u32;
            GetRawInputData(
                lparam as HRAWINPUT,
                RID_INPUT,
                null_mut(),
                &mut size,
                hdr_size,
            );
            if size as usize >= size_of::<RAWINPUTHEADER>() && size <= 512 {
                let mut raw_buf = [0u64; 64];
                let got = GetRawInputData(
                    lparam as HRAWINPUT,
                    RID_INPUT,
                    raw_buf.as_mut_ptr() as *mut c_void,
                    &mut size,
                    hdr_size,
                );
                if got != u32::MAX && got as usize >= size_of::<RAWINPUTHEADER>() {
                    let raw = &*(raw_buf.as_ptr() as *const RAWINPUT);
                    if raw.header.dwType == RIM_TYPEMOUSE {
                        let mouse = raw.data.mouse;
                        let dx = mouse.lLastX;
                        let dy = mouse.lLastY;
                        let is_rel = (mouse.usFlags & 1) == 0;
                        if is_rel && (dx != 0 || dy != 0) {
                            let h = raw.header.hDevice as usize;
                            st.last_active_handle.store(h, Ordering::Relaxed);
                            if st.streaming.load(Ordering::Relaxed) {
                                let target = st.target_handle.load(Ordering::Relaxed);
                                if target == 0 || target == h {
                                    let t_us = (((now - st.qpc_start) as i128 * 1_000_000)
                                        / st.qpc_freq as i128)
                                        as u64;
                                    if let Ok(mut q) = st.queue.lock() {
                                        if q.len() < MAX_QUEUE {
                                            q.push(Sample { t_us, dx, dy });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            0
        }
        WM_INPUT_DEVICE_CHANGE => {
            state().device_ver.fetch_add(1, Ordering::Relaxed);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn spawn_input_thread() {
    thread::spawn(|| unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);

        let hinst = GetModuleHandleW(null());
        let class_name: Vec<u16> = "TfwMouseHelper\0".encode_utf16().collect();

        let mut wc: WNDCLASSW = zeroed();
        wc.lpfnWndProc = Some(wnd_proc);
        wc.hInstance = hinst;
        wc.lpszClassName = class_name.as_ptr();
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            return;
        }

        let rid = RAWINPUTDEVICE {
            usUsagePage: 0x01,
            usUsage: 0x02,
            dwFlags: RIDEV_INPUTSINK | RIDEV_DEVNOTIFY,
            hwndTarget: hwnd,
        };
        RegisterRawInputDevices(&rid, 1, size_of::<RAWINPUTDEVICE>() as u32);

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            DispatchMessageW(&msg);
        }
    });
}

fn origin_allowed(origin: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    o == "https://tabletfirmware.com"
        || o == "https://www.tabletfirmware.com"
        || o.starts_with("http://localhost:")
        || o == "http://localhost"
        || o.starts_with("http://127.0.0.1:")
        || o == "http://127.0.0.1"
}

fn handle_client(stream: TcpStream, my_gen: u64) {
    let _ = stream.set_nodelay(true);
    let ws = accept_hdr(stream, |req: &Request, res: Response| -> Result<Response, ErrorResponse> {
        if let Some(val) = req.headers().get("origin") {
            if let Ok(s) = val.to_str() {
                if !origin_allowed(s) {
                    let resp = tungstenite::http::Response::builder()
                        .status(403)
                        .body(None)
                        .unwrap();
                    return Err(resp);
                }
            }
        }
        Ok(res)
    });

    let mut ws = match ws {
        Ok(w) => w,
        Err(_) => return,
    };

    let _ = ws.get_ref().set_read_timeout(Some(Duration::from_millis(8)));
    let st = state();

    let mut seen_ver = st.device_ver.load(Ordering::Relaxed);
    let init_list = enumerate_mice();
    if ws.send(Message::Text(devices_json(&init_list).into())).is_err() {
        return;
    }

    let mut last_active = 0usize;
    let mut last_active_sent: Option<Instant> = None;
    let mut local_buf: Vec<Sample> = Vec::with_capacity(256);

    loop {
        if st.client_gen.load(Ordering::Relaxed) != my_gen {
            let _ = ws.close(None);
            break;
        }
        match ws.read() {
            Ok(Message::Text(txt)) => {
                let cmd = txt.trim();
                if cmd == "list" {
                    let list = enumerate_mice();
                    if ws.send(Message::Text(devices_json(&list).into())).is_err() {
                        break;
                    }
                } else if let Some(rest) = cmd.strip_prefix("start:") {
                    let h = usize::from_str_radix(rest.trim(), 16).unwrap_or(0);
                    if let Ok(mut q) = st.queue.lock() {
                        q.clear();
                    }
                    st.target_handle.store(h, Ordering::Relaxed);
                    st.streaming.store(true, Ordering::Relaxed);
                } else if cmd == "stop" {
                    st.streaming.store(false, Ordering::Relaxed);
                    if let Ok(mut q) = st.queue.lock() {
                        q.clear();
                    }
                }
            }
            Ok(Message::Ping(p)) => {
                if ws.send(Message::Pong(p)).is_err() {
                    break;
                }
            }
            Ok(Message::Close(_)) => break,
            Ok(_) => {}
            Err(WsError::Io(ref e))
                if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {}
            Err(_) => break,
        }

        let cur_ver = st.device_ver.load(Ordering::Relaxed);
        if cur_ver != seen_ver {
            seen_ver = cur_ver;
            let list = enumerate_mice();
            if ws.send(Message::Text(devices_json(&list).into())).is_err() {
                break;
            }
        }

        if st.streaming.load(Ordering::Relaxed) {
            local_buf.clear();
            if let Ok(mut q) = st.queue.lock() {
                if !q.is_empty() {
                    std::mem::swap(&mut *q, &mut local_buf);
                }
            }
            if !local_buf.is_empty() {
                if ws.send(Message::Text(batch_json(&local_buf).into())).is_err() {
                    break;
                }
            }
        } else {
            let act = st.last_active_handle.load(Ordering::Relaxed);
            let ready = last_active_sent
                .map(|t| t.elapsed() >= Duration::from_millis(200))
                .unwrap_or(true);
            if act != 0 && act != last_active && ready {
                last_active = act;
                last_active_sent = Some(Instant::now());
                let msg = format!("{{\"type\":\"active\",\"id\":\"{:x}\"}}", act);
                if ws.send(Message::Text(msg.into())).is_err() {
                    break;
                }
            }
        }
    }

    if st.client_gen.load(Ordering::Relaxed) == my_gen {
        st.streaming.store(false, Ordering::Relaxed);
        if let Ok(mut q) = st.queue.lock() {
            q.clear();
        }
    }
}

fn main() {
    let mut freq = 0i64;
    let mut start = 0i64;
    unsafe {
        QueryPerformanceFrequency(&mut freq);
        QueryPerformanceCounter(&mut start);
    }
    if freq <= 0 {
        freq = 1;
    }

    let _ = STATE.set(SharedState {
        qpc_freq: freq,
        qpc_start: start,
        streaming: AtomicBool::new(false),
        target_handle: AtomicUsize::new(0),
        last_active_handle: AtomicUsize::new(0),
        device_ver: AtomicU64::new(0),
        client_gen: AtomicU64::new(0),
        queue: Mutex::new(Vec::with_capacity(512)),
    });

    let listener = match TcpListener::bind(BIND_ADDR) {
        Ok(l) => l,
        Err(_) => {
            println!("Helper already running on {}", BIND_ADDR);
            thread::sleep(Duration::from_secs(3));
            return;
        }
    };

    spawn_input_thread();
    println!("Helper Ready");

    for conn in listener.incoming() {
        if let Ok(stream) = conn {
            let conn_id = state().client_gen.fetch_add(1, Ordering::Relaxed) + 1;
            thread::spawn(move || handle_client(stream, conn_id));
        }
    }
}
