use std::collections::HashMap;
use std::ffi::c_void;
use std::io::ErrorKind;
use std::mem::{size_of, zeroed};
use std::net::{TcpListener, TcpStream};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tungstenite::{accept_hdr, Error as WsError, Message};
use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    HidD_GetAttributes, HidD_GetManufacturerString, HidD_GetProductString, HIDD_ATTRIBUTES,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::Threading::{
    AttachThreadInput, GetCurrentThread, GetCurrentThreadId, SetThreadPriority,
    THREAD_PRIORITY_TIME_CRITICAL,
};
use windows_sys::Win32::UI::Input::{
    GetRawInputData, GetRawInputDeviceInfoW, GetRawInputDeviceList, RegisterRawInputDevices,
    HRAWINPUT, RAWINPUT, RAWINPUTDEVICE, RAWINPUTDEVICELIST, RAWINPUTHEADER, RIDEV_DEVNOTIFY,
    RIDEV_INPUTSINK, RIDI_DEVICENAME, RID_INPUT, RIM_TYPEMOUSE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, CreateWindowExW, DefWindowProcW, DispatchMessageW, GetCursorPos,
    GetForegroundWindow, GetMessageW, GetSystemMetrics, GetWindowRect, GetWindowThreadProcessId,
    LoadCursorW, PostMessageW, RegisterClassW, SetForegroundWindow, SetLayeredWindowAttributes,
    SetWindowPos, ShowWindow, HWND_TOPMOST, IDC_CROSS, LWA_ALPHA, MSG, SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_SHOWWINDOW, SW_HIDE, SW_SHOW,
    WM_APP, WM_CONTEXTMENU, WM_INPUT, WM_INPUT_DEVICE_CHANGE, WM_KEYDOWN, WM_LBUTTONDOWN,
    WM_MBUTTONDOWN, WM_RBUTTONDOWN, WM_XBUTTONDOWN, WNDCLASSW, WS_EX_LAYERED, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP,
};

const BIND_ADDR: &str = "127.0.0.1:47291";
const MAX_QUEUE: usize = 131072;
const WM_HELPER_FOCUS: u32 = WM_APP + 1;
const WM_HELPER_UNFOCUS: u32 = WM_APP + 2;

struct MouseDevice {
    id: String,
    name: String,
    vid: u16,
    pid: u16,
}

struct Sample {
    t_us: u64,
    x: i32,
    y: i32,
}

struct SharedState {
    qpc_freq: i64,
    qpc_start: i64,
    streaming: AtomicBool,
    input_hwnd: AtomicUsize,
    prev_fg: AtomicUsize,
    fg_x: AtomicI32,
    fg_y: AtomicI32,
    fg_w: AtomicI32,
    fg_h: AtomicI32,
    last_active_handle: AtomicUsize,
    target_h0: AtomicUsize,
    target_h1: AtomicUsize,
    target_any: AtomicBool,
    device_ver: AtomicU64,
    next_client_id: AtomicU64,
    stream_owner: AtomicU64,
    esc_pressed: AtomicBool,
    target_id: Mutex<String>,
    handle_map: Mutex<HashMap<usize, String>>,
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
    let mut out: Vec<MouseDevice> = Vec::new();
    let mut map: HashMap<usize, String> = HashMap::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut count = 0u32;
    let item_size = size_of::<RAWINPUTDEVICELIST>() as u32;

    unsafe {
        if GetRawInputDeviceList(null_mut(), &mut count, item_size) == u32::MAX || count == 0 {
            if let Ok(mut hm) = state().handle_map.lock() {
                *hm = map;
            }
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

            let id = if vid != 0 || pid != 0 {
                format!("vp:{:04x}:{:04x}", vid, pid)
            } else {
                format!("h:{:x}", hdev as usize)
            };

            map.insert(hdev as usize, id.clone());

            if let Some(&idx) = seen.get(&id) {
                if out[idx].name.starts_with("HID Mouse") && !name.starts_with("HID Mouse") {
                    out[idx].name = name;
                }
            } else {
                seen.insert(id.clone(), out.len());
                out.push(MouseDevice { id, name, vid, pid });
            }
        }
    }

    if let Ok(mut hm) = state().handle_map.lock() {
        *hm = map;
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
        s.push_str(&escape_json(&d.id));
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
        s.push_str(&p.x.to_string());
        s.push(',');
        s.push_str(&p.y.to_string());
    }
    s.push_str("]}");
    s
}

unsafe fn force_foreground(hwnd: HWND) {
    let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
    let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);

    let fg = GetForegroundWindow();
    let mut rx = vx;
    let mut ry = vy;
    let mut rw = vw;
    let mut rh = vh;
    if !fg.is_null() && fg != hwnd {
        state().prev_fg.store(fg as usize, Ordering::Relaxed);
        let mut rect: RECT = zeroed();
        if GetWindowRect(fg, &mut rect) != 0 {
            rx = rect.left;
            ry = rect.top;
            rw = (rect.right - rect.left).max(1);
            rh = (rect.bottom - rect.top).max(1);
        }
    }
    state().fg_x.store(rx, Ordering::Relaxed);
    state().fg_y.store(ry, Ordering::Relaxed);
    state().fg_w.store(rw, Ordering::Relaxed);
    state().fg_h.store(rh, Ordering::Relaxed);
    let cur_tid = GetCurrentThreadId();
    let fg_tid = if !fg.is_null() && fg != hwnd {
        GetWindowThreadProcessId(fg, null_mut())
    } else {
        0
    };
    if fg_tid != 0 && fg_tid != cur_tid {
        AttachThreadInput(fg_tid, cur_tid, 1);
    }
    SetWindowPos(hwnd, HWND_TOPMOST, vx, vy, vw, vh, SWP_SHOWWINDOW);
    ShowWindow(hwnd, SW_SHOW);
    BringWindowToTop(hwnd);
    SetForegroundWindow(hwnd);
    if fg_tid != 0 && fg_tid != cur_tid {
        AttachThreadInput(fg_tid, cur_tid, 0);
    }
}

unsafe fn restore_foreground(hwnd: HWND) {
    ShowWindow(hwnd, SW_HIDE);
    let prev = state().prev_fg.swap(0, Ordering::Relaxed) as HWND;
    if !prev.is_null() && prev != hwnd {
        SetForegroundWindow(prev);
    }
}

fn post_focus(active: bool) {
    let h = state().input_hwnd.load(Ordering::Relaxed) as HWND;
    if !h.is_null() {
        unsafe {
            PostMessageW(h, if active { WM_HELPER_FOCUS } else { WM_HELPER_UNFOCUS }, 0, 0);
        }
    }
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
                                let matched = if st.target_any.load(Ordering::Relaxed) {
                                    true
                                } else {
                                    let h0 = st.target_h0.load(Ordering::Relaxed);
                                    let h1 = st.target_h1.load(Ordering::Relaxed);
                                    h == h0 || (h1 != 0 && h == h1)
                                };
                                if matched {
                                    let t_us = (((now - st.qpc_start) as i128 * 1_000_000)
                                        / st.qpc_freq as i128)
                                        as u64;
                                    let mut pt: POINT = zeroed();
                                    GetCursorPos(&mut pt);
                                    let fx = st.fg_x.load(Ordering::Relaxed);
                                    let fy = st.fg_y.load(Ordering::Relaxed);
                                    let fw = st.fg_w.load(Ordering::Relaxed).max(1);
                                    let fh = st.fg_h.load(Ordering::Relaxed).max(1);
                                    let x = (((pt.x - fx) as i64 * 10000) / fw as i64)
                                        .clamp(0, 10000) as i32;
                                    let y = (((pt.y - fy) as i64 * 10000) / fh as i64)
                                        .clamp(0, 10000) as i32;
                                    if let Ok(mut q) = st.queue.lock() {
                                        if q.len() < MAX_QUEUE {
                                            q.push(Sample { t_us, x, y });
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
        WM_HELPER_FOCUS => {
            force_foreground(hwnd);
            0
        }
        WM_HELPER_UNFOCUS => {
            restore_foreground(hwnd);
            0
        }
        WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN | WM_XBUTTONDOWN | WM_CONTEXTMENU => 0,
        WM_KEYDOWN => {
            if wparam == 0x1B && state().streaming.load(Ordering::Relaxed) {
                state().esc_pressed.store(true, Ordering::Relaxed);
                restore_foreground(hwnd);
            }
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
        wc.hCursor = LoadCursorW(null_mut(), IDC_CROSS);
        wc.lpszClassName = class_name.as_ptr();
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
            class_name.as_ptr(),
            class_name.as_ptr(),
            WS_POPUP,
            0,
            0,
            1,
            1,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            return;
        }
        SetLayeredWindowAttributes(hwnd, 0, 1, LWA_ALPHA);
        state().input_hwnd.store(hwnd as usize, Ordering::Relaxed);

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

fn sync_target_handles(tid: &str) {
    let st = state();
    if tid.is_empty() || tid == "0" {
        st.target_any.store(true, Ordering::Relaxed);
        st.target_h0.store(0, Ordering::Relaxed);
        st.target_h1.store(0, Ordering::Relaxed);
        return;
    }
    let mut hs = [0usize; 2];
    let mut n = 0usize;
    if let Ok(m) = st.handle_map.lock() {
        for (&h, id) in m.iter() {
            if id == tid && n < 2 {
                hs[n] = h;
                n += 1;
            }
        }
    }
    st.target_any.store(false, Ordering::Relaxed);
    st.target_h0.store(hs[0], Ordering::Relaxed);
    st.target_h1.store(hs[1], Ordering::Relaxed);
}

fn ws_send_text(ws: &mut tungstenite::WebSocket<TcpStream>, text: String) -> bool {
    let mut msg = Message::Text(text.into());
    for _ in 0..40 {
        match ws.send(msg) {
            Ok(()) => return true,
            Err(WsError::WriteBufferFull(unsent)) => {
                msg = unsent;
                let _ = ws.flush();
                thread::sleep(Duration::from_millis(1));
            }
            Err(WsError::Io(ref e)) if e.kind() == ErrorKind::WouldBlock => {
                for _ in 0..40 {
                    thread::sleep(Duration::from_millis(1));
                    match ws.flush() {
                        Ok(()) => return true,
                        Err(WsError::Io(ref e2)) if e2.kind() == ErrorKind::WouldBlock => continue,
                        Err(_) => return false,
                    }
                }
                return false;
            }
            Err(_) => return false,
        }
    }
    false
}

fn handle_client(stream: TcpStream, client_id: u64) {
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

    let _ = ws.get_ref().set_nonblocking(true);
    let st = state();

    let mut seen_ver = st.device_ver.load(Ordering::Relaxed);
    let init_list = enumerate_mice();
    if !ws_send_text(&mut ws, devices_json(&init_list)) {
        return;
    }

    let mut last_active_id = String::new();
    let mut last_active_sent: Option<Instant> = None;
    let mut local_buf: Vec<Sample> = Vec::with_capacity(512);

    loop {
        let mut closed = false;
        loop {
            match ws.read() {
                Ok(Message::Text(txt)) => {
                    let cmd = txt.trim();
                    if cmd == "list" {
                        let list = enumerate_mice();
                        if !ws_send_text(&mut ws, devices_json(&list)) {
                            closed = true;
                            break;
                        }
                    } else if let Some(rest) = cmd.strip_prefix("start:") {
                        let tid = rest.trim().to_string();
                        if let Ok(mut t) = st.target_id.lock() {
                            *t = tid.clone();
                        }
                        sync_target_handles(&tid);
                        if let Ok(mut q) = st.queue.lock() {
                            q.clear();
                        }
                        st.esc_pressed.store(false, Ordering::Relaxed);
                        st.stream_owner.store(client_id, Ordering::Relaxed);
                        st.streaming.store(true, Ordering::Relaxed);
                        post_focus(true);
                    } else if cmd == "stop" {
                        if st
                            .stream_owner
                            .compare_exchange(client_id, 0, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                        {
                            st.streaming.store(false, Ordering::Relaxed);
                            post_focus(false);
                            if let Ok(mut q) = st.queue.lock() {
                                q.clear();
                            }
                        }
                    }
                }
                Ok(Message::Ping(p)) => {
                    let _ = ws.send(Message::Pong(p));
                }
                Ok(Message::Close(_)) => {
                    closed = true;
                    break;
                }
                Ok(_) => {}
                Err(WsError::Io(ref e)) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => {
                    closed = true;
                    break;
                }
            }
        }
        if closed {
            break;
        }

        let cur_ver = st.device_ver.load(Ordering::Relaxed);
        if cur_ver != seen_ver {
            seen_ver = cur_ver;
            let list = enumerate_mice();
            if st.stream_owner.load(Ordering::Relaxed) == client_id {
                if let Ok(t) = st.target_id.lock() {
                    sync_target_handles(&t);
                }
            }
            if !ws_send_text(&mut ws, devices_json(&list)) {
                break;
            }
        }

        if st.streaming.load(Ordering::Relaxed) && st.stream_owner.load(Ordering::Relaxed) == client_id {
            if st.esc_pressed.swap(false, Ordering::Relaxed) {
                st.streaming.store(false, Ordering::Relaxed);
                st.stream_owner.store(0, Ordering::Relaxed);
                if !ws_send_text(&mut ws, "{\"type\":\"finish\"}".to_string()) {
                    break;
                }
                continue;
            }
            local_buf.clear();
            if let Ok(mut q) = st.queue.lock() {
                if !q.is_empty() {
                    std::mem::swap(&mut *q, &mut local_buf);
                }
            }
            if !local_buf.is_empty() {
                if !ws_send_text(&mut ws, batch_json(&local_buf)) {
                    break;
                }
            }
        } else if !st.streaming.load(Ordering::Relaxed) {
            let act = st.last_active_handle.load(Ordering::Relaxed);
            let ready = last_active_sent
                .map(|t| t.elapsed() >= Duration::from_millis(200))
                .unwrap_or(true);
            if act != 0 && ready {
                let id_opt = st.handle_map.lock().ok().and_then(|m| m.get(&act).cloned());
                if let Some(id) = id_opt {
                    if id != last_active_id {
                        last_active_id = id.clone();
                        last_active_sent = Some(Instant::now());
                        let msg = format!("{{\"type\":\"active\",\"id\":\"{}\"}}", escape_json(&id));
                        if !ws_send_text(&mut ws, msg) {
                            break;
                        }
                    }
                }
            }
        }

        thread::sleep(Duration::from_millis(4));
    }

    if st
        .stream_owner
        .compare_exchange(client_id, 0, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        st.streaming.store(false, Ordering::Relaxed);
        post_focus(false);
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
        input_hwnd: AtomicUsize::new(0),
        prev_fg: AtomicUsize::new(0),
        fg_x: AtomicI32::new(0),
        fg_y: AtomicI32::new(0),
        fg_w: AtomicI32::new(1920),
        fg_h: AtomicI32::new(1080),
        last_active_handle: AtomicUsize::new(0),
        target_h0: AtomicUsize::new(0),
        target_h1: AtomicUsize::new(0),
        target_any: AtomicBool::new(false),
        device_ver: AtomicU64::new(0),
        next_client_id: AtomicU64::new(0),
        stream_owner: AtomicU64::new(0),
        esc_pressed: AtomicBool::new(false),
        target_id: Mutex::new(String::new()),
        handle_map: Mutex::new(HashMap::new()),
        queue: Mutex::new(Vec::with_capacity(1024)),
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
            let conn_id = state().next_client_id.fetch_add(1, Ordering::Relaxed) + 1;
            thread::spawn(move || handle_client(stream, conn_id));
        }
    }
}
