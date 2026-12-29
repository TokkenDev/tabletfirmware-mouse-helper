use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::thread;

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

use crate::{parse_hex_tag, state, MouseDevice, Sample, MAX_QUEUE};

const WM_HELPER_FOCUS: u32 = WM_APP + 1;
const WM_HELPER_UNFOCUS: u32 = WM_APP + 2;

struct WinState {
    qpc_freq: i64,
    qpc_start: i64,
    input_hwnd: AtomicUsize,
    prev_fg: AtomicUsize,
    fg_x: AtomicI32,
    fg_y: AtomicI32,
    fg_w: AtomicI32,
    fg_h: AtomicI32,
    target_h0: AtomicUsize,
    target_h1: AtomicUsize,
    target_any: AtomicBool,
}

static WIN: OnceLock<WinState> = OnceLock::new();

fn wstate() -> &'static WinState {
    WIN.get().expect("win")
}

pub fn init() {
    let mut freq = 0i64;
    let mut start = 0i64;
    unsafe {
        QueryPerformanceFrequency(&mut freq);
        QueryPerformanceCounter(&mut start);
    }
    if freq <= 0 {
        freq = 1;
    }
    let _ = WIN.set(WinState {
        qpc_freq: freq,
        qpc_start: start,
        input_hwnd: AtomicUsize::new(0),
        prev_fg: AtomicUsize::new(0),
        fg_x: AtomicI32::new(0),
        fg_y: AtomicI32::new(0),
        fg_w: AtomicI32::new(1920),
        fg_h: AtomicI32::new(1080),
        target_h0: AtomicUsize::new(0),
        target_h1: AtomicUsize::new(0),
        target_any: AtomicBool::new(false),
    });
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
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

pub fn enumerate_mice() -> Vec<MouseDevice> {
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
            let mut chars = 0u32;
            GetRawInputDeviceInfoW(item.hDevice as HANDLE, RIDI_DEVICENAME, null_mut(), &mut chars);
            let mut path_str = String::new();
            let mut hid_name = String::new();
            let mut vid = 0u16;
            let mut pid = 0u16;

            if chars > 0 && chars < 2048 {
                let mut buf = vec![0u16; chars as usize + 1];
                let res = GetRawInputDeviceInfoW(
                    item.hDevice as HANDLE,
                    RIDI_DEVICENAME,
                    buf.as_mut_ptr() as *mut c_void,
                    &mut chars,
                );
                if res != u32::MAX {
                    path_str = wide_to_string(&buf);
                    if path_str.to_ascii_uppercase().contains("RDP_") {
                        continue;
                    }
                    let (n, v, p) = query_hid_info(&buf);
                    hid_name = n;
                    vid = v;
                    pid = p;
                }
            }

            if vid == 0 {
                vid = parse_hex_tag(&path_str, "VID_");
            }
            if pid == 0 {
                pid = parse_hex_tag(&path_str, "PID_");
            }

            let name = if !hid_name.is_empty() {
                hid_name
            } else if vid != 0 || pid != 0 {
                format!("Mouse (VID:{:04X} PID:{:04X})", vid, pid)
            } else {
                "HID Mouse".to_string()
            };

            let handle_num = item.hDevice as usize;
            let id = if vid != 0 || pid != 0 {
                format!("vp:{:04x}:{:04x}", vid, pid)
            } else {
                format!("h:{:x}", handle_num)
            };
            map.insert(handle_num, id.clone());

            if let Some(&idx) = seen.get(&id) {
                if out[idx].name == "HID Mouse" && name != "HID Mouse" {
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
    let tid = state().target_id.lock().map(|t| t.clone()).unwrap_or_default();
    sync_target_handles(&tid);
    out
}

pub fn sync_target_handles(tid: &str) {
    let ws = wstate();
    if tid.is_empty() || tid == "0" {
        ws.target_any.store(true, Ordering::Relaxed);
        ws.target_h0.store(0, Ordering::Relaxed);
        ws.target_h1.store(0, Ordering::Relaxed);
        return;
    }
    let mut hs = [0usize; 2];
    let mut n = 0usize;
    if let Ok(m) = state().handle_map.lock() {
        for (&h, id) in m.iter() {
            if id == tid && n < 2 {
                hs[n] = h;
                n += 1;
            }
        }
    }
    ws.target_any.store(false, Ordering::Relaxed);
    ws.target_h0.store(hs[0], Ordering::Relaxed);
    ws.target_h1.store(hs[1], Ordering::Relaxed);
}

unsafe fn force_foreground(hwnd: HWND) {
    let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
    let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);

    let ws = wstate();
    let fg = GetForegroundWindow();
    let mut rx = vx;
    let mut ry = vy;
    let mut rw = vw;
    let mut rh = vh;
    if !fg.is_null() && fg != hwnd {
        ws.prev_fg.store(fg as usize, Ordering::Relaxed);
        let mut rect: RECT = zeroed();
        if GetWindowRect(fg, &mut rect) != 0 {
            rx = rect.left;
            ry = rect.top;
            rw = (rect.right - rect.left).max(1);
            rh = (rect.bottom - rect.top).max(1);
        }
    }
    ws.fg_x.store(rx, Ordering::Relaxed);
    ws.fg_y.store(ry, Ordering::Relaxed);
    ws.fg_w.store(rw, Ordering::Relaxed);
    ws.fg_h.store(rh, Ordering::Relaxed);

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
    let prev = wstate().prev_fg.swap(0, Ordering::Relaxed) as HWND;
    if !prev.is_null() && prev != hwnd {
        SetForegroundWindow(prev);
    }
}

pub fn post_focus(active: bool) {
    let h = wstate().input_hwnd.load(Ordering::Relaxed) as HWND;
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
            let ws = wstate();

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
                                let matched = if ws.target_any.load(Ordering::Relaxed) {
                                    true
                                } else {
                                    let h0 = ws.target_h0.load(Ordering::Relaxed);
                                    let h1 = ws.target_h1.load(Ordering::Relaxed);
                                    h == h0 || (h1 != 0 && h == h1)
                                };
                                if matched {
                                    let t_us = (((now - ws.qpc_start) as i128 * 1_000_000)
                                        / ws.qpc_freq as i128)
                                        as u64;
                                    let mut pt: POINT = zeroed();
                                    GetCursorPos(&mut pt);
                                    let fx = ws.fg_x.load(Ordering::Relaxed);
                                    let fy = ws.fg_y.load(Ordering::Relaxed);
                                    let fw = ws.fg_w.load(Ordering::Relaxed).max(1);
                                    let fh = ws.fg_h.load(Ordering::Relaxed).max(1);
                                    let x = (((pt.x - fx) as i64 * 10000) / fw as i64)
                                        .clamp(0, 10000) as i32;
                                    let y = (((pt.y - fy) as i64 * 10000) / fh as i64)
                                        .clamp(0, 10000) as i32;
                                    if let Ok(mut q) = st.queue.lock() {
                                        if q.len() < MAX_QUEUE {
                                            q.push(Sample { t_us, x, y, dx, dy });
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

pub fn spawn_input_thread() {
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
        wstate().input_hwnd.store(hwnd as usize, Ordering::Relaxed);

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
