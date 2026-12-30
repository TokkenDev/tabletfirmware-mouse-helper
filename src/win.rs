use std::collections::HashMap;
use std::ffi::c_void;
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    HidD_GetAttributes, HidD_GetManufacturerString, HidD_GetProductString, HIDD_ATTRIBUTES,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Media::{timeBeginPeriod, timeEndPeriod};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    FillConsoleOutputAttribute, FillConsoleOutputCharacterW, GetConsoleScreenBufferInfo,
    GetStdHandle, ReadConsoleInputW, SetConsoleCursorPosition, CONSOLE_SCREEN_BUFFER_INFO, COORD,
    INPUT_RECORD, KEY_EVENT, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::Threading::{
    AttachThreadInput, GetCurrentProcess, GetCurrentThread, GetCurrentThreadId, OpenProcessToken,
    SetThreadPriority, THREAD_PRIORITY_TIME_CRITICAL,
};
use windows_sys::Win32::UI::Input::{
    GetRawInputData, GetRawInputDeviceInfoW, GetRawInputDeviceList, RegisterRawInputDevices,
    HRAWINPUT, RAWINPUT, RAWINPUTDEVICE, RAWINPUTDEVICELIST, RAWINPUTHEADER, RIDEV_DEVNOTIFY,
    RIDEV_INPUTSINK, RIDI_DEVICENAME, RID_INPUT, RIM_TYPEMOUSE,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, ClipCursor, CreateWindowExW, DefWindowProcW, DispatchMessageW, GetCursorPos,
    GetForegroundWindow, GetMessageW, GetSystemMetrics, GetWindowRect, GetWindowThreadProcessId,
    LoadCursorW, RegisterClassW, SendMessageW, SetCursor, SetForegroundWindow,
    SetLayeredWindowAttributes, SetWindowPos, ShowWindow, HWND_TOPMOST, IDC_CROSS, LWA_ALPHA, MSG,
    SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_SHOWWINDOW,
    SW_HIDE, SW_SHOW, SW_SHOWNORMAL, WM_ACTIVATE, WM_APP, WM_CONTEXTMENU, WM_INPUT,
    WM_INPUT_DEVICE_CHANGE, WM_KEYDOWN, WM_LBUTTONDOWN, WM_MBUTTONDOWN, WM_MOUSEMOVE,
    WM_NCHITTEST, WM_RBUTTONDOWN, WM_SETCURSOR, WM_XBUTTONDOWN, WNDCLASSW, WS_EX_LAYERED,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};

extern "C" {
    fn power_begin();
    fn power_end();
    fn etw_start(mouse: *mut c_void) -> i32;
    fn etw_stop();
    fn etw_pair_simple(
        user_t: *const i64,
        n: usize,
        out_t: *mut i64,
        qpf: i64,
        out_matched: *mut usize,
        out_irq: *mut usize,
        out_cmp: *mut usize,
        out_nk: *mut usize,
    ) -> i32;
}

use crate::{parse_hex_tag, state, MouseDevice, Sample};

const WM_HELPER_FOCUS: u32 = WM_APP + 1;
const WM_HELPER_UNFOCUS: u32 = WM_APP + 2;

struct WinState {
    qpc_freq: i64,
    qpc_start: i64,
    guard_hwnd: AtomicUsize,
    raw_ready: AtomicBool,
    prev_fg: AtomicUsize,
    fg_x: AtomicI32,
    fg_y: AtomicI32,
    fg_w: AtomicI32,
    fg_h: AtomicI32,
    target_h: [AtomicUsize; 4],
    target_any: AtomicBool,
    etw_handle: AtomicUsize,
    captured: AtomicBool,
    timer_active: AtomicBool,
    etw_active: AtomicBool,
}

static WIN: OnceLock<WinState> = OnceLock::new();

fn wstate() -> &'static WinState {
    WIN.get().expect("win")
}

fn wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = zeroed();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut TOKEN_ELEVATION as *mut c_void,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

fn relaunch_elevated() -> bool {
    unsafe {
        let mut exe = [0u16; 1024];
        let len = GetModuleFileNameW(null_mut(), exe.as_mut_ptr(), exe.len() as u32);
        if len == 0 || len as usize >= exe.len() {
            return false;
        }
        let verb = wide_str("runas");
        let params = wide_str("--kernel");
        let res = ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            params.as_ptr(),
            null(),
            SW_SHOWNORMAL,
        );
        (res as isize) > 32
    }
}

pub fn init(want_kernel: bool) {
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
        guard_hwnd: AtomicUsize::new(0),
        raw_ready: AtomicBool::new(false),
        prev_fg: AtomicUsize::new(0),
        fg_x: AtomicI32::new(0),
        fg_y: AtomicI32::new(0),
        fg_w: AtomicI32::new(1920),
        fg_h: AtomicI32::new(1080),
        target_h: [
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ],
        target_any: AtomicBool::new(false),
        etw_handle: AtomicUsize::new(0),
        captured: AtomicBool::new(false),
        timer_active: AtomicBool::new(false),
        etw_active: AtomicBool::new(false),
    });
    if want_kernel && is_elevated() {
        state().kernel_mode.store(true, Ordering::Relaxed);
    }
}

fn clear_console() {
    let _ = std::io::stdout().flush();
    unsafe {
        let h_out = GetStdHandle(STD_OUTPUT_HANDLE);
        if h_out.is_null() || h_out == INVALID_HANDLE_VALUE {
            return;
        }
        let mut csbi: CONSOLE_SCREEN_BUFFER_INFO = zeroed();
        if GetConsoleScreenBufferInfo(h_out, &mut csbi) == 0 {
            return;
        }
        let rows = (csbi.srWindow.Bottom as i32 + 1)
            .max(csbi.dwCursorPosition.Y as i32 + 1)
            .min(csbi.dwSize.Y as i32)
            .max(1) as u32;
        let cells = (csbi.dwSize.X as u32).saturating_mul(rows);
        let origin = COORD { X: 0, Y: 0 };
        let mut written = 0u32;
        FillConsoleOutputCharacterW(h_out, ' ' as u16, cells, origin, &mut written);
        FillConsoleOutputAttribute(h_out, csbi.wAttributes, cells, origin, &mut written);
        SetConsoleCursorPosition(h_out, origin);
    }
}

fn render_status(note: Option<&str>) {
    let mode_label = if state().kernel_mode.load(Ordering::Relaxed) {
        "kernel"
    } else {
        "userspace"
    };
    clear_console();
    println!("Helper Ready ({})", mode_label);
    println!();
    println!("press 1 for userspace, 2 for kernel");
    println!("1 - normal mode, no admin needed, might have tiny windows spikes at 4k-8khz");
    println!("2 - reads usb timestamps straight from kernel, cleanest at 4k-8khz (asks for admin)");
    if let Some(msg) = note {
        println!();
        println!("{}", msg);
    }
    let _ = std::io::stdout().flush();
}

pub fn on_ready() {
    render_status(None);

    thread::spawn(|| unsafe {
        let h_in = GetStdHandle(STD_INPUT_HANDLE);
        if h_in.is_null() || h_in == INVALID_HANDLE_VALUE {
            return;
        }
        let mut rec: INPUT_RECORD = zeroed();
        let mut read = 0u32;
        loop {
            if ReadConsoleInputW(h_in, &mut rec, 1, &mut read) == 0 || read == 0 {
                break;
            }
            if rec.EventType != KEY_EVENT as u16 {
                continue;
            }
            let ke = rec.Event.KeyEvent;
            if ke.bKeyDown == 0 {
                continue;
            }
            let ch = ke.uChar.UnicodeChar;
            if ch == 49 {
                if state().kernel_mode.swap(false, Ordering::Relaxed) {
                    state().device_ver.fetch_add(1, Ordering::Relaxed);
                    render_status(Some("switched to userspace"));
                } else {
                    render_status(Some("already on userspace"));
                }
            } else if ch == 50 {
                if is_elevated() {
                    if !state().kernel_mode.swap(true, Ordering::Relaxed) {
                        state().device_ver.fetch_add(1, Ordering::Relaxed);
                        render_status(Some("switched to kernel"));
                    } else {
                        render_status(Some("already on kernel"));
                    }
                } else if relaunch_elevated() {
                    std::process::exit(0);
                } else {
                    render_status(Some("uac cancelled, staying on userspace"));
                }
            }
        }
    });
}

pub fn start_capture() {
    let ws = wstate();
    unsafe {
        etw_stop();
    }
    if !state().kernel_mode.load(Ordering::Relaxed) || !is_elevated() {
        ws.etw_active.store(false, Ordering::Relaxed);
        return;
    }
    let any = ws.target_any.load(Ordering::Relaxed);
    let last = state().last_active_handle.load(Ordering::Relaxed);
    let mut cands = [0usize; 5];
    let mut n = 0usize;
    let in_targets = |h: usize| -> bool {
        any || ws.target_h.iter().any(|slot| slot.load(Ordering::Relaxed) == h)
    };
    if last != 0 && in_targets(last) {
        cands[n] = last;
        n += 1;
    }
    for slot in &ws.target_h {
        let h = slot.load(Ordering::Relaxed);
        if h != 0 && !cands[..n].contains(&h) && n < cands.len() {
            cands[n] = h;
            n += 1;
        }
    }
    let mut started_handle = 0usize;
    for &h in &cands[..n] {
        if unsafe { etw_start(h as *mut c_void) } == 0 {
            started_handle = h;
            break;
        }
    }
    ws.etw_handle.store(started_handle, Ordering::Relaxed);
    ws.etw_active.store(started_handle != 0, Ordering::Relaxed);
}

pub fn finish_capture(session_qpc: &[i64]) -> (bool, Option<Vec<u64>>) {
    let ws = wstate();
    ws.etw_handle.store(0, Ordering::Relaxed);
    if !ws.etw_active.swap(false, Ordering::Relaxed) {
        return (false, None);
    }
    unsafe {
        etw_stop();
    }
    if session_qpc.is_empty() {
        return (false, None);
    }
    let mut out_qpc = vec![0i64; session_qpc.len()];
    let mut matched = 0usize;
    let mut irq = 0usize;
    let mut cmp = 0usize;
    let mut nk = 0usize;
    let rc = unsafe {
        etw_pair_simple(
            session_qpc.as_ptr(),
            session_qpc.len(),
            out_qpc.as_mut_ptr(),
            ws.qpc_freq,
            &mut matched,
            &mut irq,
            &mut cmp,
            &mut nk,
        )
    };
    if rc != 0 {
        let note = match rc {
            -2 => "last run: kernel pairing failed (device pipe not found), used userspace".to_string(),
            -3 => "last run: kernel pairing failed (no usb events), used userspace".to_string(),
            -4 => format!(
                "last run: kernel pairing failed (only {}/{} paired, usb={}), used userspace",
                matched,
                session_qpc.len(),
                nk
            ),
            _ => "last run: kernel pairing failed (etw error), used userspace".to_string(),
        };
        render_status(Some(&note));
        return (false, None);
    }
    let mut out_us = Vec::with_capacity(out_qpc.len());
    let half_freq = ws.qpc_freq as i128 / 2;
    for q in out_qpc {
        let us = ((((q - ws.qpc_start).max(0) as i128 * 1_000_000) + half_freq)
            / ws.qpc_freq as i128) as u64;
        out_us.push(us);
    }
    let note = format!(
        "last run: {}/{} kernel paired ({} irq, {} usb)",
        matched,
        session_qpc.len(),
        irq,
        cmp
    );
    render_status(Some(&note));
    (true, Some(out_us))
}

pub fn cancel_capture() {
    let ws = wstate();
    ws.etw_handle.store(0, Ordering::Relaxed);
    if ws.etw_active.swap(false, Ordering::Relaxed) {
        unsafe {
            etw_stop();
        }
    }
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
        for slot in &ws.target_h {
            slot.store(0, Ordering::Relaxed);
        }
        return;
    }
    let mut hs = [0usize; 4];
    let mut n = 0usize;
    if let Ok(m) = state().handle_map.lock() {
        for (&h, id) in m.iter() {
            if id == tid && n < hs.len() {
                hs[n] = h;
                n += 1;
            }
        }
    }
    ws.target_any.store(false, Ordering::Relaxed);
    for (slot, &h) in ws.target_h.iter().zip(hs.iter()) {
        slot.store(h, Ordering::Relaxed);
    }
}

unsafe fn force_foreground(hwnd: HWND) {
    let ws = wstate();
    if !ws.timer_active.swap(true, Ordering::Relaxed) {
        if timeBeginPeriod(1) != 0 {
            ws.timer_active.store(false, Ordering::Relaxed);
        }
    }
    power_begin();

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
    SetWindowPos(hwnd, HWND_TOPMOST, rx, ry, rw, rh, SWP_SHOWWINDOW);
    ShowWindow(hwnd, SW_SHOW);
    BringWindowToTop(hwnd);
    SetForegroundWindow(hwnd);
    if fg_tid != 0 && fg_tid != cur_tid {
        AttachThreadInput(fg_tid, cur_tid, 0);
    }

    SetCursor(LoadCursorW(null_mut(), IDC_CROSS));
    let pin = RECT {
        left: rx,
        top: ry,
        right: rx + rw,
        bottom: ry + rh,
    };
    ClipCursor(&pin);
    ws.captured.store(true, Ordering::Relaxed);
}

unsafe fn restore_foreground(hwnd: HWND) {
    let ws = wstate();
    if ws.captured.swap(false, Ordering::Relaxed) {
        ClipCursor(null());
    }
    power_end();
    if ws.timer_active.swap(false, Ordering::Relaxed) {
        timeEndPeriod(1);
    }
    ShowWindow(hwnd, SW_HIDE);
    let prev = ws.prev_fg.swap(0, Ordering::Relaxed) as HWND;
    if !prev.is_null() && prev != hwnd {
        SetForegroundWindow(prev);
    }
}

pub fn post_focus(active: bool) {
    let h = wstate().guard_hwnd.load(Ordering::Acquire) as HWND;
    if !h.is_null() {
        unsafe {
            SendMessageW(h, if active { WM_HELPER_FOCUS } else { WM_HELPER_UNFOCUS }, 0, 0);
        }
    }
}

pub fn fill_cursor_positions(samples: &mut [Sample]) {
    if samples.is_empty() {
        return;
    }
    let ws = wstate();
    let mut pt: POINT = unsafe { zeroed() };
    unsafe {
        GetCursorPos(&mut pt);
    }
    let fx = ws.fg_x.load(Ordering::Relaxed);
    let fy = ws.fg_y.load(Ordering::Relaxed);
    let fw = ws.fg_w.load(Ordering::Relaxed).max(1);
    let fh = ws.fg_h.load(Ordering::Relaxed).max(1);
    let mut cx = pt.x;
    let mut cy = pt.y;
    for i in (0..samples.len()).rev() {
        samples[i].x = (((cx - fx) as i64 * 10000) / fw as i64).clamp(0, 10000) as i32;
        samples[i].y = (((cy - fy) as i64 * 10000) / fh as i64).clamp(0, 10000) as i32;
        cx = cx.saturating_sub(samples[i].dx);
        cy = cy.saturating_sub(samples[i].dy);
    }
}

unsafe extern "system" fn raw_wnd_proc(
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

            let mut raw: RAWINPUT = zeroed();
            let mut size = size_of::<RAWINPUT>() as u32;
            let hdr_size = size_of::<RAWINPUTHEADER>() as u32;
            let got = GetRawInputData(
                lparam as HRAWINPUT,
                RID_INPUT,
                &mut raw as *mut RAWINPUT as *mut c_void,
                &mut size,
                hdr_size,
            );
            if got != u32::MAX && got as usize >= size_of::<RAWINPUTHEADER>() {
                if raw.header.dwType == RIM_TYPEMOUSE {
                    let mouse = raw.data.mouse;
                    let dx = mouse.lLastX;
                    let dy = mouse.lLastY;
                    let is_rel = (mouse.usFlags & 1) == 0;
                    if is_rel {
                        let h = raw.header.hDevice as usize;
                        if dx != 0 || dy != 0 {
                            st.last_active_handle.store(h, Ordering::Relaxed);
                        }
                        if st.streaming.load(Ordering::Relaxed) {
                            let matched = if ws.etw_active.load(Ordering::Relaxed) {
                                h == ws.etw_handle.load(Ordering::Relaxed)
                            } else if ws.target_any.load(Ordering::Relaxed) {
                                true
                            } else {
                                ws.target_h
                                    .iter()
                                    .any(|slot| slot.load(Ordering::Relaxed) == h)
                            };
                            if matched {
                                let t_us = (((now - ws.qpc_start) as i128 * 1_000_000)
                                    / ws.qpc_freq as i128)
                                    as u64;
                                st.ring.push(Sample { t_us, qpc: now, x: 0, y: 0, dx, dy });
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

unsafe extern "system" fn guard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_NCHITTEST => 1,
        WM_SETCURSOR => 1,
        WM_MOUSEMOVE => 0,
        WM_HELPER_FOCUS => {
            force_foreground(hwnd);
            0
        }
        WM_HELPER_UNFOCUS => {
            restore_foreground(hwnd);
            0
        }
        WM_ACTIVATE => {
            if (wparam & 0xFFFF) == 0 && wstate().captured.load(Ordering::Relaxed) {
                restore_foreground(hwnd);
            }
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
        let hinst = GetModuleHandleW(null());
        let class_name: Vec<u16> = "TfwMouseGuard\0".encode_utf16().collect();

        let mut wc: WNDCLASSW = zeroed();
        wc.lpfnWndProc = Some(guard_wnd_proc);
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
        wstate().guard_hwnd.store(hwnd as usize, Ordering::Release);

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            DispatchMessageW(&msg);
        }
    });

    thread::spawn(|| unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);

        let hinst = GetModuleHandleW(null());
        let class_name: Vec<u16> = "TfwMouseRaw\0".encode_utf16().collect();

        let mut wc: WNDCLASSW = zeroed();
        wc.lpfnWndProc = Some(raw_wnd_proc);
        wc.hInstance = hinst;
        wc.lpszClassName = class_name.as_ptr();
        RegisterClassW(&wc);

        let hwnd_message = (-3isize) as HWND;
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            hwnd_message,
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
        wstate().raw_ready.store(true, Ordering::Release);

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            DispatchMessageW(&msg);
        }
    });

    for _ in 0..100 {
        if wstate().guard_hwnd.load(Ordering::Acquire) != 0
            && wstate().raw_ready.load(Ordering::Acquire)
        {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
}
