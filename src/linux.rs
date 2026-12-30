use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::Instant;

use crate::{state, MouseDevice, Sample};

const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const SYN_REPORT: u16 = 0x00;
const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
const BTN_LEFT: usize = 0x110;

const EVIOCGID: libc::c_ulong = 0x8008_4502;
const EVIOCGNAME_256: libc::c_ulong = 0x8100_4506;
const EVIOCGBIT_EV_8: libc::c_ulong = 0x8008_4520;
const EVIOCGBIT_KEY_96: libc::c_ulong = 0x8060_4521;
const EVIOCGBIT_REL_8: libc::c_ulong = 0x8008_4522;
const EVIOCSCLOCKID: libc::c_ulong = 0x4004_45a0;

#[repr(C)]
#[derive(Clone, Copy)]
struct InputEvent {
    tv_sec: libc::c_long,
    tv_usec: libc::c_long,
    ev_type: u16,
    code: u16,
    value: i32,
}

#[repr(C)]
struct InputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

struct LinuxState {
    start_us: AtomicI64,
    reset_pos: AtomicBool,
    target_h0: AtomicUsize,
    target_h1: AtomicUsize,
    target_any: AtomicBool,
}

static LINUX: OnceLock<LinuxState> = OnceLock::new();

fn lstate() -> &'static LinuxState {
    LINUX.get().expect("linux")
}

fn bit_set(bits: &[u8], idx: usize) -> bool {
    let byte = idx / 8;
    let bit = idx % 8;
    byte < bits.len() && (bits[byte] & (1u8 << bit)) != 0
}

fn event_entries() -> Vec<(usize, String)> {
    let mut list = Vec::new();
    if let Ok(rd) = fs::read_dir("/dev/input") {
        for entry in rd.flatten() {
            if let Ok(name) = entry.file_name().into_string() {
                if let Some(num_str) = name.strip_prefix("event") {
                    if let Ok(num) = num_str.parse::<usize>() {
                        list.push((num, format!("/dev/input/{}", name)));
                    }
                }
            }
        }
    }
    list.sort_by_key(|(n, _)| *n);
    list
}

fn probe_evdev(path: &str) -> Result<Option<(String, u16, u16)>, i32> {
    let cpath = match CString::new(path) {
        Ok(p) => p,
        Err(_) => return Ok(None),
    };
    unsafe {
        let fd = libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK);
        if fd < 0 {
            let err = *libc::__errno_location();
            return Err(err);
        }

        let mut ev_bits = [0u8; 8];
        let mut rel_bits = [0u8; 8];
        let mut key_bits = [0u8; 96];
        let ok_ev = libc::ioctl(fd, EVIOCGBIT_EV_8, ev_bits.as_mut_ptr()) >= 0;
        let ok_rel = libc::ioctl(fd, EVIOCGBIT_REL_8, rel_bits.as_mut_ptr()) >= 0;
        let ok_key = libc::ioctl(fd, EVIOCGBIT_KEY_96, key_bits.as_mut_ptr()) >= 0;

        let is_mouse = ok_ev
            && ok_rel
            && ok_key
            && bit_set(&ev_bits, EV_REL as usize)
            && bit_set(&ev_bits, EV_KEY as usize)
            && bit_set(&rel_bits, REL_X as usize)
            && bit_set(&rel_bits, REL_Y as usize)
            && bit_set(&key_bits, BTN_LEFT);

        if !is_mouse {
            libc::close(fd);
            return Ok(None);
        }

        let mut id = InputId {
            bustype: 0,
            vendor: 0,
            product: 0,
            version: 0,
        };
        let _ = libc::ioctl(fd, EVIOCGID, &mut id as *mut InputId);

        let mut name_buf = [0u8; 256];
        let nlen = libc::ioctl(fd, EVIOCGNAME_256, name_buf.as_mut_ptr());
        libc::close(fd);

        let raw_name = if nlen > 0 {
            let end = name_buf.iter().position(|&b| b == 0).unwrap_or(name_buf.len());
            String::from_utf8_lossy(&name_buf[..end]).trim().to_string()
        } else {
            String::new()
        };

        let name = if !raw_name.is_empty() {
            raw_name
        } else if id.vendor != 0 || id.product != 0 {
            format!("Mouse (VID:{:04X} PID:{:04X})", id.vendor, id.product)
        } else {
            "HID Mouse".to_string()
        };

        Ok(Some((name, id.vendor, id.product)))
    }
}

pub fn init(_want_kernel: bool) {
    let _ = LINUX.set(LinuxState {
        start_us: AtomicI64::new(-1),
        reset_pos: AtomicBool::new(false),
        target_h0: AtomicUsize::new(0),
        target_h1: AtomicUsize::new(0),
        target_any: AtomicBool::new(false),
    });
    state().kernel_mode.store(true, Ordering::Relaxed);

    let mut denied = 0usize;
    let mut opened = 0usize;
    for (_, path) in event_entries() {
        match probe_evdev(&path) {
            Ok(_) => opened += 1,
            Err(e) if e == libc::EACCES => denied += 1,
            Err(_) => {}
        }
    }
    if opened == 0 && denied > 0 {
        println!("Permission denied reading /dev/input/event* (run with sudo or add user to the input group)");
    }
}

pub fn enumerate_mice() -> Vec<MouseDevice> {
    let mut out: Vec<MouseDevice> = Vec::new();
    let mut map: HashMap<usize, String> = HashMap::new();
    let mut seen: HashMap<String, usize> = HashMap::new();

    for (num, path) in event_entries() {
        if let Ok(Some((name, vid, pid))) = probe_evdev(&path) {
            let handle_num = num + 1;
            let id = if vid != 0 || pid != 0 {
                format!("vp:{:04x}:{:04x}", vid, pid)
            } else {
                format!("ev:{}", num)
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
    let ls = lstate();
    if tid.is_empty() || tid == "0" {
        ls.target_any.store(true, Ordering::Relaxed);
        ls.target_h0.store(0, Ordering::Relaxed);
        ls.target_h1.store(0, Ordering::Relaxed);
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
    ls.target_any.store(false, Ordering::Relaxed);
    ls.target_h0.store(hs[0], Ordering::Relaxed);
    ls.target_h1.store(hs[1], Ordering::Relaxed);
}

pub fn on_ready() {
    println!("Helper Ready (kernel)");
}

pub fn start_capture() {}

pub fn finish_capture(_session_qpc: &[i64]) -> (bool, Option<Vec<u64>>) {
    (true, None)
}

pub fn cancel_capture() {}

pub fn post_focus(active: bool) {
    if active {
        lstate().reset_pos.store(true, Ordering::Relaxed);
    }
}

pub fn fill_cursor_positions(_samples: &mut [Sample]) {}

struct OpenDev {
    handle: usize,
    fd: i32,
    dx: i32,
    dy: i32,
}

fn open_mouse_fds(devs: &mut Vec<OpenDev>) {
    let entries = event_entries();
    let mut wanted: Vec<usize> = Vec::new();
    for (num, path) in &entries {
        if let Ok(Some(_)) = probe_evdev(path) {
            wanted.push(num + 1);
        }
    }

    let mut changed = false;
    devs.retain(|d| {
        if wanted.contains(&d.handle) {
            true
        } else {
            unsafe { libc::close(d.fd); }
            changed = true;
            false
        }
    });

    for (num, path) in entries {
        let handle = num + 1;
        if !wanted.contains(&handle) || devs.iter().any(|d| d.handle == handle) {
            continue;
        }
        if let Ok(cpath) = CString::new(path) {
            let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
            if fd >= 0 {
                let clk: libc::c_int = libc::CLOCK_MONOTONIC;
                unsafe {
                    libc::ioctl(fd, EVIOCSCLOCKID, &clk as *const libc::c_int);
                }
                devs.push(OpenDev { handle, fd, dx: 0, dy: 0 });
                changed = true;
            }
        }
    }

    if changed {
        state().device_ver.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn spawn_input_thread() {
    thread::spawn(|| {
        let mut devs: Vec<OpenDev> = Vec::new();
        open_mouse_fds(&mut devs);
        let mut last_scan = Instant::now();
        let mut vx: f64 = 5000.0;
        let mut vy: f64 = 5000.0;
        let mut ev_buf = [InputEvent {
            tv_sec: 0,
            tv_usec: 0,
            ev_type: 0,
            code: 0,
            value: 0,
        }; 64];

        loop {
            if last_scan.elapsed().as_millis() >= 1500 {
                open_mouse_fds(&mut devs);
                last_scan = Instant::now();
            }

            if devs.is_empty() {
                thread::sleep(std::time::Duration::from_millis(200));
                continue;
            }

            let mut pfds: Vec<libc::pollfd> = devs
                .iter()
                .map(|d| libc::pollfd {
                    fd: d.fd,
                    events: libc::POLLIN,
                    revents: 0,
                })
                .collect();

            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 50) };
            if rc <= 0 {
                continue;
            }

            let st = state();
            let ls = lstate();
            if ls.reset_pos.swap(false, Ordering::Relaxed) {
                vx = 5000.0;
                vy = 5000.0;
            }

            let mut dead = false;
            for (idx, pfd) in pfds.iter().enumerate() {
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    dead = true;
                    continue;
                }
                if (pfd.revents & libc::POLLIN) == 0 {
                    continue;
                }

                loop {
                    let nbytes = unsafe {
                        libc::read(
                            devs[idx].fd,
                            ev_buf.as_mut_ptr() as *mut libc::c_void,
                            ev_buf.len() * size_of::<InputEvent>(),
                        )
                    };
                    if nbytes <= 0 {
                        break;
                    }
                    let count = nbytes as usize / size_of::<InputEvent>();
                    for ev in &ev_buf[..count] {
                        if ev.ev_type == EV_REL {
                            if ev.code == REL_X {
                                devs[idx].dx += ev.value;
                            } else if ev.code == REL_Y {
                                devs[idx].dy += ev.value;
                            }
                        } else if ev.ev_type == EV_SYN && ev.code == SYN_REPORT {
                            let dx = devs[idx].dx;
                            let dy = devs[idx].dy;
                            devs[idx].dx = 0;
                            devs[idx].dy = 0;
                            if dx == 0 && dy == 0 {
                                continue;
                            }
                            let h = devs[idx].handle;
                            st.last_active_handle.store(h, Ordering::Relaxed);
                            if !st.streaming.load(Ordering::Relaxed) {
                                continue;
                            }
                            let matched = if ls.target_any.load(Ordering::Relaxed) {
                                true
                            } else {
                                let h0 = ls.target_h0.load(Ordering::Relaxed);
                                let h1 = ls.target_h1.load(Ordering::Relaxed);
                                h == h0 || (h1 != 0 && h == h1)
                            };
                            if !matched {
                                continue;
                            }
                            let abs_us = (ev.tv_sec as i64) * 1_000_000 + (ev.tv_usec as i64);
                            let mut base = ls.start_us.load(Ordering::Relaxed);
                            if base < 0 {
                                let _ = ls.start_us.compare_exchange(
                                    -1,
                                    abs_us,
                                    Ordering::Relaxed,
                                    Ordering::Relaxed,
                                );
                                base = ls.start_us.load(Ordering::Relaxed);
                            }
                            let t_us = (abs_us - base).max(0) as u64;
                            vx = (vx + dx as f64 * 3.5).clamp(200.0, 9800.0);
                            vy = (vy + dy as f64 * 6.2).clamp(200.0, 9800.0);
                            st.ring.push(Sample {
                                t_us,
                                qpc: 0,
                                x: vx.round() as i32,
                                y: vy.round() as i32,
                                dx,
                                dy,
                            });
                        }
                    }
                }
            }

            if dead {
                open_mouse_fds(&mut devs);
                last_scan = Instant::now();
            }
        }
    });
}
