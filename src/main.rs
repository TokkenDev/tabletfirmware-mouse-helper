use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::fmt::Write;
use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tungstenite::{accept_hdr, Error as WsError, Message};

#[cfg(windows)]
mod win;
#[cfg(windows)]
use win as platform;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;

const BIND_ADDR: &str = "127.0.0.1:47291";
const HELPER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_QUEUE: usize = 131072;

pub struct MouseDevice {
    pub id: String,
    pub name: String,
    pub vid: u16,
    pub pid: u16,
}

#[derive(Clone, Copy, Default)]
pub struct Sample {
    pub t_us: u64,
    pub qpc: i64,
    pub x: i32,
    pub y: i32,
    pub dx: i32,
    pub dy: i32,
}

pub struct SampleRing {
    buf: UnsafeCell<Box<[Sample]>>,
    head: AtomicUsize,
    tail: AtomicUsize,
    consumer_lock: Mutex<()>,
}

unsafe impl Sync for SampleRing {}

impl SampleRing {
    pub fn new() -> Self {
        Self {
            buf: UnsafeCell::new(vec![Sample::default(); MAX_QUEUE].into_boxed_slice()),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            consumer_lock: Mutex::new(()),
        }
    }

    pub fn push(&self, sample: Sample) {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= MAX_QUEUE {
            return;
        }
        unsafe {
            let ptr = (*self.buf.get()).as_mut_ptr();
            ptr.add(head & (MAX_QUEUE - 1)).write(sample);
        }
        self.head.store(head.wrapping_add(1), Ordering::Release);
    }

    pub fn drain(&self, out: &mut Vec<Sample>) {
        let _guard = self.consumer_lock.lock();
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let avail = head.wrapping_sub(tail);
        if avail == 0 {
            return;
        }
        let ptr = unsafe { (*self.buf.get()).as_ptr() };
        for i in 0..avail {
            let s = unsafe { ptr.add(tail.wrapping_add(i) & (MAX_QUEUE - 1)).read() };
            out.push(s);
        }
        self.tail.store(head, Ordering::Release);
    }

    pub fn clear(&self) {
        let _guard = self.consumer_lock.lock();
        let head = self.head.load(Ordering::Acquire);
        self.tail.store(head, Ordering::Release);
    }
}

pub struct SharedState {
    pub streaming: AtomicBool,
    pub kernel_mode: AtomicBool,
    pub last_active_handle: AtomicUsize,
    pub device_ver: AtomicU64,
    pub next_client_id: AtomicU64,
    pub stream_owner: AtomicU64,
    pub esc_pressed: AtomicBool,
    pub target_id: Mutex<String>,
    pub handle_map: Mutex<HashMap<usize, String>>,
    pub ring: SampleRing,
}

static STATE: OnceLock<SharedState> = OnceLock::new();

pub fn state() -> &'static SharedState {
    STATE.get().expect("state")
}

#[cfg(windows)]
pub fn parse_hex_tag(s: &str, tag: &str) -> u16 {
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

fn mode_str() -> &'static str {
    if state().kernel_mode.load(Ordering::Relaxed) {
        "kernel"
    } else {
        "user"
    }
}

fn devices_json(devs: &[MouseDevice]) -> String {
    let mut s = format!(
        "{{\"type\":\"devices\",\"version\":\"{}\",\"mode\":\"{}\",\"devices\":[",
        HELPER_VERSION,
        mode_str()
    );
    for (i, d) in devs.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(
            s,
            "{{\"id\":\"{}\",\"name\":\"{}\",\"vid\":{},\"pid\":{}}}",
            escape_json(&d.id),
            escape_json(&d.name),
            d.vid,
            d.pid
        );
    }
    s.push_str("]}");
    s
}

fn refined_json(mode: &str, ts: &[u64]) -> String {
    let mut s = String::with_capacity(48 + ts.len() * 10);
    s.push_str("{\"type\":\"refined\",\"mode\":\"");
    s.push_str(mode);
    s.push_str("\",\"t\":[");
    for (i, t) in ts.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{}", t);
    }
    s.push_str("]}");
    s
}

fn batch_json(samples: &[Sample]) -> String {
    let mut s = String::with_capacity(40 + samples.len() * 28);
    s.push_str("{\"type\":\"batch\",\"s\":[");
    for (i, p) in samples.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{},{},{}", p.t_us, p.x, p.y);
    }
    s.push_str("],\"d\":[");
    for (i, p) in samples.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{},{}", p.dx, p.dy);
    }
    s.push_str("]}");
    s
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

fn ws_send_text(ws: &mut tungstenite::WebSocket<TcpStream>, text: String) -> bool {
    let mut msg = Message::Text(text.into());
    for _ in 0..2000 {
        match ws.send(msg) {
            Ok(()) => return true,
            Err(WsError::WriteBufferFull(unsent)) => {
                msg = unsent;
                let _ = ws.flush();
                thread::sleep(Duration::from_millis(1));
            }
            Err(WsError::Io(ref e)) if e.kind() == ErrorKind::WouldBlock => {
                for _ in 0..2000 {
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
    let init_list = platform::enumerate_mice();
    if !ws_send_text(&mut ws, devices_json(&init_list)) {
        return;
    }

    let mut last_active_id = String::new();
    let mut last_active_sent: Option<Instant> = None;
    let mut local_buf: Vec<Sample> = Vec::with_capacity(512);
    let mut move_buf: Vec<Sample> = Vec::with_capacity(512);
    let mut session_qpc: Vec<i64> = Vec::with_capacity(65536);
    let mut session_move_idx: Vec<usize> = Vec::with_capacity(65536);

    loop {
        let mut closed = false;
        loop {
            match ws.read() {
                Ok(Message::Text(txt)) => {
                    let cmd = txt.trim();
                    if cmd == "list" {
                        let list = platform::enumerate_mice();
                        if !ws_send_text(&mut ws, devices_json(&list)) {
                            closed = true;
                            break;
                        }
                    } else if let Some(rest) = cmd.strip_prefix("start:") {
                        let tid = rest.trim().to_string();
                        if let Ok(mut t) = st.target_id.lock() {
                            *t = tid.clone();
                        }
                        platform::sync_target_handles(&tid);
                        session_qpc.clear();
                        session_move_idx.clear();
                        st.ring.clear();
                        st.esc_pressed.store(false, Ordering::Relaxed);
                        platform::post_focus(true);
                        platform::start_capture();
                        st.ring.clear();
                        st.stream_owner.store(client_id, Ordering::Relaxed);
                        st.streaming.store(true, Ordering::Relaxed);
                    } else if cmd == "stop_refine" {
                        if st
                            .stream_owner
                            .compare_exchange(client_id, 0, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                        {
                            st.streaming.store(false, Ordering::Relaxed);
                            platform::post_focus(false);
                            st.ring.clear();
                            let (used_kernel, refined) = platform::finish_capture(&session_qpc);
                            let mode = if used_kernel { "kernel" } else { "user" };
                            let msg = if let Some(all_us) = refined {
                                let mut move_us = Vec::with_capacity(session_move_idx.len());
                                for &idx in &session_move_idx {
                                    if idx < all_us.len() {
                                        move_us.push(all_us[idx]);
                                    }
                                }
                                refined_json(mode, &move_us)
                            } else {
                                refined_json(mode, &[])
                            };
                            session_qpc.clear();
                            session_move_idx.clear();
                            if !ws_send_text(&mut ws, msg) {
                                closed = true;
                                break;
                            }
                            let _ = ws.flush();
                        } else {
                            let msg = refined_json("user", &[]);
                            if !ws_send_text(&mut ws, msg) {
                                closed = true;
                                break;
                            }
                            let _ = ws.flush();
                        }
                    } else if cmd == "stop" {
                        if st
                            .stream_owner
                            .compare_exchange(client_id, 0, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                        {
                            st.streaming.store(false, Ordering::Relaxed);
                            platform::post_focus(false);
                            st.ring.clear();
                            platform::cancel_capture();
                            session_qpc.clear();
                            session_move_idx.clear();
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
                Err(WsError::Io(ref e))
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
                {
                    break;
                }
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
            let list = platform::enumerate_mice();
            if !ws_send_text(&mut ws, devices_json(&list)) {
                break;
            }
        }

        if st.stream_owner.load(Ordering::Relaxed) == client_id
            && st.esc_pressed.swap(false, Ordering::Relaxed)
        {
            st.streaming.store(false, Ordering::Relaxed);
            st.stream_owner.store(0, Ordering::Relaxed);
            st.ring.clear();
            platform::cancel_capture();
            session_qpc.clear();
            session_move_idx.clear();
            if !ws_send_text(&mut ws, "{\"type\":\"finish\"}".to_string()) {
                break;
            }
        }

        if st.streaming.load(Ordering::Relaxed)
            && st.stream_owner.load(Ordering::Relaxed) == client_id
        {
            local_buf.clear();
            st.ring.drain(&mut local_buf);
            if !local_buf.is_empty() {
                move_buf.clear();
                for p in &local_buf {
                    let qpc_idx = session_qpc.len();
                    session_qpc.push(p.qpc);
                    if p.dx != 0 || p.dy != 0 {
                        session_move_idx.push(qpc_idx);
                        move_buf.push(*p);
                    }
                }
                if !move_buf.is_empty() {
                    platform::fill_cursor_positions(&mut move_buf);
                    if !ws_send_text(&mut ws, batch_json(&move_buf)) {
                        break;
                    }
                }
            }
        } else {
            let active_h = st.last_active_handle.load(Ordering::Relaxed);
            if active_h != 0 {
                let active_id = st
                    .handle_map
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&active_h).cloned())
                    .unwrap_or_default();
                if !active_id.is_empty() && active_id != last_active_id {
                    let ok_time = last_active_sent
                        .map(|t| t.elapsed() >= Duration::from_millis(250))
                        .unwrap_or(true);
                    if ok_time {
                        last_active_id = active_id.clone();
                        last_active_sent = Some(Instant::now());
                        let msg = format!(
                            "{{\"type\":\"active\",\"id\":\"{}\"}}",
                            escape_json(&active_id)
                        );
                        if !ws_send_text(&mut ws, msg) {
                            break;
                        }
                    }
                }
            }
        }

        let _ = ws.flush();
        thread::sleep(Duration::from_millis(4));
    }

    if st
        .stream_owner
        .compare_exchange(client_id, 0, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        st.streaming.store(false, Ordering::Relaxed);
        platform::post_focus(false);
        st.ring.clear();
        platform::cancel_capture();
        session_qpc.clear();
        session_move_idx.clear();
    }
}

fn main() {
    let want_kernel = std::env::args().any(|a| a == "--kernel");

    let _ = STATE.set(SharedState {
        streaming: AtomicBool::new(false),
        kernel_mode: AtomicBool::new(false),
        last_active_handle: AtomicUsize::new(0),
        device_ver: AtomicU64::new(0),
        next_client_id: AtomicU64::new(0),
        stream_owner: AtomicU64::new(0),
        esc_pressed: AtomicBool::new(false),
        target_id: Mutex::new(String::new()),
        handle_map: Mutex::new(HashMap::new()),
        ring: SampleRing::new(),
    });

    platform::init(want_kernel);

    let mut bound = None;
    let retries = if want_kernel { 25 } else { 1 };
    for attempt in 0..retries {
        match TcpListener::bind(BIND_ADDR) {
            Ok(l) => {
                bound = Some(l);
                break;
            }
            Err(_) => {
                if attempt + 1 < retries {
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
    let listener = match bound {
        Some(l) => l,
        None => {
            println!("Helper already running on {}", BIND_ADDR);
            thread::sleep(Duration::from_secs(3));
            return;
        }
    };

    platform::spawn_input_thread();
    platform::on_ready();

    for conn in listener.incoming() {
        if let Ok(stream) = conn {
            let conn_id = state().next_client_id.fetch_add(1, Ordering::Relaxed) + 1;
            thread::spawn(move || handle_client(stream, conn_id));
        }
    }
}
