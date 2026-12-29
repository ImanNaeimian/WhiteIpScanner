use crate::net::{self, Url};
use serde_json::{json, Value};
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const DELAY_URL: &str = match option_env!("IPT_DELAY_URL") {
    Some(u) => u,
    None => "https://www.gstatic.com/generate_204",
};
pub const DOWN_URL: &str = match option_env!("IPT_DOWN_URL") {
    Some(u) => u,
    None => "https://speed.cloudflare.com/__down?bytes={size}",
};
pub const UP_URL: &str = match option_env!("IPT_UP_URL") {
    Some(u) => u,
    None => "https://speed.cloudflare.com/__up",
};
const SIZE: u64 = 2_000_000;
const UP_SIZE: usize = 200_000;
const BATCH: usize = 25;
const CONNECT: Duration = Duration::from_secs(5);
const STALL: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub struct Options {
    pub use_config: bool,
    pub link: String,
    pub down_url: String,
    pub port: u16,
    pub speed: bool,
    pub upload: bool,
    pub speed_top: usize,
    pub parallel: usize,
    pub seconds: u64,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Status {
    Connected,
    Testing,
    Ok,
    Slow,
    Cut,
    UpFail,
    Fail,
    Stopped,
}

#[derive(Clone, Debug)]
pub struct Row {
    pub ip: String,
    pub status: Status,
    pub ping: Option<u32>,
    pub delay: u32,
    pub down: Option<f64>,
    pub up: Option<f64>,
    pub kb: Option<u64>,
}

pub enum Msg {
    Total(usize),
    Note(String),
    Row(Row),
    Progress(&'static str, usize, usize),
    Done(Result<(), String>),
}

// ---------------------------------------------------------------- vless link
#[derive(Clone)]
pub struct Vless {
    id: String,
    address: String,
    port: u16,
    query: String,
}

fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Vless {
    pub fn parse(text: &str) -> Result<Vless, String> {
        let bad = || "Invalid vless:// link".to_string();
        let start = text.find("vless://").ok_or_else(bad)?;
        let rest = text[start + 8..].lines().next().unwrap_or("");
        let rest = rest.split('#').next().unwrap_or("").trim();
        let (id, rest) = rest.split_once('@').ok_or_else(bad)?;
        let (hostport, query) = rest.split_once('?').ok_or_else(bad)?;
        let (address, port) = hostport.trim_end_matches('/').rsplit_once(':').ok_or_else(bad)?;
        Ok(Vless {
            id: id.into(),
            address: address.trim_matches(['[', ']', ' ']).into(),
            port: port.trim().parse().map_err(|_| bad())?,
            query: query.trim().into(),
        })
    }

    fn get(&self, key: &str) -> Option<String> {
        self.query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .find(|(k, v)| *k == key && !v.is_empty())
            .map(|(_, v)| unescape(v))
    }

    pub fn link_for(&self, ip: &str) -> String {
        format!("vless://{}@{}:{}?{}#Test-{}", self.id, ip, self.port, self.query, ip)
    }

    fn outbound(&self, address: &str, tag: &str) -> Result<Value, String> {
        let get = |k: &str| self.get(k);
        let or = |k: &str, d: &str| self.get(k).unwrap_or_else(|| d.to_string());
        let mut settings = json!({ "address": address, "port": self.port, "id": self.id, "encryption": or("encryption", "none") });
        if let Some(f) = get("flow") {
            settings["flow"] = json!(f);
        }
        let mut net = or("type", "raw");
        if net == "tcp" {
            net = "raw".into();
        }
        let security = or("security", "none");
        let sni = get("sni").or_else(|| get("host")).unwrap_or_else(|| self.address.clone());
        let host = or("host", &sni);
        let path = or("path", "/");
        let mut stream = json!({ "network": net, "security": security });
        match security.as_str() {
            "tls" => {
                let mut tls = json!({ "serverName": sni });
                if let Some(fp) = get("fp") {
                    tls["fingerprint"] = json!(fp);
                }
                if let Some(alpn) = get("alpn") {
                    tls["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
                }
                stream["tlsSettings"] = tls;
            }
            "reality" => {
                stream["realitySettings"] = json!({ "serverName": sni, "fingerprint": or("fp", "chrome"),
                    "publicKey": or("pbk", ""), "shortId": or("sid", ""), "spiderX": or("spx", "") });
            }
            _ => {}
        }
        match net.as_str() {
            "xhttp" => {
                let mut x = json!({ "host": host, "path": path });
                if let Some(m) = get("mode") {
                    x["mode"] = json!(m);
                }
                if let Some(extra) = get("extra") {
                    x["extra"] = serde_json::from_str(&extra).map_err(|_| "Invalid 'extra' in link")?;
                }
                stream["xhttpSettings"] = x;
            }
            "ws" => stream["wsSettings"] = json!({ "host": host, "path": path }),
            "httpupgrade" => stream["httpupgradeSettings"] = json!({ "host": host, "path": path }),
            "grpc" => {
                stream["grpcSettings"] = json!({ "serviceName": or("serviceName", ""), "authority": or("authority", ""),
                    "multiMode": get("mode").as_deref() == Some("multi") })
            }
            "raw" => {}
            other => return Err(format!("Unsupported transport: {other}")),
        }
        Ok(json!({ "tag": tag, "protocol": "vless", "settings": settings, "streamSettings": stream }))
    }
}

// ---------------------------------------------------------------- built-in xray
const XRAY_GZ: &[u8] = include_bytes!("../assets/xray.exe.gz");
const XRAY_SIZE: &str = include_str!("../assets/xray.size");

/// Unpacks the embedded xray.exe into an "xray" folder next to the app (or in LocalAppData).
pub fn ensure_xray(app_dir: &Path) -> Result<PathBuf, String> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock();
    let size: u64 = XRAY_SIZE.trim().parse().unwrap_or(0);
    let mut dirs = vec![app_dir.join("xray")];
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        dirs.push(PathBuf::from(local).join("IpTester").join("xray"));
    }
    let mut last = String::new();
    for dir in dirs {
        let exe = dir.join("xray.exe");
        if std::fs::metadata(&exe).map(|m| m.len() == size).unwrap_or(false) {
            return Ok(exe);
        }
        let unpack = || -> std::io::Result<()> {
            std::fs::create_dir_all(&dir)?;
            let mut out = std::fs::File::create(&exe)?;
            std::io::copy(&mut flate2::read::GzDecoder::new(XRAY_GZ), &mut out)?;
            out.flush()?;
            std::fs::write(dir.join("LICENSE.txt"), include_str!("../assets/xray-LICENSE.txt"))
        };
        match unpack() {
            Ok(()) => return Ok(exe),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("Could not unpack Xray: {last}"))
}

/// Windows job object: every xray process dies with the app, even if the app is killed.
#[cfg(windows)]
fn tie_to_app(child: &Child) {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct Limits {
        process_time: i64,
        job_time: i64,
        flags: u32,
        min_set: usize,
        max_set: usize,
        active: u32,
        affinity: usize,
        priority: u32,
        class: u32,
        io: [u64; 6],
        process_memory: usize,
        job_memory: usize,
        peak_process: usize,
        peak_job: usize,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attr: *const c_void, name: *const u16) -> isize;
        fn SetInformationJobObject(job: isize, class: i32, info: *const c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: isize, process: *mut c_void) -> i32;
    }
    static JOB: std::sync::OnceLock<isize> = std::sync::OnceLock::new();
    let job = *JOB.get_or_init(|| unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let limits = Limits { flags: 0x2000, ..Default::default() }; // KILL_ON_JOB_CLOSE
        SetInformationJobObject(job, 9, (&limits as *const Limits).cast(), std::mem::size_of::<Limits>() as u32);
        job
    });
    unsafe {
        AssignProcessToJobObject(job, child.as_raw_handle().cast());
    }
}
#[cfg(not(windows))]
fn tie_to_app(_child: &Child) {}

fn command(xray: &Path, args: &[&str], config: &Path) -> Command {
    let mut c = Command::new(xray);
    c.args(args).arg(config).stdin(Stdio::null());
    // a system-wide proxy must not sit between xray and the address under test
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        c.env_remove(name);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // no console window
    }
    c
}

fn free_ports(n: usize) -> Result<Vec<u16>, String> {
    // keep all listeners open until every port is chosen, so none repeats
    let listeners: Vec<TcpListener> = (0..n)
        .map(|_| TcpListener::bind("127.0.0.1:0"))
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    listeners.iter().map(|l| l.local_addr().map(|a| a.port()).map_err(|e| e.to_string())).collect()
}

struct Xray {
    child: Child,
    file: PathBuf,
    ports: Vec<u16>,
}

impl Drop for Xray {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.file);
    }
}

fn write_config(vless: &Vless, ips: &[String], ports: &[u16]) -> Result<PathBuf, String> {
    static N: AtomicUsize = AtomicUsize::new(0);
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    for (i, ip) in ips.iter().enumerate() {
        let (input, out) = (format!("in{i}"), format!("out{i}"));
        inbounds.push(json!({ "tag": input, "listen": "127.0.0.1", "port": ports[i], "protocol": "socks", "settings": { "udp": false } }));
        outbounds.push(vless.outbound(ip, &out)?);
        rules.push(json!({ "type": "field", "inboundTag": [input], "outboundTag": out }));
    }
    let config = json!({ "log": { "loglevel": "warning" }, "inbounds": inbounds, "outbounds": outbounds, "routing": { "rules": rules } });
    let file = std::env::temp_dir().join(format!("iptester_{}_{}.json", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::write(&file, config.to_string()).map_err(|e| e.to_string())?;
    Ok(file)
}

fn start_xray(exe: &Path, vless: &Vless, ips: &[String]) -> Result<Xray, String> {
    let ports = free_ports(ips.len())?;
    let file = write_config(vless, ips, &ports)?;
    let child = command(exe, &["run", "-c"], &file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Could not start Xray (antivirus?): {e}"))?;
    tie_to_app(&child);
    let mut xray = Xray { child, file, ports };
    let last = xray.ports[xray.ports.len() - 1];
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if matches!(xray.child.try_wait(), Ok(Some(_))) {
            break;
        }
        if net::connect("127.0.0.1", last, Duration::from_millis(200)).is_ok() {
            return Ok(xray);
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    Err("Xray did not start".into())
}

fn check_config(exe: &Path, vless: &Vless, ip: &str) -> Result<(), String> {
    let file = write_config(vless, &[ip.to_string()], &[20000])?;
    let out = command(exe, &["run", "-test", "-c"], &file).output();
    let _ = std::fs::remove_file(&file);
    let out = out.map_err(|e| format!("Could not start Xray (antivirus?): {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let line = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_string();
    let tail: String = line.chars().rev().take(300).collect::<Vec<_>>().into_iter().rev().collect();
    Err(format!("Xray rejected this config:\n{tail}"))
}

// ---------------------------------------------------------------- tests
struct Job {
    o: Options,
    stop: Arc<AtomicBool>,
    tx: Sender<Msg>,
    wake: Box<dyn Fn() + Send + Sync>,
}

impl Job {
    fn send(&self, m: Msg) {
        let _ = self.tx.send(m);
        (self.wake)();
    }
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Runs `work` for every item on a fixed number of threads.
    fn each<T: Sync>(&self, items: &[T], threads: usize, work: impl Fn(usize, &T) + Sync) {
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..threads.min(items.len()) {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= items.len() || self.stopped() {
                        break;
                    }
                    work(i, &items[i]);
                });
            }
        });
    }

    fn down_url(&self) -> Result<Url, String> {
        let s = if self.o.use_config { DOWN_URL } else { &self.o.down_url };
        Url::parse(&s.replace("{size}", &SIZE.to_string())).ok_or_else(|| "Invalid speed test URL".into())
    }

    /// Reads until the size is reached, the time is up, or data stops arriving.
    fn measure(&self, s: &mut dyn net::Stream, row: &mut Row) {
        let limit = Duration::from_secs(self.o.seconds);
        let (mut total, mut broken) = (0u64, false);
        let mut buf = [0u8; 16384];
        let start = Instant::now();
        let mut last = 0.0;
        while total < SIZE && start.elapsed() < limit && !self.stopped() {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => {
                    broken = true;
                    break;
                }
                Ok(n) => {
                    total += n as u64;
                    last = start.elapsed().as_secs_f64();
                }
            }
        }
        row.kb = Some(total / 1000);
        row.down = Some(total as f64 * 8.0 / f64::max(last, 0.001) / 1e6);
        row.status = if total >= SIZE {
            Status::Ok
        } else if broken {
            if total > 0 { Status::Cut } else { Status::Fail }
        } else if total >= 256_000 {
            Status::Ok
        } else {
            Status::Slow
        };
    }

    fn upload(&self, port: u16, row: &mut Row) {
        let data = vec![0u8; UP_SIZE];
        let Some(url) = Url::parse(UP_URL) else { return };
        let start = Instant::now();
        let result = net::socks5(port, &url.host, url.port, CONNECT)
            .and_then(|tcp| net::wrap(tcp, &url))
            .and_then(|mut s| net::send(s.as_mut(), &url, Some(&data)));
        match result {
            Ok((code, _)) if code < 300 => row.up = Some(UP_SIZE as f64 * 8.0 / start.elapsed().as_secs_f64() / 1e6),
            _ => row.status = Status::UpFail,
        }
    }

    fn connect_config(&self, exe: &Path, vless: &Vless, ips: &[String]) -> Result<Vec<Row>, String> {
        let url = Url::parse(DELAY_URL).ok_or("Invalid URL")?;
        let alive = Mutex::new(Vec::new());
        let done = AtomicUsize::new(0);
        self.send(Msg::Progress("Connecting", 0, ips.len()));
        for group in ips.chunks(BATCH) {
            if self.stopped() {
                break;
            }
            let xray = start_xray(exe, vless, group)?;
            self.each(group, group.len(), |i, ip| {
                let start = Instant::now();
                let ok = net::socks5(xray.ports[i], &url.host, url.port, CONNECT)
                    .and_then(|tcp| net::wrap(tcp, &url))
                    .and_then(|mut s| net::send(s.as_mut(), &url, None))
                    .is_ok_and(|(code, _)| code < 400);
                if ok && !self.stopped() {
                    let row = Row { ip: ip.clone(), status: Status::Connected, ping: None,
                        delay: start.elapsed().as_millis() as u32, down: None, up: None, kb: None };
                    alive.lock().unwrap().push(row.clone());
                    self.send(Msg::Row(row));
                }
                self.send(Msg::Progress("Connecting", done.fetch_add(1, Ordering::SeqCst) + 1, ips.len()));
            });
        }
        Ok(alive.into_inner().unwrap())
    }

    fn connect_direct(&self, ips: &[String]) -> Vec<Row> {
        let alive = Mutex::new(Vec::new());
        let done = AtomicUsize::new(0);
        self.send(Msg::Progress("Ping + TCP", 0, ips.len()));
        self.each(ips, 60, |_, ip| {
            let ping = net::ping(ip, 2000);
            let start = Instant::now();
            if net::connect(ip, self.o.port, CONNECT).is_ok() {
                let row = Row { ip: ip.clone(), status: Status::Connected, ping,
                    delay: start.elapsed().as_millis() as u32, down: None, up: None, kb: None };
                alive.lock().unwrap().push(row.clone());
                self.send(Msg::Row(row));
            }
            self.send(Msg::Progress("Ping + TCP", done.fetch_add(1, Ordering::SeqCst) + 1, ips.len()));
        });
        alive.into_inner().unwrap()
    }

    fn run(&self, app_dir: &Path, ips: Vec<String>) -> Result<(), String> {
        if ips.is_empty() {
            return Err("No IP in the list".into());
        }
        self.send(Msg::Total(ips.len()));
        let url = if self.o.speed { Some(self.down_url()?) } else { None };
        let config = if self.o.use_config {
            let vless = Vless::parse(&self.o.link)?;
            let exe = ensure_xray(app_dir)?;
            check_config(&exe, &vless, &ips[0])?;
            Some((exe, vless))
        } else {
            None
        };
        let mut alive = match &config {
            Some((exe, vless)) => self.connect_config(exe, vless, &ips)?,
            None => self.connect_direct(&ips),
        };
        let Some(url) = url else { return Ok(()) };
        alive.sort_by_key(|r| r.delay);
        alive.truncate(self.o.speed_top);
        let done = AtomicUsize::new(0);
        let error = Mutex::new(None);
        self.send(Msg::Progress("Speed test", 0, alive.len()));
        self.each(&alive, self.o.parallel, |_, r| {
            let mut row = r.clone();
            row.status = Status::Testing;
            self.send(Msg::Row(row.clone()));
            match &config {
                Some((exe, vless)) => match start_xray(exe, vless, std::slice::from_ref(&row.ip)) {
                    Ok(xray) => {
                        match net::socks5(xray.ports[0], &url.host, url.port, CONNECT) {
                            Ok(tcp) => self.download_stalling(tcp, &url, &mut row),
                            Err(_) => row.status = Status::Fail,
                        }
                        if self.o.upload && matches!(row.status, Status::Ok | Status::Slow) && !self.stopped() {
                            self.upload(xray.ports[0], &mut row);
                        }
                    }
                    Err(e) => {
                        row.status = Status::Fail;
                        *error.lock().unwrap() = Some(e);
                    }
                },
                None => match net::connect(&row.ip, self.o.port, CONNECT) {
                    Ok(tcp) => self.download_stalling(tcp, &url, &mut row),
                    Err(_) => row.status = Status::Fail,
                },
            }
            if self.stopped() {
                row.status = Status::Stopped;
            }
            self.send(Msg::Row(row));
            self.send(Msg::Progress("Speed test", done.fetch_add(1, Ordering::SeqCst) + 1, alive.len()));
        });
        match error.into_inner().unwrap() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// The socket waits long for the first byte, then only STALL between chunks.
    fn download_stalling(&self, tcp: std::net::TcpStream, url: &Url, row: &mut Row) {
        row.status = Status::Fail;
        let Ok(control) = tcp.try_clone() else { return };
        let _ = tcp.set_read_timeout(Some(CONNECT));
        let Ok(mut s) = net::wrap(tcp, url) else { return };
        let Ok((status, _)) = net::send(s.as_mut(), url, None) else { return };
        if status == 200 {
            let _ = control.set_read_timeout(Some(STALL));
            self.measure(s.as_mut(), row);
        }
    }
}

/// Starts a test in the background. `list` produces the addresses (it may download or read a file).
pub fn spawn(
    o: Options,
    app_dir: PathBuf,
    list: impl FnOnce(&Sender<Msg>) -> Result<Vec<String>, String> + Send + 'static,
    stop: Arc<AtomicBool>,
    tx: Sender<Msg>,
    wake: impl Fn() + Send + Sync + 'static,
) {
    std::thread::spawn(move || {
        let job = Job { o, stop, tx, wake: Box::new(wake) };
        let result = list(&job.tx).and_then(|ips| job.run(&app_dir, ips));
        job.send(Msg::Done(result));
    });
}
