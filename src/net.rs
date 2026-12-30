//! A very small HTTP client with strict time limits (direct, or through a local SOCKS5 port).
use rustls::pki_types::ServerName;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn parse(s: &str) -> Option<Url> {
        let (scheme, rest) = s.trim().split_once("://")?;
        let tls = match scheme {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let (auth, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match auth.split_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (auth, if tls { 443 } else { 80 }),
        };
        Some(Url { tls, host: host.into(), port, path: path.into() })
    }
}

pub trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

fn tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
            // test builds only: trust one extra certificate
            if let Some(path) = option_env!("IPT_CA") {
                if let Ok(der) = std::fs::read(path) {
                    let _ = roots.add(der.into());
                }
            }
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .expect("TLS versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        })
        .clone()
}

pub fn connect(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let addr: SocketAddr = (host, port)
        .to_socket_addrs()?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address"))?;
    let s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    Ok(s)
}

pub fn socks5(proxy_port: u16, host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let bad = || io::Error::other("socks handshake failed");
    let mut s = connect("127.0.0.1", proxy_port, timeout)?;
    s.write_all(&[5, 1, 0])?;
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello)?;
    if hello != [5, 0] || host.len() > 255 {
        return Err(bad());
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[1] != 0 {
        return Err(bad());
    }
    let skip = match head[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n)?;
            n[0] as usize + 2
        }
        _ => return Err(bad()),
    };
    s.read_exact(&mut vec![0u8; skip])?;
    Ok(s)
}

pub fn wrap(tcp: TcpStream, url: &Url) -> io::Result<Box<dyn Stream>> {
    if !url.tls {
        return Ok(Box::new(tcp));
    }
    let name = ServerName::try_from(url.host.clone()).map_err(io::Error::other)?;
    let conn = rustls::ClientConnection::new(tls_config(), name).map_err(io::Error::other)?;
    Ok(Box::new(rustls::StreamOwned::new(conn, tcp)))
}

/// Sends a request and reads the response head. Returns (status, chunked).
pub fn send(s: &mut dyn Stream, url: &Url, body: Option<&[u8]>) -> io::Result<(u16, bool)> {
    let method = if body.is_some() { "POST" } else { "GET" };
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: IpTester\r\nAccept: */*\r\nConnection: close\r\n",
        url.path, url.host
    );
    if let Some(b) = body {
        head += &format!("Content-Type: application/octet-stream\r\nContent-Length: {}\r\n", b.len());
    }
    head += "\r\n";
    s.write_all(head.as_bytes())?;
    if let Some(b) = body {
        s.write_all(b)?;
    }
    s.flush()?;
    let mut got = Vec::new();
    let mut byte = [0u8; 1];
    let start = Instant::now();
    while !got.ends_with(b"\r\n\r\n") {
        if got.len() > 32_000 || start.elapsed() > Duration::from_secs(15) || s.read(&mut byte)? == 0 {
            return Err(io::Error::other("bad response"));
        }
        got.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
    let status = text.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or_else(|| io::Error::other("bad status"))?;
    Ok((status, text.contains("transfer-encoding: chunked")))
}

fn dechunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = data.windows(2).position(|w| w == b"\r\n") {
        let size = std::str::from_utf8(&data[..i])
            .ok()
            .and_then(|s| usize::from_str_radix(s.split(';').next().unwrap_or("").trim(), 16).ok())
            .unwrap_or(0);
        data = &data[i + 2..];
        if size == 0 || size > data.len() {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = data.get(size + 2..).unwrap_or(&[]);
    }
    out
}

pub fn fetch_text(url: &str) -> Option<String> {
    let url = Url::parse(url)?;
    let tcp = connect(&url.host, url.port, Duration::from_secs(7)).ok()?;
    let mut s = wrap(tcp, &url).ok()?;
    let (status, chunked) = send(s.as_mut(), &url, None).ok()?;
    if status != 200 {
        return None;
    }
    let mut body = Vec::new();
    let mut buf = [0u8; 16384];
    let start = Instant::now();
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
            // some servers close without a TLS goodbye; the JSON check catches truncation
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(_) => return None,
        }
        if body.len() > 4_000_000 || start.elapsed() > Duration::from_secs(15) {
            return None;
        }
    }
    String::from_utf8(if chunked { dechunk(&body) } else { body }).ok()
}

/// Round-trip time of one ICMP echo (Windows only; needs no admin rights).
#[cfg(windows)]
pub fn ping(ip: &str, timeout_ms: u32) -> Option<u32> {
    use std::ffi::c_void;
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn IcmpCreateFile() -> isize;
        fn IcmpCloseHandle(h: isize) -> i32;
        fn IcmpSendEcho(h: isize, dest: u32, data: *const c_void, len: u16, opts: *const c_void, reply: *mut c_void, size: u32, timeout: u32) -> u32;
    }
    let addr: std::net::Ipv4Addr = ip.parse().ok()?;
    let dest = u32::from_ne_bytes(addr.octets());
    let data = [0u8; 32];
    let mut reply = [0u64; 32];
    unsafe {
        let h = IcmpCreateFile();
        if h == -1 {
            return None;
        }
        let n = IcmpSendEcho(h, dest, data.as_ptr().cast(), data.len() as u16, std::ptr::null(), reply.as_mut_ptr().cast(), 256, timeout_ms);
        IcmpCloseHandle(h);
        // ICMP_ECHO_REPLY: address u32, status u32, round-trip u32
        let p = reply.as_ptr().cast::<u32>();
        (n > 0 && *p.add(1) == 0).then(|| *p.add(2))
    }
}

#[cfg(not(windows))]
pub fn ping(_ip: &str, _timeout_ms: u32) -> Option<u32> {
    None
}
