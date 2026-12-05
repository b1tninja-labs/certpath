//! A loopback HTTP server for the tests, written on `std` alone: it reads one request per connection, hands it to a
//! handler, and plays back what the handler says: well-formed responses and hostile ones. Not a library.
#![allow(dead_code, clippy::missing_panics_doc, clippy::must_use_candidate)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use certpath_fetch::http::{Client, Config, Limits, Redirects, Resolver};

/// What a client sent.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub raw_head: Vec<u8>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What the server does with a request.
pub enum Reply {
    /// Write these octets and close.
    Raw(Vec<u8>),
    /// Write these octets one at a time, `every` apart, then close.
    Drip(Vec<u8>, Duration),
    /// Write the head, then `chunk` again and again until the client goes away.
    Endless(Vec<u8>, Vec<u8>),
    /// Read the request and say nothing, until the test ends.
    Stall,
    /// Close the connection without a byte.
    Close,
}

pub struct Server {
    pub addr: SocketAddr,
    pub log: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl Server {
    pub fn start(handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);
        let accept = {
            let (stop, log) = (stop.clone(), log.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let (stop, log, handler) = (stop.clone(), log.clone(), handler.clone());
                            std::thread::spawn(move || serve(stream, &*handler, &log, &stop));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
            })
        };
        Self {
            addr,
            log,
            stop,
            accept: Some(accept),
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://test.example:{}{path}", self.addr.port())
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.log.lock().unwrap().clone()
    }

    /// A resolver mapping every name to this server.
    pub fn resolver(&self) -> Box<dyn Resolver> {
        Box::new(Map(self.addr))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept.take() {
            let _ = h.join();
        }
    }
}

struct Map(SocketAddr);

impl Resolver for Map {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![self.0])
    }
}

/// A resolver with a fixed table; unknown names do not resolve.
pub struct Table(pub HashMap<String, Vec<SocketAddr>>);

impl Resolver for Table {
    fn resolve(&self, host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        self.0
            .get(host)
            .cloned()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
    }
}

fn serve(
    mut stream: TcpStream,
    handler: &(dyn Fn(&Seen) -> Reply + Send + Sync),
    log: &Mutex<Vec<Seen>>,
    stop: &AtomicBool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Some(seen) = read_request(&mut stream) else {
        return;
    };
    log.lock().unwrap().push(seen.clone());
    match handler(&seen) {
        Reply::Raw(bytes) => {
            let _ = stream.write_all(&bytes);
            let _ = stream.flush();
        }
        Reply::Drip(bytes, every) => {
            for b in bytes {
                if stop.load(Ordering::SeqCst) || stream.write_all(&[b]).is_err() {
                    return;
                }
                let _ = stream.flush();
                std::thread::sleep(every);
            }
        }
        Reply::Endless(head, chunk) => {
            if stream.write_all(&head).is_err() {
                return;
            }
            while !stop.load(Ordering::SeqCst) {
                if stream.write_all(&chunk).is_err() {
                    return;
                }
            }
        }
        Reply::Stall => {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        Reply::Close => {}
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Seen> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > 65_536 {
            return None;
        }
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let target = first.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_owned(), v.trim().to_owned()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(length);
    Some(Seen {
        method,
        target,
        headers,
        body,
        raw_head: buf[..head_end].to_vec(),
    })
}

/// `HTTP/1.1 200 OK` with the given content type, `Content-Length` and body.
pub fn ok(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}

/// A response with the given status line and header lines (each without CRLF) and a body with its length.
pub fn response(status: &str, headers: &[&str], body: &[u8]) -> Vec<u8> {
    let mut v = format!("HTTP/1.1 {status}\r\n").into_bytes();
    for h in headers {
        v.extend_from_slice(h.as_bytes());
        v.extend_from_slice(b"\r\n");
    }
    v.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    v.extend_from_slice(body);
    v
}

/// A redirect.
pub fn redirect(status: u16, location: &str) -> Vec<u8> {
    response(
        &format!("{status} Moved"),
        &[&format!("Location: {location}")],
        b"",
    )
}

/// Short limits and loopback allowed: the client a test uses against a [`Server`].
pub fn test_config() -> Config {
    Config {
        limits: Limits {
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            total_timeout: Duration::from_secs(5),
            ..Limits::default()
        },
        redirects: Redirects::SameScheme,
        allow_non_global: true,
        ..Config::default()
    }
}

pub fn client_for(server: &Server) -> Client {
    Client::new(test_config()).with_resolver(server.resolver())
}

/// Seconds since the epoch of a UTC date and time (days from civil, proleptic Gregorian).
pub fn unix(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + hh * 3600 + mm * 60 + ss
}

/// A file of `tests/data` of the core crate.
pub fn data(path: &str) -> Vec<u8> {
    let full = format!("{}/../../tests/data/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&full).unwrap_or_else(|e| panic!("{full}: {e}"))
}

/// A server whose answers are filled in after it has started: a certificate names the port it will be fetched from,
/// so the certificates are built after the server and the answers after the certificates. An unknown path is a 404.
pub struct Routed {
    pub server: Server,
    routes: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl Routed {
    pub fn start() -> Self {
        let routes: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let table = routes.clone();
        let server = Server::start(move |seen| match table.lock().unwrap().get(&seen.target) {
            Some(raw) => Reply::Raw(raw.clone()),
            None => Reply::Raw(response(
                "404 Not Found",
                &["Content-Type: text/plain"],
                b"no",
            )),
        });
        Self { server, routes }
    }

    /// The URL of `path` on this server.
    pub fn url(&self, path: &str) -> String {
        self.server.url(path)
    }

    /// Answer `path` with these exact octets.
    pub fn serve_raw(&self, path: &str, raw: Vec<u8>) {
        self.routes.lock().unwrap().insert(path.to_owned(), raw);
    }

    /// Answer `path` with 200 and this content type and body.
    pub fn serve(&self, path: &str, content_type: &str, body: &[u8]) {
        self.serve_raw(path, ok(content_type, body));
    }

    pub fn client(&self) -> Client {
        client_for(&self.server)
    }
}
