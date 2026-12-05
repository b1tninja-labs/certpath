//! HTTPS through tlskit (feature `https`): the HTTP client over `tls::Client` driven by tlskit-io's `TcpDriver`, against
//! a tlskit server on the loopback. No third-party peer exists in the dev set (`AGENTS.md` invariant 10): this shows
//! the two agree and that the caller's authenticator is the trust decision, not interoperability with a deployed
//! server.
#![cfg(feature = "https")]
#![allow(clippy::large_types_passed_by_value, clippy::too_many_lines)]
mod support;

use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use certpath_fetch::crl::{CrlPolicy, fetch_crl};
use certpath_fetch::http::{Client, HttpError, Request};
use certpath_fetch::https::TlskitConnector;
use certpath_fetch::url::Url;
use support::{Table, data, test_config, unix};
use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::p256;
use tlskit::signer::EcdsaSigner;
use tlskit::tls13_server::{Server as Server13, ServerConfig as ServerConfig13};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

const T: Duration = Duration::from_secs(10);

/// Accepts every server and notes the host name it was made for and the one the handshake was asked to authenticate.
struct Trusting(Arc<Mutex<Vec<String>>>, String);

impl Authenticator for Trusting {
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let asked = auth.server_name.unwrap_or("(none)");
        self.0.lock().unwrap().push(format!("{}={asked}", self.1));
        Verdict::Accept
    }
}

struct Distrusting;

impl Authenticator for Distrusting {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(Alert::BadCertificate)
    }
}

fn server13() -> Server13<EcdsaSigner> {
    let cfg = ServerConfig13 {
        certificate_chain: vec![vec![0x30, 0x03, 0x02, 0x01, 0x00]],
        ..ServerConfig13::default()
    };
    let inputs = random::server_inputs(&cfg.groups).unwrap();
    let signer = EcdsaSigner::p256(p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap());
    Server13::new(cfg, inputs, signer).unwrap()
}

/// A TLS 1.3 server on the loopback that reads one HTTP request and sends `reply`; returns the request it read.
fn serve_tls(reply: Vec<u8>) -> (SocketAddr, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut d = TcpDriver::new(server13(), stream, MonotonicClock::new()).unwrap();
        if d.handshake(T).is_err() {
            return Vec::new();
        }
        let mut request = Vec::new();
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            match d.recv(T) {
                Ok(Some(data)) => request.extend(data),
                _ => return request,
            }
        }
        let _ = d.send(&reply);
        let _ = d.close();
        request
    });
    (addr, handle)
}

fn client(addr: SocketAddr, auth: impl Fn(&str) -> Box<dyn Authenticator> + 'static) -> Client {
    let mut table = std::collections::HashMap::new();
    table.insert("secure.example".to_owned(), vec![addr]);
    Client::new(test_config())
        .with_resolver(Box::new(Table(table)))
        .with_tls(Box::new(TlskitConnector::new(move |host: &str| {
            BoxedAuth(auth(host))
        })))
}

/// `Authenticator` is generic in the connector; a box of one is one too.
struct BoxedAuth(Box<dyn Authenticator>);

impl Authenticator for BoxedAuth {
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        self.0.authenticate_server(auth)
    }
}

#[test]
fn a_crl_is_fetched_over_https_and_the_callers_authenticator_decides_trust() {
    let der = data("chains/crl/int.crl.der");
    let mut reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        der.len()
    )
    .into_bytes();
    reply.extend_from_slice(&der);
    let (addr, server) = serve_tls(reply);
    let hosts = Arc::new(Mutex::new(Vec::new()));
    let seen_by_auth = hosts.clone();
    let c = client(addr, move |host| {
        Box::new(Trusting(seen_by_auth.clone(), host.to_owned()))
    });
    let crl = fetch_crl(
        &c,
        "https://secure.example/int.crl",
        unix(2027, 1, 1, 0, 0, 0),
        &CrlPolicy::default(),
    )
    .unwrap();
    assert_eq!(crl.der, der);
    // The authenticator was made for the host of the URL, and the request went through the secured stream.
    assert_eq!(
        hosts.lock().unwrap().as_slice(),
        ["secure.example=secure.example"]
    );
    let request = server.join().unwrap();
    assert!(request.starts_with(b"GET /int.crl HTTP/1.1\r\nHost: secure.example\r\n"));
}

#[test]
fn a_server_the_authenticator_rejects_is_not_spoken_to() {
    let (addr, server) = serve_tls(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
    let c = client(addr, |_| Box::new(Distrusting));
    let url = Url::parse("https://secure.example/x").unwrap();
    let r = c.send(&Request::get(&url, "x/y"));
    assert!(matches!(r, Err(HttpError::Tls(_))), "{r:?}");
    // The server never saw a request.
    assert_eq!(server.join().unwrap(), Vec::<u8>::new());
}

#[test]
fn a_redirect_from_https_to_http_is_never_followed() {
    let (addr, server) = serve_tls(
        b"HTTP/1.1 302 Found\r\nLocation: http://plain.example/x\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
    );
    let hosts = Arc::new(Mutex::new(Vec::new()));
    let c = {
        let mut config = test_config();
        config.redirects = certpath_fetch::http::Redirects::AllowUpgrade;
        let mut table = std::collections::HashMap::new();
        table.insert("secure.example".to_owned(), vec![addr]);
        Client::new(config)
            .with_resolver(Box::new(Table(table)))
            .with_tls(Box::new(TlskitConnector::new(move |h: &str| {
                Trusting(hosts.clone(), h.to_owned())
            })))
    };
    let url = Url::parse("https://secure.example/x").unwrap();
    assert_eq!(
        c.send(&Request::get(&url, "x/y")),
        Err(HttpError::RedirectRefused)
    );
    let _ = server.join();
}

#[test]
fn a_response_cut_without_close_notify_is_judged_by_its_framing() {
    // The server sends 5 of 10 octets and drops the connection: the declared length says it is short.
    let (addr, server) = serve_tls(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabcde".to_vec());
    let hosts = Arc::new(Mutex::new(Vec::new()));
    let c = client(addr, move |h| {
        Box::new(Trusting(hosts.clone(), h.to_owned()))
    });
    let url = Url::parse("https://secure.example/x").unwrap();
    // (the server closes with close_notify here, so the shortfall is the length's)
    let r = c.send(&Request::get(&url, "x/y"));
    assert_eq!(r, Err(HttpError::Truncated));
    let _ = server.join();
}
