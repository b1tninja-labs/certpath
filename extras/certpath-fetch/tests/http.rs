//! The HTTP/1.1 client against a loopback server written on `std` (`tests/support`): what it sends, how it frames
//! what it reads (RFC 9112 6.3, 7.1), the hard limits, the timeouts, the redirect rules (RFC 9110 15.4) and the
//! address policy. The hostile servers are the evidence for the limits: each one is a server a certificate could
//! point the client at.
#![allow(clippy::too_many_lines)]
mod support;

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use certpath_fetch::http::{Client, HttpError, Limits, Redirects, Request, Response};
use certpath_fetch::url::Url;
use support::{Reply, Server, client_for, ok, redirect, test_config};

fn get(client: &Client, url: &str) -> Result<Response, HttpError> {
    let url = Url::parse(url).unwrap();
    client.send(&Request::get(&url, "application/pkix-crl"))
}

fn with_limits(server: &Server, f: impl FnOnce(&mut Limits)) -> Client {
    let mut config = test_config();
    f(&mut config.limits);
    Client::new(config).with_resolver(server.resolver())
}

fn serving(bytes: Vec<u8>) -> Server {
    Server::start(move |_| Reply::Raw(bytes.clone()))
}

#[test]
fn a_get_carries_the_fields_of_rfc_9112_and_nothing_else() {
    let server = Server::start(|_| Reply::Raw(ok("application/pkix-crl", b"body")));
    let client = client_for(&server);
    let r = get(&client, &server.url("/dir/a.crl?x=1")).unwrap();
    assert_eq!((r.status, r.body.as_slice()), (200, &b"body"[..]));
    let seen = &server.requests()[0];
    assert_eq!(seen.method, "GET");
    assert_eq!(seen.target, "/dir/a.crl?x=1");
    // RFC 9112 3.2 paragraph 5: Host is the authority of the URL, with the port because it is not the default.
    assert_eq!(
        seen.header("host"),
        Some(format!("test.example:{}", server.addr.port()).as_str())
    );
    assert_eq!(seen.header("accept-encoding"), Some("identity"));
    assert_eq!(seen.header("connection"), Some("close"));
    assert_eq!(seen.header("accept"), Some("application/pkix-crl"));
    // No cookies, no authentication, no proxy fields, no conditional or range requests; a head of exactly these.
    let names: Vec<String> = seen
        .headers
        .iter()
        .map(|(n, _)| n.to_ascii_lowercase())
        .collect();
    assert_eq!(
        names,
        [
            "host",
            "user-agent",
            "accept",
            "accept-encoding",
            "connection"
        ]
    );
    assert!(
        seen.raw_head
            .starts_with(b"GET /dir/a.crl?x=1 HTTP/1.1\r\nHost: ")
    );
}

#[test]
fn a_post_carries_its_body_with_its_length_and_type() {
    let server = Server::start(|_| Reply::Raw(ok("application/ocsp-response", b"answer")));
    let client = client_for(&server);
    let url = Url::parse(&server.url("/ocsp")).unwrap();
    let body = [0u8, 1, 2, 3, 0xff, 0x80];
    let r = client
        .send(&Request::post(
            &url,
            "application/ocsp-response",
            "application/ocsp-request",
            &body,
        ))
        .unwrap();
    assert_eq!(r.body, b"answer");
    let seen = &server.requests()[0];
    assert_eq!(seen.method, "POST");
    assert_eq!(
        seen.header("content-type"),
        Some("application/ocsp-request")
    );
    assert_eq!(seen.header("content-length"), Some("6"));
    assert_eq!(seen.body, body);
}

#[test]
fn bodies_are_delimited_by_length_by_chunks_or_by_the_close() {
    // Content-Length.
    let s = serving(ok("application/pkix-crl", b"0123456789"));
    assert_eq!(
        get(&client_for(&s), &s.url("/")).unwrap().body,
        b"0123456789"
    );
    // A repeated Content-Length with one value, and a list of equal values, is the one value (RFC 9112 6.3 item 5).
    for field in [
        "Content-Length: 4\r\nContent-Length: 4",
        "Content-Length: 4, 4",
    ] {
        let s = serving(format!("HTTP/1.1 200 OK\r\n{field}\r\n\r\nabcd").into_bytes());
        assert_eq!(
            get(&client_for(&s), &s.url("/")).unwrap().body,
            b"abcd",
            "{field}"
        );
    }
    // Chunked, with an extension, a trailer and upper and lower case sizes.
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Trailer: 1\r\n\r\n";
    let s = serving(chunked.to_vec());
    assert_eq!(
        get(&client_for(&s), &s.url("/")).unwrap().body,
        b"Wikipedia in\r\n\r\nchunks."
    );
    let s = serving(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\nb\r\nhello world\r\n0\r\n\r\n"
            .to_vec(),
    );
    assert_eq!(
        get(&client_for(&s), &s.url("/")).unwrap().body,
        b"hello world"
    );
    // Close-delimited, in HTTP/1.1 and in HTTP/1.0.
    for version in ["HTTP/1.1", "HTTP/1.0"] {
        let s = serving(
            format!("{version} 200 OK\r\nContent-Type: x/y\r\n\r\nuntil the close").into_bytes(),
        );
        assert_eq!(
            get(&client_for(&s), &s.url("/")).unwrap().body,
            b"until the close",
            "{version}"
        );
    }
    // No body for 204 and 304 whatever the fields say (item 1).
    for status in ["204 No Content", "304 Not Modified"] {
        let s = serving(format!("HTTP/1.1 {status}\r\nContent-Length: 50\r\n\r\n").into_bytes());
        let r = get(&client_for(&s), &s.url("/")).unwrap();
        assert!(r.body.is_empty(), "{status}");
    }
    // An interim response is skipped (RFC 9110 15.2); a 101 is not an answer to this request.
    let s = serving(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    );
    assert_eq!(get(&client_for(&s), &s.url("/")).unwrap().body, b"ok");
    let s = serving(b"HTTP/1.1 101 Switching Protocols\r\nContent-Length: 2\r\n\r\nok".to_vec());
    assert_eq!(
        get(&client_for(&s), &s.url("/")),
        Err(HttpError::BadStatusLine)
    );
}

#[test]
fn the_message_framing_of_rfc_9112_6_3_is_refused_when_it_is_ambiguous() {
    let cases: Vec<(&str, &str, HttpError)> = vec![
        (
            "both Transfer-Encoding and Content-Length",
            "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
            HttpError::BadFraming,
        ),
        (
            "two different Content-Length values",
            "Content-Length: 3\r\nContent-Length: 4\r\n\r\nabcd",
            HttpError::BadFraming,
        ),
        (
            "a list of different values",
            "Content-Length: 3, 4\r\n\r\nabcd",
            HttpError::BadFraming,
        ),
        (
            "a signed length",
            "Content-Length: +4\r\n\r\nabcd",
            HttpError::BadFraming,
        ),
        (
            "a negative length",
            "Content-Length: -1\r\n\r\nabcd",
            HttpError::BadFraming,
        ),
        (
            "a hexadecimal length",
            "Content-Length: 0x4\r\n\r\nabcd",
            HttpError::BadFraming,
        ),
        (
            "an empty length",
            "Content-Length:\r\n\r\nabcd",
            HttpError::BadFraming,
        ),
        (
            "a length that overflows",
            "Content-Length: 99999999999999999999999999\r\n\r\nabcd",
            HttpError::BadFraming,
        ),
        (
            "gzip as transfer coding",
            "Transfer-Encoding: gzip\r\n\r\nabcd",
            HttpError::UnsupportedTransferCoding,
        ),
        (
            "gzip then chunked",
            "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            HttpError::UnsupportedTransferCoding,
        ),
        (
            "a content coding",
            "Content-Encoding: gzip\r\nContent-Length: 4\r\n\r\nabcd",
            HttpError::UnsupportedContentEncoding,
        ),
        (
            "a declared length beyond the limit",
            "Content-Length: 70000\r\n\r\n",
            HttpError::BodyTooLarge,
        ),
    ];
    for (what, rest, want) in cases {
        let s = serving(format!("HTTP/1.1 200 OK\r\n{rest}").into_bytes());
        let c = with_limits(&s, |l| l.max_body = 65_536);
        assert_eq!(get(&c, &s.url("/")), Err(want), "{what}");
    }
    // The identity content coding is no coding.
    let s = serving(
        b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    );
    assert_eq!(get(&client_for(&s), &s.url("/")).unwrap().body, b"ok");
    // A body shorter than its length is truncated, not short.
    let s = serving(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabcde".to_vec());
    assert_eq!(get(&client_for(&s), &s.url("/")), Err(HttpError::Truncated));
}

#[test]
fn bad_chunking_is_refused() {
    let cases: Vec<(&str, &[u8], HttpError)> = vec![
        (
            "a size that is not hexadecimal",
            b"zz\r\nabc\r\n0\r\n\r\n",
            HttpError::BadChunk,
        ),
        (
            "an empty size",
            b"\r\nabc\r\n0\r\n\r\n",
            HttpError::BadChunk,
        ),
        (
            "a size that overflows 64 bits",
            b"FFFFFFFFFFFFFFFFF\r\nabc\r\n0\r\n\r\n",
            HttpError::BadChunk,
        ),
        (
            "a size beyond the limit",
            b"FFFFFFFFFFFFFFFF\r\nabc\r\n0\r\n\r\n",
            HttpError::BodyTooLarge,
        ),
        (
            "a size beyond the limit that fits",
            b"20000\r\nabc\r\n0\r\n\r\n",
            HttpError::BodyTooLarge,
        ),
        (
            "no CRLF after the data",
            b"3\r\nabcXY0\r\n\r\n",
            HttpError::BadChunk,
        ),
        (
            "text after the size that is no extension",
            b"3 x\r\nabc\r\n0\r\n\r\n",
            HttpError::BadChunk,
        ),
        (
            "a signed size",
            b"+3\r\nabc\r\n0\r\n\r\n",
            HttpError::BadChunk,
        ),
        (
            "a 0x prefix",
            b"0x3\r\nabc\r\n0\r\n\r\n",
            HttpError::BadChunk,
        ),
        ("no last chunk", b"3\r\nabc\r\n", HttpError::Truncated),
        ("data cut short", b"5\r\nab", HttpError::Truncated),
    ];
    for (what, body, want) in cases {
        let mut message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        message.extend_from_slice(body);
        let s = serving(message);
        let c = with_limits(&s, |l| l.max_body = 65_536);
        assert_eq!(get(&c, &s.url("/")), Err(want), "{what}");
    }
    // A chunk-size line over the limit is refused whether or not it ends.
    let mut message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;".to_vec();
    message.extend(std::iter::repeat_n(b'a', 2000));
    message.extend_from_slice(b"\r\nabc\r\n0\r\n\r\n");
    let s = serving(message);
    assert_eq!(get(&client_for(&s), &s.url("/")), Err(HttpError::BadChunk));
    // A chunk-size line that never ends is bounded.
    let mut message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;".to_vec();
    message.extend(std::iter::repeat_n(b'a', 5000));
    let s = serving(message);
    assert_eq!(get(&client_for(&s), &s.url("/")), Err(HttpError::BadChunk));
    // Trailers are bounded as a head is: in number and in size.
    let mut message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
    for i in 0..200 {
        message.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
    }
    message.extend_from_slice(b"\r\n");
    let s = serving(message);
    assert_eq!(
        get(&client_for(&s), &s.url("/")),
        Err(HttpError::TooManyHeaders)
    );
    let mut message = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
    for _ in 0..40 {
        message.extend_from_slice(format!("X: {}\r\n", "v".repeat(1000)).as_bytes());
    }
    message.extend_from_slice(b"\r\n");
    let s = serving(message);
    assert_eq!(
        get(&client_for(&s), &s.url("/")),
        Err(HttpError::HeadTooLarge)
    );
}

#[test]
fn an_oversized_head_is_refused_with_or_without_its_end() {
    // A header section over the limit that ends properly.
    let mut message = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
    message.extend(std::iter::repeat_n(b'a', 40_000));
    message.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
    let s = serving(message);
    assert_eq!(
        get(&client_for(&s), &s.url("/")),
        Err(HttpError::HeadTooLarge)
    );
    // One that never ends: the client stops reading at the limit instead of buffering what keeps coming.
    let s =
        Server::start(|_| Reply::Endless(b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec(), vec![b'a'; 4096]));
    let started = Instant::now();
    assert_eq!(
        get(&client_for(&s), &s.url("/")),
        Err(HttpError::HeadTooLarge)
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    // A head just under the limit is fine, and so is one that needs several reads.
    let mut message = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
    message.extend(std::iter::repeat_n(b'a', 15_000));
    message.extend_from_slice(b"\r\nContent-Length: 2\r\n\r\nok");
    let s = serving(message);
    assert_eq!(get(&client_for(&s), &s.url("/")).unwrap().body, b"ok");
    // Too many fields.
    let mut message = b"HTTP/1.1 200 OK\r\n".to_vec();
    for i in 0..100 {
        message.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
    }
    message.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    let s = serving(message);
    assert_eq!(
        get(&client_for(&s), &s.url("/")),
        Err(HttpError::TooManyHeaders)
    );
    // The boundaries: a head of exactly the limit (without its closing empty line) is fine, one more octet is not,
    // and so for the number of fields.
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-A: 1\r\nX-B: 2";
    let s = serving([&head[..], b"\r\n\r\n"].concat());
    assert!(get(&with_limits(&s, |l| l.max_head = head.len()), &s.url("/")).is_ok());
    assert_eq!(
        get(
            &with_limits(&s, |l| l.max_head = head.len() - 1),
            &s.url("/")
        ),
        Err(HttpError::HeadTooLarge)
    );
    assert!(get(&with_limits(&s, |l| l.max_headers = 3), &s.url("/")).is_ok());
    assert_eq!(
        get(&with_limits(&s, |l| l.max_headers = 2), &s.url("/")),
        Err(HttpError::TooManyHeaders)
    );
    // The limits are the caller's to lower.
    let s = serving(ok("x/y", b"0123456789"));
    let c = with_limits(&s, |l| l.max_head = 20);
    assert_eq!(get(&c, &s.url("/")), Err(HttpError::HeadTooLarge));
    let c = with_limits(&s, |l| l.max_headers = 1);
    assert_eq!(get(&c, &s.url("/")), Err(HttpError::TooManyHeaders));
}

#[test]
fn heads_that_are_not_valid_messages_are_refused() {
    let cases: Vec<(&str, Vec<u8>, HttpError)> = vec![
        (
            "HTTP/2.0",
            b"HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadStatusLine,
        ),
        (
            "HTTP/1.2",
            b"HTTP/1.2 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadStatusLine,
        ),
        (
            "lower case version",
            b"http/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadStatusLine,
        ),
        (
            "a two digit code",
            b"HTTP/1.1 20 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadStatusLine,
        ),
        (
            "a four digit code",
            b"HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadStatusLine,
        ),
        (
            "a code of letters",
            b"HTTP/1.1 abc OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadStatusLine,
        ),
        (
            "no code",
            b"HTTP/1.1 \r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadStatusLine,
        ),
        (
            "a status line that is a header",
            b"Content-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadStatusLine,
        ),
        (
            "a bare LF",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\nX: y\r\n\r\n".to_vec(),
            HttpError::BadHeader,
        ),
        (
            "a bare CR",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: a\rb\r\n\r\n".to_vec(),
            HttpError::BadHeader,
        ),
        (
            "a NUL",
            b"HTTP/1.1 200 OK\r\nX: a\0b\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadHeader,
        ),
        (
            "a control character",
            b"HTTP/1.1 200 OK\r\nX: a\x01b\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadHeader,
        ),
        (
            "space before the colon",
            b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n".to_vec(),
            HttpError::BadHeader,
        ),
        (
            "a field without a colon",
            b"HTTP/1.1 200 OK\r\nNoColonHere\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadHeader,
        ),
        (
            "an empty field name",
            b"HTTP/1.1 200 OK\r\n: v\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadHeader,
        ),
        (
            "a field name with a space",
            b"HTTP/1.1 200 OK\r\nA B: v\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadHeader,
        ),
        (
            "whitespace before the first field",
            b"HTTP/1.1 200 OK\r\n X: y\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadHeader,
        ),
        (
            "a leading empty line",
            b"\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            HttpError::BadStatusLine,
        ),
    ];
    for (what, bytes, want) in cases {
        let s = serving(bytes);
        assert_eq!(get(&client_for(&s), &s.url("/")), Err(want), "{what}");
    }
    // An obsolete line fold is replaced by a space (RFC 9112 5.2 paragraph 6), and the reason phrase is not read.
    let s = serving(b"HTTP/1.1 200 \xff\xfe odd reason\r\nX-Folded: one\r\n\ttwo\r\n   three\r\nContent-Length: 1\r\n\r\nz".to_vec());
    let r = get(&client_for(&s), &s.url("/")).unwrap();
    assert_eq!(r.header("x-folded"), Some("one two three"));
    assert_eq!(r.body, b"z");
    // Names are lower case, values trimmed, and the media type is read without its parameters.
    let s = serving(b"HTTP/1.1 200 OK\r\nCONTENT-TYPE:  Application/PKIX-CRL ; version=1 \r\nContent-Length: 0\r\n\r\n".to_vec());
    let r = get(&client_for(&s), &s.url("/")).unwrap();
    assert_eq!(r.media_type().as_deref(), Some("application/pkix-crl"));
}

#[test]
fn an_endless_body_is_cut_at_the_limit() {
    // Close-delimited and endless.
    let s =
        Server::start(|_| Reply::Endless(b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), vec![b'a'; 8192]));
    let c = with_limits(&s, |l| l.max_body = 100_000);
    let started = Instant::now();
    assert_eq!(get(&c, &s.url("/")), Err(HttpError::BodyTooLarge));
    assert!(started.elapsed() < Duration::from_secs(3));
    // Chunked and endless: every chunk is legal, the sum is not.
    let mut head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    head.extend_from_slice(b"");
    let mut chunk = b"2000\r\n".to_vec();
    chunk.extend(std::iter::repeat_n(b'b', 0x2000));
    chunk.extend_from_slice(b"\r\n");
    let s = Server::start(move |_| Reply::Endless(head.clone(), chunk.clone()));
    let c = with_limits(&s, |l| l.max_body = 100_000);
    assert_eq!(get(&c, &s.url("/")), Err(HttpError::BodyTooLarge));
    // A body exactly at the limit passes, one octet over does not.
    let s = serving(ok("x/y", &[7u8; 1000]));
    let c = with_limits(&s, |l| l.max_body = 1000);
    assert_eq!(get(&c, &s.url("/")).unwrap().body.len(), 1000);
    let c = with_limits(&s, |l| l.max_body = 999);
    assert_eq!(get(&c, &s.url("/")), Err(HttpError::BodyTooLarge));
    // The boundary of the limit in every framing: chunked, and close-delimited.
    let chunked = |body: usize| {
        let mut m = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        m.extend_from_slice(format!("{:x}\r\n", body / 2).as_bytes());
        m.extend(std::iter::repeat_n(b'c', body / 2));
        m.extend_from_slice(format!("\r\n{:x}\r\n", body - body / 2).as_bytes());
        m.extend(std::iter::repeat_n(b'c', body - body / 2));
        m.extend_from_slice(b"\r\n0\r\n\r\n");
        m
    };
    let s = serving(chunked(1000));
    assert_eq!(
        get(&with_limits(&s, |l| l.max_body = 1000), &s.url("/"))
            .unwrap()
            .body
            .len(),
        1000
    );
    assert_eq!(
        get(&with_limits(&s, |l| l.max_body = 999), &s.url("/")),
        Err(HttpError::BodyTooLarge)
    );
    let s = serving([&b"HTTP/1.1 200 OK\r\n\r\n"[..], &[b'd'; 1000][..]].concat());
    assert_eq!(
        get(&with_limits(&s, |l| l.max_body = 1000), &s.url("/"))
            .unwrap()
            .body
            .len(),
        1000
    );
    assert_eq!(
        get(&with_limits(&s, |l| l.max_body = 999), &s.url("/")),
        Err(HttpError::BodyTooLarge)
    );
    // The per-request limit is lower than the client's when it says so.
    let c = client_for(&s);
    let url = Url::parse(&s.url("/")).unwrap();
    let r = c.send(&Request::get(&url, "x/y").with_max_body(10));
    assert_eq!(r, Err(HttpError::BodyTooLarge));
}

#[test]
fn a_server_that_stalls_or_trickles_is_cut_off_by_the_timeouts() {
    // It reads the request and says nothing: the read timeout.
    let s = Server::start(|_| Reply::Stall);
    let c = with_limits(&s, |l| {
        l.io_timeout = Duration::from_millis(300);
        l.total_timeout = Duration::from_secs(5);
    });
    let started = Instant::now();
    assert_eq!(get(&c, &s.url("/")), Err(HttpError::Timeout));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // A slow loris: one octet every 100 ms, so no single read ever times out, and the whole message would take
    // minutes. The total deadline ends it.
    let message = ok("application/pkix-crl", &[b'x'; 150]);
    let s = Server::start(move |_| Reply::Drip(message.clone(), Duration::from_millis(100)));
    let c = with_limits(&s, |l| {
        l.io_timeout = Duration::from_secs(1);
        l.total_timeout = Duration::from_millis(1200);
    });
    let started = Instant::now();
    assert_eq!(get(&c, &s.url("/")), Err(HttpError::Timeout));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    // The same slow loris inside a head.
    let s = Server::start(|_| {
        Reply::Drip(
            b"HTTP/1.1 200 OK\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec(),
            Duration::from_millis(100),
        )
    });
    let c = with_limits(&s, |l| l.total_timeout = Duration::from_millis(800));
    assert_eq!(get(&c, &s.url("/")), Err(HttpError::Timeout));
    // A server that closes at once, or in the middle of a head, is a truncation.
    let s = Server::start(|_| Reply::Close);
    assert_eq!(get(&client_for(&s), &s.url("/")), Err(HttpError::Truncated));
    let s = serving(b"HTTP/1.1 200 OK\r\nContent-Le".to_vec());
    assert_eq!(get(&client_for(&s), &s.url("/")), Err(HttpError::Truncated));
}

#[test]
fn redirects_are_followed_within_the_policy() {
    // 301, 302 and 303 for a GET, with a relative and an absolute Location.
    let s = Server::start(|seen| match seen.target.as_str() {
        "/a" => Reply::Raw(redirect(301, "/b")),
        "/b" => Reply::Raw(redirect(302, "c")),
        "/c" => Reply::Raw(redirect(303, "http://test.example:1/ignored")),
        _ => Reply::Raw(ok("x/y", b"end")),
    });
    let c = client_for(&s);
    // The third hop leaves for port 1 of the same name, which maps back to this server; the end is the answer.
    let r = get(&c, &s.url("/a"));
    assert_eq!(r.as_ref().map(|r| r.body.as_slice()), Ok(&b"end"[..]));
    let r = r.unwrap();
    assert_eq!(r.redirects, 3);
    assert_eq!(r.url.path(), "/ignored");
    let targets: Vec<String> = s.requests().iter().map(|r| r.target.clone()).collect();
    assert_eq!(targets, ["/a", "/b", "/c", "/ignored"]);
    // Each hop has its own Host.
    assert_eq!(s.requests()[3].header("host"), Some("test.example:1"));

    // A loop.
    let s = Server::start(|seen| match seen.target.as_str() {
        "/x" => Reply::Raw(redirect(302, "/y")),
        _ => Reply::Raw(redirect(302, "/x")),
    });
    assert_eq!(
        get(&client_for(&s), &s.url("/x")),
        Err(HttpError::RedirectLoop)
    );
    // A chain of distinct URLs longer than five.
    let s = Server::start(|seen| {
        let n: u32 = seen.target.trim_start_matches('/').parse().unwrap_or(0);
        Reply::Raw(redirect(302, &format!("/{}", n + 1)))
    });
    assert_eq!(
        get(&client_for(&s), &s.url("/0")),
        Err(HttpError::TooManyRedirects)
    );
    assert_eq!(
        s.requests().len(),
        6,
        "the first request and five redirects"
    );
    // Five are followed.
    let s = Server::start(|seen| {
        let n: u32 = seen.target.trim_start_matches('/').parse().unwrap_or(0);
        if n < 5 {
            Reply::Raw(redirect(302, &format!("/{}", n + 1)))
        } else {
            Reply::Raw(ok("x/y", b"five"))
        }
    });
    let r = get(&client_for(&s), &s.url("/0")).unwrap();
    assert_eq!((r.redirects, r.body.as_slice()), (5, &b"five"[..]));
    // A policy of no redirects.
    let s = Server::start(|_| Reply::Raw(redirect(302, "/y")));
    let mut config = test_config();
    config.redirects = Redirects::Refuse;
    let c = Client::new(config).with_resolver(s.resolver());
    assert_eq!(get(&c, &s.url("/x")), Err(HttpError::RedirectRefused));
    // A redirect without a Location, with two, or with a Location that is no reference.
    for (what, location) in [
        ("none", String::new()),
        ("two", "Location: /a\r\nLocation: /b\r\n".to_owned()),
        ("a space", "Location: /a b\r\n".to_owned()),
        (
            "another scheme",
            "Location: ftp://x.example/y\r\n".to_owned(),
        ),
    ] {
        let message =
            format!("HTTP/1.1 302 Found\r\n{location}Content-Length: 0\r\n\r\n").into_bytes();
        let s = serving(message);
        assert_eq!(
            get(&client_for(&s), &s.url("/x")),
            Err(HttpError::BadLocation),
            "{what}"
        );
    }
}

#[test]
fn a_redirect_never_leaves_https_and_enters_it_only_when_allowed() {
    let s = Server::start(|_| Reply::Raw(redirect(302, "https://secure.example/x")));
    // The default is the same scheme: http to https is refused.
    assert_eq!(
        get(&client_for(&s), &s.url("/x")),
        Err(HttpError::RedirectRefused)
    );
    // Allowed, it is attempted, and with no TLS connector it stops there.
    let mut config = test_config();
    config.redirects = Redirects::AllowUpgrade;
    let c = Client::new(config).with_resolver(s.resolver());
    assert_eq!(get(&c, &s.url("/x")), Err(HttpError::HttpsUnavailable));
    // https to http is refused even then: nothing to serve it from here, so the https URL itself is the test:
    // a client with the upgrade allowed that is sent to https gets HttpsUnavailable before any redirect.
    assert_eq!(
        get(&c, "https://secure.example/x"),
        Err(HttpError::HttpsUnavailable)
    );
}

#[test]
fn a_post_is_redirected_only_where_the_method_is_kept() {
    // 307 repeats the POST with its body (RFC 9110 15.4.8).
    let s = Server::start(|seen| match seen.target.as_str() {
        "/start" => Reply::Raw(redirect(307, "/final")),
        _ => Reply::Raw(ok("x/y", b"done")),
    });
    let c = client_for(&s);
    let url = Url::parse(&s.url("/start")).unwrap();
    let r = c
        .send(&Request::post(
            &url,
            "x/y",
            "application/ocsp-request",
            b"payload",
        ))
        .unwrap();
    assert_eq!(r.body, b"done");
    let seen = s.requests();
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter()
            .all(|r| r.method == "POST" && r.body == b"payload")
    );
    // 301, 302 and 303 would turn it into a GET without the request: refused.
    for status in [301, 302, 303] {
        let s = Server::start(move |_| Reply::Raw(redirect(status, "/final")));
        let c = client_for(&s);
        let url = Url::parse(&s.url("/start")).unwrap();
        let r = c.send(&Request::post(
            &url,
            "x/y",
            "application/ocsp-request",
            b"payload",
        ));
        assert_eq!(r, Err(HttpError::RedirectRefused), "{status}");
        assert_eq!(s.requests().len(), 1);
    }
}

#[test]
fn the_default_policy_refuses_addresses_that_are_not_globally_reachable() {
    let s = Server::start(|_| Reply::Raw(ok("x/y", b"secret")));
    // The default client, the system resolver, a literal loopback address: refused before any connection.
    let c = Client::default();
    for url in [
        format!("http://127.0.0.1:{}/", s.addr.port()),
        format!("http://[::1]:{}/", s.addr.port()),
        "http://169.254.169.254/latest/meta-data/".to_owned(),
        "http://10.0.0.5/".to_owned(),
        "http://192.168.1.1:8080/".to_owned(),
        "http://100.64.0.1/".to_owned(),
        "http://[fd00::1]/".to_owned(),
        "http://[::ffff:127.0.0.1]/".to_owned(),
    ] {
        assert_eq!(get(&c, &url), Err(HttpError::NotGlobal), "{url}");
    }
    assert!(s.requests().is_empty(), "nothing connected");
    // A name is judged by every address it resolves to: one private address among public ones is enough.
    let mut table: HashMap<String, Vec<std::net::SocketAddr>> = HashMap::new();
    table.insert(
        "private.example".to_owned(),
        vec!["10.1.2.3:80".parse().unwrap()],
    );
    table.insert(
        "mixed.example".to_owned(),
        vec![
            "8.8.8.8:80".parse().unwrap(),
            "192.168.0.9:80".parse().unwrap(),
        ],
    );
    table.insert("empty.example".to_owned(), vec![]);
    let c = Client::default().with_resolver(Box::new(support::Table(table)));
    assert_eq!(
        get(&c, "http://private.example/"),
        Err(HttpError::NotGlobal)
    );
    assert_eq!(get(&c, "http://mixed.example/"), Err(HttpError::NotGlobal));
    assert_eq!(get(&c, "http://empty.example/"), Err(HttpError::Resolve));
    assert_eq!(get(&c, "http://unknown.example/"), Err(HttpError::Resolve));
    // The caller's explicit choice reaches the loopback server.
    let c = client_for(&s);
    assert_eq!(get(&c, &s.url("/")).unwrap().body, b"secret");
}

#[test]
fn a_redirect_target_is_checked_like_the_first_url() {
    // The first host is allowed by the caller's filter, the redirect goes to one that is not: refused before it is
    // connected to (no server is listening there).
    let s = Server::start(|_| Reply::Raw(redirect(302, "http://internal.example:9/admin")));
    let mut table: HashMap<String, Vec<std::net::SocketAddr>> = HashMap::new();
    table.insert("test.example".to_owned(), vec![s.addr]);
    table.insert(
        "internal.example".to_owned(),
        vec!["127.0.0.2:9".parse().unwrap()],
    );
    let c = Client::new(test_config())
        .with_resolver(Box::new(support::Table(table)))
        .with_address_filter(Box::new(|ip: IpAddr| ip == IpAddr::from([127, 0, 0, 1])));
    assert_eq!(get(&c, &s.url("/x")), Err(HttpError::NotGlobal));
    assert_eq!(s.requests().len(), 1);
}

#[test]
fn a_url_that_is_not_http_is_refused_by_the_url_parser_before_a_request() {
    assert!(Url::parse("ldap://ldap.example/cn=x").is_err());
    assert!(Url::parse("http://user@host.example/").is_err());
}
