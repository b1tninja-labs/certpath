//! The OCSP request and its transport (RFC 6960 4.1.1, A.1, A.2; RFC 9919 3.1.1, 6; RFC 9654 2.1): the request is
//! compared byte for byte with the ones Git's OpenSSL 3.5.6 built for the same certificates
//! (`tests/data/ocsp/req-*.der`, `docs/notes/oracles.md`), and the `GET` form with the example of RFC 9919 6.
#![allow(
    clippy::items_after_statements,
    clippy::assert_is_empty,
    clippy::large_types_passed_by_value
)]
mod support;

#[path = "../../../tests/common/mod.rs"]
mod common;

use certpath::CertView;
use certpath_fetch::http::{Client, Config, HttpError, Limits};
use certpath_fetch::ocsp::{
    CertIdHash, MAX_GET_URL, NoncePolicy, NonceSource, OcspFetchError, OcspPolicy, Transport,
    base64, build_request, fetch_response, get_url, percent_encode, responder_urls,
};
use certpath_fetch::url::Url;
use certpath_tlskit::TlskitDigests;
use common::{Builder, cat, ext, oid, seq, tlv};
use support::{Reply, Server, client_for, data, ok, response, test_config};
use x509kit::Policy;

fn view(der: &[u8]) -> CertView<'_> {
    CertView::read(der, &Policy::STRICT).unwrap()
}

/// The nonce OpenSSL printed for each request: `OCSP Nonce:` then the hex of the DER OCTET STRING (04 len bytes).
fn openssl_nonces() -> Vec<(String, Vec<u8>)> {
    let text = String::from_utf8(data("ocsp/requests.txt")).unwrap();
    let mut out = Vec::new();
    let mut file = String::new();
    let mut want = false;
    for line in text.lines() {
        if let Some(f) = line.strip_prefix("== ") {
            file = f.trim().to_owned();
        } else if line.contains("OCSP Nonce:") {
            want = true;
        } else if want {
            let hex = line.trim();
            let bytes: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            // 04 <len> <nonce>
            assert_eq!(bytes[0], 0x04);
            assert_eq!(usize::from(bytes[1]), bytes.len() - 2);
            out.push((file.clone(), bytes[2..].to_vec()));
            want = false;
        }
    }
    out
}

fn nonce_of(file: &str) -> Option<Vec<u8>> {
    openssl_nonces()
        .into_iter()
        .find(|(f, _)| f == file)
        .map(|(_, n)| n)
}

fn spki_of(ca: &[u8]) -> x509kit::SubjectPublicKeyInfo<'_> {
    view(ca).spki()
}

#[test]
fn requests_are_byte_for_byte_what_openssl_builds() {
    // (request file, CA, leaf, hash): OpenSSL's `ocsp -issuer ca.pem -cert leaf.pem [-sha256] -reqout`.
    let cases = [
        ("req-good.der", "ca", "leaf-good", CertIdHash::Sha1),
        ("req-good-nononce.der", "ca", "leaf-good", CertIdHash::Sha1),
        ("req-good-sha256.der", "ca", "leaf-good", CertIdHash::Sha256),
        ("req-revoked.der", "ca", "leaf-revoked", CertIdHash::Sha1),
        ("req-unknown.der", "ca", "leaf-unknown", CertIdHash::Sha1),
        ("req-rsa.der", "rsaca", "rsaleaf", CertIdHash::Sha1),
        ("req-other.der", "other", "other-leaf", CertIdHash::Sha1),
    ];
    for (req, ca, leaf, hash) in cases {
        let (ca, leaf) = (
            data(&format!("ocsp/{ca}.der")),
            data(&format!("ocsp/{leaf}.der")),
        );
        let nonce = nonce_of(req);
        let built =
            build_request(&leaf, &spki_of(&ca), hash, nonce.as_deref(), &TlskitDigests).unwrap();
        assert_eq!(built, data(&format!("ocsp/{req}")), "{req}");
    }
    // The nonces were found: the no-nonce request is the only one without.
    assert!(nonce_of("req-good-nononce.der").is_none());
    assert_eq!(nonce_of("req-good.der").unwrap().len(), 16);
}

#[test]
fn the_nonce_extension_is_the_example_of_rfc_9654_2_1() {
    let nonce: Vec<u8> = vec![
        0xdd, 0x49, 0xd4, 0x07, 0x2c, 0x44, 0x9d, 0xa1, 0xc3, 0x17, 0xbd, 0x1c, 0x1b, 0xdf, 0xfe,
        0xdb, 0xe1, 0x50, 0x31, 0x2e, 0xc4, 0xcd, 0x0a, 0xdd, 0x18, 0xe5, 0xbd, 0x6f, 0x84, 0xbf,
        0x14, 0xc8,
    ];
    // The encoded extension of RFC 9654 2.1 paragraph 8.
    let mut example = vec![
        0x30, 0x2f, 0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02,
    ];
    example.extend_from_slice(&[0x04, 0x22, 0x04, 0x20]);
    example.extend_from_slice(&nonce);
    let (ca, leaf) = (data("ocsp/ca.der"), data("ocsp/leaf-good.der"));
    let req = build_request(
        &leaf,
        &spki_of(&ca),
        CertIdHash::Sha256,
        Some(&nonce),
        &TlskitDigests,
    )
    .unwrap();
    assert!(
        req.windows(example.len()).any(|w| w == example.as_slice()),
        "the request carries the example extension"
    );
    // requestExtensions [2] EXPLICIT Extensions (a SEQUENCE OF), the extension inside: a2 33 30 31 30 2f ...
    let at = req
        .windows(example.len())
        .position(|w| w == example.as_slice())
        .unwrap();
    assert_eq!(&req[at - 4..at], &[0xa2, 0x33, 0x30, 0x31][..]);
    // The nonce is 1 to 128 octets (2.1 paragraph 1).
    for (len, fine) in [
        (0, false),
        (1, true),
        (32, true),
        (128, true),
        (129, false),
        (4096, false),
    ] {
        let n = vec![7u8; len];
        let r = build_request(
            &leaf,
            &spki_of(&ca),
            CertIdHash::Sha256,
            Some(&n),
            &TlskitDigests,
        );
        assert_eq!(r.is_ok(), fine, "{len}");
        if !fine {
            assert_eq!(r, Err(OcspFetchError::Nonce));
        }
    }
}

#[test]
fn the_defaults_are_sha_256_and_no_nonce_and_a_key_with_unused_bits_is_not_hashed() {
    // RFC 9919 3.1.1 paragraph 4: SHA-256; RFC 9919 5: no nonce unless asked.
    assert_eq!(CertIdHash::default(), CertIdHash::Sha256);
    let p = OcspPolicy::default();
    assert_eq!(p.hash, CertIdHash::Sha256);
    assert!(matches!(p.nonce, NoncePolicy::Off));
    assert_eq!(p.transport, Transport::Auto);
    // An issuer key whose BIT STRING has unused bits has no octet string to hash (errata 6166 and 6167).
    let leaf = data("ocsp/leaf-good.der");
    let odd = common::tlv(0x03, &[1, 0x80]);
    let alg = seq(&[&oid(&[1, 3, 101, 112])]);
    let der = seq(&[&alg, &odd]);
    let key = x509kit::SubjectPublicKeyInfo::decode_with(&der, &Policy::LENIENT)
        .expect("decodes leniently");
    assert_eq!(key.public_key.unused_bits(), 1);
    assert_eq!(
        build_request(&leaf, &key, CertIdHash::Sha256, None, &TlskitDigests),
        Err(OcspFetchError::Certificate)
    );
}

#[test]
fn a_request_that_cannot_be_built_is_an_error() {
    let (ca, leaf) = (data("ocsp/ca.der"), data("ocsp/leaf-good.der"));
    assert_eq!(
        build_request(
            &[0x30, 0x00],
            &spki_of(&ca),
            CertIdHash::Sha1,
            None,
            &TlskitDigests
        ),
        Err(OcspFetchError::Certificate)
    );
    struct NoDigests;
    impl certpath::ocsp::DigestProvider for NoDigests {
        fn digest(
            &self,
            _: &x509kit::HashAlgorithm<'_>,
            _: &[u8],
            _: &mut [u8; 64],
        ) -> Option<usize> {
            None
        }
    }
    assert_eq!(
        build_request(&leaf, &spki_of(&ca), CertIdHash::Sha256, None, &NoDigests),
        Err(OcspFetchError::Digest)
    );
    // A digest of the wrong length is no digest either.
    struct Zero;
    impl certpath::ocsp::DigestProvider for Zero {
        fn digest(
            &self,
            _: &x509kit::HashAlgorithm<'_>,
            _: &[u8],
            _: &mut [u8; 64],
        ) -> Option<usize> {
            Some(0)
        }
    }
    assert_eq!(
        build_request(&leaf, &spki_of(&ca), CertIdHash::Sha256, None, &Zero),
        Err(OcspFetchError::Digest)
    );
}

/// A standard base64 decoder of the test's own, so that the encoder is not checked against itself.
fn unbase64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
        }
    }
    out
}

#[test]
fn base64_and_percent_encoding_follow_the_rfcs() {
    // RFC 4648 10: the test vectors of section 4.
    for (plain, coded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64(plain.as_bytes()), coded);
    }
    // The alphabet is the standard one: 62 is "+", 63 is "/" (not "-" and "_", RFC 4648 section 5).
    assert_eq!(base64(&[0xfb, 0xff, 0xbe]), "+/++");
    assert_eq!(base64(&[0xff, 0xfe]), "//4=");
    // Everything but the unreserved characters is percent-encoded with upper-case digits (RFC 3986 2.1, 2.3).
    assert_eq!(percent_encode("+/++"), "%2B%2F%2B%2B");
    assert_eq!(percent_encode("//4="), "%2F%2F4%3D");
    assert_eq!(percent_encode("aZ09-._~"), "aZ09-._~");
    assert_eq!(percent_encode(" \"#%<>"), "%20%22%23%25%3C%3E");
    // Round trip against the test's own decoder over every length from 0 to 40.
    for n in 0..40u8 {
        let data: Vec<u8> = (0..n)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        assert_eq!(unbase64(&base64(&data)), data);
    }
}

#[test]
fn the_get_url_is_the_example_of_rfc_9919_6() {
    // RFC 9919 6 paragraph 3: the URL of a GET (the line break of the RFC removed).
    let example = "http://ocsp.example.com/MEowSDBGMEQwQjAKBggqhkiG9w0CBQQQ7sp6GTKpL2dAdeGaW267owQQqInESWQD0mGeBArSgv%2FBWQIQLJx%2Fg9xF8oySYzol80Mbpg%3D%3D";
    let tail = example.rsplit('/').next().unwrap();
    // The base64 of the request is what the percent-encoding hides.
    let coded = "MEowSDBGMEQwQjAKBggqhkiG9w0CBQQQ7sp6GTKpL2dAdeGaW267owQQqInESWQD0mGeBArSgv/BWQIQLJx/g9xF8oySYzol80Mbpg==";
    assert!(tail.contains("%2F") && tail.ends_with("%3D%3D"));
    let der = unbase64(coded);
    // The DER is an OCSPRequest of one request with a SHA-1 CertID (the outer lengths 0x4a and 0x48).
    assert_eq!(der[..4], [0x30, 0x4a, 0x30, 0x48]);
    let url = get_url(&Url::parse("http://ocsp.example.com").unwrap(), &der).unwrap();
    assert_eq!(url.text(), example);
    // The responder URL may end in a slash or have a path: "{url}/{request}" (RFC 6960 A.1 paragraph 3).
    let with_slash = get_url(&Url::parse("http://ocsp.example.com/").unwrap(), &der).unwrap();
    assert_eq!(with_slash.text(), example);
    let with_path = get_url(&Url::parse("http://ocsp.example.com/ocsp").unwrap(), &der).unwrap();
    assert_eq!(with_path.path(), format!("/ocsp/{tail}"));
    // None of the base64 characters that need encoding is left raw after the slash.
    assert!(!with_path.path()[6..].contains(['+', '=', '/']));
}

fn aia(entries: &[(&[u64], Vec<u8>)]) -> Vec<u8> {
    let list: Vec<Vec<u8>> = entries
        .iter()
        .map(|(m, loc)| seq(&[&oid(m), loc]))
        .collect();
    let refs: Vec<&[u8]> = list.iter().map(Vec::as_slice).collect();
    ext(&[1, 3, 6, 1, 5, 5, 7, 1, 1], false, &seq(&refs))
}

fn uri(s: &str) -> Vec<u8> {
    tlv(0x86, s.as_bytes())
}

#[test]
fn responder_urls_are_the_id_ad_ocsp_locations_of_the_authority_info_access() {
    let ca_issuers: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 2];
    let ocsp: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1];
    let cert = Builder::new("Root", "Leaf", 3)
        .with(aia(&[
            (ca_issuers, uri("http://ca.example/ca.cer")),
            (ocsp, uri("http://ocsp.example/")),
            (ocsp, tlv(0xa4, &common::cn("Directory"))),
            (ocsp, uri("ldap://ldap.example/cn=x")),
            (ocsp, uri("http://ocsp2.example/path")),
        ]))
        .build();
    assert_eq!(
        responder_urls(&view(&cert)).unwrap(),
        [
            "http://ocsp.example/",
            "ldap://ldap.example/cn=x",
            "http://ocsp2.example/path"
        ]
    );
    // Only caIssuers: no responder, and that is an answer. No extension: the same.
    let only_issuers = Builder::new("Root", "Leaf", 3)
        .with(aia(&[(ca_issuers, uri("http://ca.example/ca.cer"))]))
        .build();
    assert_eq!(
        responder_urls(&view(&only_issuers)).unwrap(),
        Vec::<&str>::new()
    );
    let none = Builder::new("Root", "Leaf", 3).build();
    assert_eq!(responder_urls(&view(&none)).unwrap(), Vec::<&str>::new());
    // An extension that does not decode is not an absence.
    let broken = Builder::new("Root", "Leaf", 3)
        .with(ext(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            false,
            &cat(&[&[0x04, 0x00]]),
        ))
        .build();
    assert!(responder_urls(&view(&broken)).is_none());
    let empty = Builder::new("Root", "Leaf", 3)
        .with(ext(&[1, 3, 6, 1, 5, 5, 7, 1, 1], false, &[0x30, 0x00]))
        .build();
    assert!(responder_urls(&view(&empty)).is_none());
}

/// A server that records what it was sent and answers with an OCSP response of `body`.
fn responder(body: Vec<u8>) -> Server {
    Server::start(move |_| Reply::Raw(ok("application/ocsp-response", &body)))
}

fn request_for_tests() -> Vec<u8> {
    let (ca, leaf) = (data("ocsp/ca.der"), data("ocsp/leaf-good.der"));
    build_request(
        &leaf,
        &spki_of(&ca),
        CertIdHash::Sha256,
        None,
        &TlskitDigests,
    )
    .unwrap()
}

#[test]
fn a_request_is_a_get_up_to_255_octets_of_url_and_a_post_beyond() {
    let der = request_for_tests();
    let s = responder(b"response".to_vec());
    let client = client_for(&s);
    let policy = OcspPolicy::default();
    // The URL of the GET with this server's address is some number of octets; pad the responder path so that the
    // URL is exactly 255 octets, then 256.
    let base = s.url("");
    let probe = get_url(&Url::parse(&format!("{base}/")).unwrap(), &der)
        .unwrap()
        .text()
        .len();
    // The path "/ppp" and then "/" before the request: the probe has the path "/" and no pad, so a pad of n octets
    // makes the URL n + 1 octets longer (the slash that separates the path from the request).
    let pad_to = |total: usize| format!("{base}/{}", "p".repeat(total - probe - 1));
    let at_limit = pad_to(MAX_GET_URL);
    let over = pad_to(MAX_GET_URL + 1);
    let url_len = |responder: &str| {
        get_url(&Url::parse(responder).unwrap(), &der)
            .unwrap()
            .text()
            .len()
    };
    assert_eq!(url_len(&at_limit), MAX_GET_URL);
    assert_eq!(url_len(&over), MAX_GET_URL + 1);
    // At the limit: GET (RFC 9919 6 paragraph 1: 255 octets or fewer MUST be a GET).
    fetch_response(&client, &Url::parse(&at_limit).unwrap(), &der, &policy).unwrap();
    let seen = s.requests();
    assert_eq!(seen[0].method, "GET");
    assert!(seen[0].body.is_empty());
    let pad = "p".repeat(MAX_GET_URL - probe - 1);
    assert_eq!(
        seen[0].target,
        format!("/{pad}/{}", percent_encode(&base64(&der)))
    );
    // One more: POST, `application/ocsp-request`, the DER as the body (RFC 6960 A.1 paragraph 5).
    fetch_response(&client, &Url::parse(&over).unwrap(), &der, &policy).unwrap();
    let seen = s.requests();
    assert_eq!(seen[1].method, "POST");
    assert_eq!(
        seen[1].header("content-type"),
        Some("application/ocsp-request")
    );
    assert_eq!(seen[1].body, der);
    assert_eq!(seen[1].header("accept"), Some("application/ocsp-response"));
    // The caller can force either.
    let short = Url::parse(&s.url("/ocsp")).unwrap();
    for (transport, method) in [
        (Transport::Get, "GET"),
        (Transport::Post, "POST"),
        (Transport::Auto, "GET"),
    ] {
        let p = OcspPolicy {
            transport,
            ..policy
        };
        fetch_response(&client, &short, &der, &p).unwrap();
        assert_eq!(s.requests().last().unwrap().method, method);
    }
    // The GET target is "{path}/{percent-encoded base64}" and decodes back to the request.
    let target = s.requests().last().unwrap().target.clone();
    let coded = target.strip_prefix("/ocsp/").unwrap();
    let decoded = coded
        .replace("%2B", "+")
        .replace("%2F", "/")
        .replace("%3D", "=");
    assert_eq!(unbase64(&decoded), der);
}

#[test]
fn a_response_is_a_200_with_the_ocsp_response_type_and_a_body_within_the_cap() {
    let der = request_for_tests();
    let policy = OcspPolicy::default();
    let url = |s: &Server| Url::parse(&s.url("/ocsp")).unwrap();
    let s = responder(b"\x30\x03\x0a\x01\x00".to_vec());
    assert_eq!(
        fetch_response(&client_for(&s), &url(&s), &der, &policy).unwrap(),
        b"\x30\x03\x0a\x01\x00"
    );
    // Another content type, none, another status, an empty body.
    for ct in [
        "application/octet-stream",
        "application/pkix-crl",
        "text/html",
        "application/ocsp-request",
    ] {
        let s = Server::start(move |_| Reply::Raw(ok(ct, b"x")));
        assert_eq!(
            fetch_response(&client_for(&s), &url(&s), &der, &policy),
            Err(OcspFetchError::ContentType),
            "{ct}"
        );
    }
    let s = Server::start(|_| Reply::Raw(response("200 OK", &[], b"x")));
    assert_eq!(
        fetch_response(&client_for(&s), &url(&s), &der, &policy),
        Err(OcspFetchError::ContentType)
    );
    for (status, code) in [
        ("500 Internal Server Error", 500),
        ("404 Not Found", 404),
        ("503 Service Unavailable", 503),
    ] {
        let s = Server::start(move |_| {
            Reply::Raw(response(
                status,
                &["Content-Type: application/ocsp-response"],
                b"x",
            ))
        });
        assert_eq!(
            fetch_response(&client_for(&s), &url(&s), &der, &policy),
            Err(OcspFetchError::Status(code))
        );
    }
    let s = responder(Vec::new());
    assert_eq!(
        fetch_response(&client_for(&s), &url(&s), &der, &policy),
        Err(OcspFetchError::Empty)
    );
    // The cap on the response, and the client's own limits, apply.
    let s = responder(vec![0x30; 5000]);
    let small = OcspPolicy {
        max_response: 4999,
        ..policy
    };
    assert_eq!(
        fetch_response(&client_for(&s), &url(&s), &der, &small),
        Err(OcspFetchError::Http(HttpError::BodyTooLarge))
    );
    let exact = OcspPolicy {
        max_response: 5000,
        ..policy
    };
    assert!(fetch_response(&client_for(&s), &url(&s), &der, &exact).is_ok());
    // A responder that stalls ends at the timeout.
    let s = Server::start(|_| Reply::Stall);
    let c = Client::new(Config {
        limits: Limits {
            io_timeout: std::time::Duration::from_millis(300),
            ..test_config().limits
        },
        ..test_config()
    })
    .with_resolver(s.resolver());
    assert_eq!(
        fetch_response(&c, &url(&s), &der, &policy),
        Err(OcspFetchError::Http(HttpError::Timeout))
    );
    // A non-http URL is no responder.
    assert!(!certpath_fetch::ocsp::is_fetchable("ldap://x.example/y"));
    assert!(certpath_fetch::ocsp::is_fetchable("HTTP://X.example/y"));
}

struct Fixed(u8);

impl NonceSource for Fixed {
    fn fill(&self, out: &mut [u8]) -> bool {
        out.fill(self.0);
        true
    }
}

#[test]
fn the_nonce_policy_debug_does_not_print_a_source() {
    assert_eq!(format!("{:?}", NoncePolicy::Off), "Off");
    let src = Fixed(1);
    assert_eq!(format!("{:?}", NoncePolicy::Prefer(&src)), "Prefer");
}
