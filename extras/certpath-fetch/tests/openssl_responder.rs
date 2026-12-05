//! The one-time check against Git's OpenSSL 3.5.6 responder (`openssl ocsp -port`), recorded in
//! `docs/notes/oracles.md`: the request this crate encodes is parsed by OpenSSL, its response is read and verified by
//! `certpath::ocsp::check_response`, over the GET and POST forms, SHA-1 and SHA-256 `CertID`s and a 32-octet nonce.
//!
//! Ignored: it needs a responder running. `CERTPATH_FETCH_OPENSSL_DIR` names a directory holding `ca.der`,
//! `leaf-good.der` (serial 0x1001, valid in the responder's index) and `leaf-revoked.der` (serial 0x1002, revoked with
//! keyCompromise), `CERTPATH_FETCH_OPENSSL_URL` the responder's URL. The setup is the one of
//! `tests/data/ocsp/gen_ocsp.sh` (keys generated for the run, then discarded).
#![allow(clippy::large_types_passed_by_value)]
mod support;

use std::time::{SystemTime, UNIX_EPOCH};

use certpath::OcspStatus;
use certpath::ocsp::{Expected, Issuer, Nonce, check_response};
use certpath_fetch::http::{Client, Config};
use certpath_fetch::ocsp::{CertIdHash, OcspPolicy, Transport, build_request, fetch_response};
use certpath_fetch::url::Url;
use certpath_tlskit::{TlskitDigests, TlskitVerifier};
use x509kit::Policy;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

#[test]
#[ignore = "one-time oracle run: needs an OpenSSL responder (docs/notes/oracles.md)"]
fn requests_encoded_here_are_answered_by_openssls_responder() {
    let dir = env("CERTPATH_FETCH_OPENSSL_DIR");
    let url = Url::parse(&env("CERTPATH_FETCH_OPENSSL_URL")).unwrap();
    let read = |f: &str| std::fs::read(format!("{dir}/{f}")).unwrap();
    let ca = read("ca.der");
    let ca_view = certpath::CertView::read(&ca, &Policy::STRICT).unwrap();
    let client = Client::new(Config {
        allow_non_global: true,
        ..Config::default()
    });
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let mut answered = 0;
    for (leaf, want) in [
        ("leaf-good.der", OcspStatus::Good),
        ("leaf-revoked.der", OcspStatus::Revoked),
    ] {
        let leaf = read(leaf);
        for hash in [CertIdHash::Sha1, CertIdHash::Sha256] {
            for transport in [Transport::Get, Transport::Post] {
                let nonce: Vec<u8> = (0..32u8)
                    .map(|i| i.wrapping_mul(7).wrapping_add(1))
                    .collect();
                let request =
                    build_request(&leaf, &ca_view.spki(), hash, Some(&nonce), &TlskitDigests)
                        .unwrap();
                let policy = OcspPolicy {
                    hash,
                    transport,
                    ..OcspPolicy::default()
                };
                let body = fetch_response(&client, &url, &request, &policy)
                    .unwrap_or_else(|e| panic!("{hash:?} {transport:?}: {e:?}"));
                let mut expected = Expected::new(&leaf, Issuer::from_certificate(&ca_view), now);
                expected.nonce = Nonce::Require(&nonce);
                let verified =
                    check_response(&body, &expected, &TlskitVerifier::default(), &TlskitDigests)
                        .unwrap_or_else(|e| panic!("{hash:?} {transport:?}: {e:?}"));
                assert_eq!(verified.record.status, want, "{hash:?} {transport:?}");
                assert!(verified.nonce_matched, "{hash:?} {transport:?}");
                answered += 1;
            }
        }
    }
    assert_eq!(answered, 8);
}
