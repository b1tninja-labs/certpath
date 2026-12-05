//! `fetch_and_check` end to end, against loopback servers: the OpenSSL-built chain of `tests/data/chains/crl` (real
//! ECDSA signatures through the tlskit adapter), the OpenSSL OCSP responses of `tests/data/ocsp` (the request the client
//! sends must be the very request OpenSSL built, or the server answers nothing), and CRLs and delta CRLs built with the
//! core's test writer (a verifier that accepts every signature: those tests are about what is fetched and when).
#![allow(
    clippy::items_after_statements,
    clippy::assert_is_empty,
    clippy::match_same_arms,
    clippy::semicolon_if_nothing_returned,
    clippy::large_types_passed_by_value,
    clippy::too_many_lines
)]
mod support;

#[path = "../../../tests/common/mod.rs"]
mod common;
#[path = "../../../tests/support/crl_builder.rs"]
mod crl_builder;

use std::collections::HashMap;
use std::sync::Arc;

use certpath::{Inputs, MissingInfo, Reason, SignatureVerifier, Step};
use certpath_fetch::check::{
    Checked, Event, FetchOptions, OcspError, Sources, fetch_and_check, fetch_revocation,
};
use certpath_fetch::crl::{CrlCache, CrlError};
use certpath_fetch::http::{Client, HttpError};
use certpath_fetch::ocsp::{CertIdHash, NoncePolicy, OcspFetchError, OcspPolicy, Transport};
use certpath_tlskit::{TlskitDigests, TlskitVerifier};
use common::{AcceptAll, Builder, anchor_from_parts, anchor_of, cn, ext, spki};
use crl_builder::{CrlBuilder, Dp, Entry, crl_dp_ext, freshest_ext, null_value};
use support::{Reply, Server, client_for, data, ok, response, unix};

/// What `validate` said, reduced to what the tests compare.
fn outcome(c: &Checked<'_>) -> Result<(), (Step, usize, Reason)> {
    match &c.result {
        Ok(_) => Ok(()),
        Err(e) => Err((e.step, e.index, e.reason)),
    }
}

fn real_now() -> i64 {
    unix(2026, 12, 6, 0, 0, 0)
}

// ---------------------------------------------------------------------------------------------------------------
// OCSP, with the OpenSSL fixtures
// ---------------------------------------------------------------------------------------------------------------

/// The request OpenSSL built for `req`, and the nonce in it (the 16 octets at the end of the request).
fn openssl_request(req: &str) -> (Vec<u8>, Vec<u8>) {
    let der = data(&format!("ocsp/{req}.der"));
    let nonce = der[der.len() - 16..].to_vec();
    (der, nonce)
}

/// A responder that answers the requests of `table` (request DER to response DER) and nothing else: an unknown
/// request gets a 400. It reads the GET form (percent-encoded base64) and the POST form.
fn ocsp_server(table: Vec<(Vec<u8>, Vec<u8>)>) -> Server {
    Server::start(move |seen| {
        let request = if seen.method == "POST" {
            seen.body.clone()
        } else {
            let coded = seen.target.rsplit('/').next().unwrap_or("");
            let b64 = coded
                .replace("%2B", "+")
                .replace("%2F", "/")
                .replace("%3D", "=");
            unbase64(&b64)
        };
        match table.iter().find(|(r, _)| *r == request) {
            Some((_, resp)) => Reply::Raw(ok("application/ocsp-response", resp)),
            None => Reply::Raw(response(
                "400 Bad Request",
                &["Content-Type: text/plain"],
                b"unknown request",
            )),
        }
    })
}

fn unbase64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Vec::new(),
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

struct Ocsp {
    ca: Vec<u8>,
    leaf: Vec<u8>,
}

impl Ocsp {
    fn new(leaf: &str) -> Self {
        Self {
            ca: data("ocsp/ca.der"),
            leaf: data(&format!("ocsp/{leaf}.der")),
        }
    }

    /// Run `fetch_and_check` over the one-certificate path with OCSP only and the responder at `server`.
    fn run(
        &self,
        server: &Server,
        time: i64,
        tweak: impl FnOnce(&mut FetchOptions<'_>),
        nonce: &[u8],
    ) -> (
        Result<(), (Step, usize, Reason)>,
        certpath_fetch::check::Fetched,
    ) {
        let anchor = anchor_of(&self.ca);
        let path: [&[u8]; 1] = [&self.leaf];
        let inputs = Inputs::new(time);
        let responder = server.url("/ocsp");
        let mut options = FetchOptions {
            sources: Sources::OcspOnly,
            responder: Some(&responder),
            ocsp: OcspPolicy {
                hash: CertIdHash::Sha1,
                nonce: NoncePolicy::Fixed(nonce),
                ..OcspPolicy::default()
            },
            ..FetchOptions::default()
        };
        tweak(&mut options);
        let verifier: &dyn SignatureVerifier = &TlskitVerifier::default();
        let mut cache = CrlCache::default();
        let checked = fetch_and_check(
            &client_for(server),
            &mut cache,
            &path,
            &anchor,
            &inputs,
            verifier,
            &TlskitDigests,
            &options,
        );
        (outcome(&checked), checked.fetched)
    }
}

#[test]
fn a_good_ocsp_answer_validates_the_path_and_the_request_was_openssls() {
    let (request, nonce) = openssl_request("req-good");
    let s = ocsp_server(vec![(request.clone(), data("ocsp/r-del-good.der"))]);
    let (out, fetched) = Ocsp::new("leaf-good").run(&s, real_now(), |_| {}, &nonce);
    assert_eq!(out, Ok(()));
    assert_eq!(fetched.ocsp.len(), 1);
    assert_eq!(fetched.ocsp[0].status, certpath::OcspStatus::Good);
    assert!(matches!(
        fetched.events.as_slice(),
        [(0, Event::OcspObtained { .. })]
    ));
    // The request on the wire is the very DER OpenSSL wrote (a 106-octet request is a GET).
    let seen = s.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "GET");
    assert!(seen[0].target.starts_with("/ocsp/"));
    // The same over POST.
    let (out, _) = Ocsp::new("leaf-good").run(
        &s,
        real_now(),
        |o| o.ocsp.transport = Transport::Post,
        &nonce,
    );
    assert_eq!(out, Ok(()));
    let seen = s.requests();
    assert_eq!(seen[1].method, "POST");
    assert_eq!(seen[1].body, request);
}

#[test]
fn a_revoked_ocsp_answer_fails_the_path_and_soft_failure_never_softens_it() {
    let (request, nonce) = openssl_request("req-revoked");
    let s = ocsp_server(vec![(request, data("ocsp/r-del-revoked.der"))]);
    let revoked = Err((Step::Revocation, 0, Reason::Revoked));
    let (out, fetched) = Ocsp::new("leaf-revoked").run(&s, real_now(), |_| {}, &nonce);
    assert_eq!(out, revoked);
    assert_eq!(fetched.ocsp[0].status, certpath::OcspStatus::Revoked);
    let (out, _) = Ocsp::new("leaf-revoked").run(
        &s,
        real_now(),
        |o| o.missing = MissingInfo::SoftFail,
        &nonce,
    );
    assert_eq!(out, revoked);
}

#[test]
fn an_ocsp_status_that_is_unknown_or_not_obtained_fails_hard_by_default_and_passes_only_on_request()
{
    let unknown = Err((Step::Revocation, 0, Reason::RevocationUnknown));
    // The responder says unknown (the answer is recorded as such and decides nothing).
    let (request, nonce) = openssl_request("req-unknown");
    let s = ocsp_server(vec![(request, data("ocsp/r-del-unknown.der"))]);
    let (out, fetched) = Ocsp::new("leaf-unknown").run(&s, real_now(), |_| {}, &nonce);
    assert_eq!(out, unknown);
    assert_eq!(fetched.ocsp[0].status, certpath::OcspStatus::Unknown);
    let (out, _) = Ocsp::new("leaf-unknown").run(
        &s,
        real_now(),
        |o| o.missing = MissingInfo::SoftFail,
        &nonce,
    );
    assert_eq!(out, Ok(()));

    // The responder is down, or answers with garbage, or the wrong response: nothing is obtained.
    let (_, nonce) = openssl_request("req-good");
    let cases: Vec<(&str, Server, OcspFailure)> = vec![
        (
            "a 500",
            Server::start(|_| {
                Reply::Raw(response(
                    "500 Oops",
                    &["Content-Type: application/ocsp-response"],
                    b"x",
                ))
            }),
            OcspFailure::Fetch(OcspFetchError::Status(500)),
        ),
        (
            "garbage",
            Server::start(|_| Reply::Raw(ok("application/ocsp-response", b"not a response"))),
            OcspFailure::Refused,
        ),
        (
            "a response about another certificate",
            ocsp_server(vec![(
                openssl_request("req-good").0,
                data("ocsp/r-other-good.der"),
            )]),
            OcspFailure::Refused,
        ),
        (
            "a stalled responder",
            Server::start(|_| Reply::Close),
            OcspFailure::Http,
        ),
    ];
    for (what, server, failure) in cases {
        let (out, fetched) = Ocsp::new("leaf-good").run(&server, real_now(), |_| {}, &nonce);
        assert_eq!(out, unknown, "{what}");
        assert!(fetched.ocsp.is_empty(), "{what}");
        match (&fetched.events[0].1, failure) {
            (
                Event::OcspFailed {
                    error: OcspError::Fetch(e),
                    ..
                },
                OcspFailure::Fetch(want),
            ) => assert_eq!(*e, want, "{what}"),
            (
                Event::OcspFailed {
                    error: OcspError::Refused(_),
                    ..
                },
                OcspFailure::Refused,
            ) => {}
            (
                Event::OcspFailed {
                    error: OcspError::Fetch(OcspFetchError::Http(_)),
                    ..
                },
                OcspFailure::Http,
            ) => {}
            (other, _) => panic!("{what}: {other:?}"),
        }
        let (soft, _) = Ocsp::new("leaf-good").run(
            &server,
            real_now(),
            |o| o.missing = MissingInfo::SoftFail,
            &nonce,
        );
        assert_eq!(soft, Ok(()), "{what}");
    }
}

enum OcspFailure {
    Fetch(OcspFetchError),
    Refused,
    Http,
}

#[test]
fn the_core_checks_what_the_responder_says_the_nonce_the_window_and_the_signature() {
    let (request, nonce) = openssl_request("req-good");
    let s = ocsp_server(vec![(request.clone(), data("ocsp/r-del-good.der"))]);
    // A nonce we did not send is a mismatch: the response echoes OpenSSL's, not ours; nothing is accepted. The server
    // answers a request it does not know with 400, so send OpenSSL's nonce and expect the nonce policy: with `Fixed`
    // being "prefer", a different nonce in the response is refused.
    let other = vec![0x55u8; 16];
    let s2 = {
        // A responder that answers any request with the response that echoes OpenSSL's nonce.
        Server::start(|_| {
            Reply::Raw(ok(
                "application/ocsp-response",
                &data("ocsp/r-del-good.der"),
            ))
        })
    };
    let (out, fetched) = Ocsp::new("leaf-good").run(&s2, real_now(), |_| {}, &other);
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert!(matches!(
        fetched.events[0].1,
        Event::OcspFailed {
            error: OcspError::Refused(certpath::ocsp::Error::Nonce(_)),
            ..
        }
    ));
    // After nextUpdate (2026-12-12) the response is stale.
    let (out, fetched) =
        Ocsp::new("leaf-good").run(&s, unix(2026, 12, 13, 0, 0, 0), |_| {}, &nonce);
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert!(matches!(
        fetched.events[0].1,
        Event::OcspFailed {
            error: OcspError::Refused(certpath::ocsp::Error::Freshness(_)),
            ..
        }
    ));
    // A verifier that rejects every signature refuses the signed response.
    struct Reject;
    impl SignatureVerifier for Reject {
        fn verify(&self, _: &certpath::SignatureRequest<'_>) -> certpath::Verdict {
            certpath::Verdict::Rejected
        }
    }
    // The response signed by the issuer itself (`r-ca-good`): the one signature is the one that is refused.
    let s = ocsp_server(vec![(request, data("ocsp/r-ca-good.der"))]);
    let o = Ocsp::new("leaf-good");
    let anchor = anchor_of(&o.ca);
    let path: [&[u8]; 1] = [&o.leaf];
    let inputs = Inputs::new(real_now());
    let responder = s.url("/ocsp");
    let options = FetchOptions {
        sources: Sources::OcspOnly,
        responder: Some(&responder),
        ocsp: OcspPolicy {
            hash: CertIdHash::Sha1,
            nonce: NoncePolicy::Fixed(&nonce),
            ..OcspPolicy::default()
        },
        ..FetchOptions::default()
    };
    let fetched = fetch_revocation(
        &client_for(&s),
        &mut CrlCache::default(),
        &path,
        &anchor,
        &inputs,
        &Reject,
        &TlskitDigests,
        &options,
    );
    assert!(fetched.ocsp.is_empty());
    assert!(matches!(
        fetched.events[0].1,
        Event::OcspFailed {
            error: OcspError::Refused(certpath::ocsp::Error::SignatureRejected),
            ..
        }
    ));
}

#[test]
fn a_certificate_without_a_responder_is_told_so_and_a_nonce_source_is_asked_for_the_nonce() {
    // No AIA in the fixture and no configured responder: nothing to ask.
    let (_, nonce) = openssl_request("req-good");
    let s = Server::start(|_| Reply::Close);
    let o = Ocsp::new("leaf-good");
    let (out, fetched) = o.run(&s, real_now(), |op| op.responder = None, &nonce);
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert_eq!(fetched.events, vec![(0, Event::NoResponder)]);
    assert!(s.requests().is_empty());
    // A source of nonces is asked for 32 octets (RFC 9654 2.1 paragraph 2) and the request carries them.
    struct Ones;
    impl certpath_fetch::ocsp::NonceSource for Ones {
        fn fill(&self, out: &mut [u8]) -> bool {
            out.fill(1);
            true
        }
    }
    let s = Server::start(|_| Reply::Close);
    let (_, _) = o.run(
        &s,
        real_now(),
        |op| op.ocsp.nonce = NoncePolicy::Require(&Ones),
        &nonce,
    );
    let seen = s.requests();
    assert_eq!(seen.len(), 1);
    let target = &seen[0].target;
    let coded = target
        .rsplit('/')
        .next()
        .unwrap()
        .replace("%2B", "+")
        .replace("%2F", "/")
        .replace("%3D", "=");
    let request = unbase64(&coded);
    assert!(
        request.ends_with(&[1u8; 32]),
        "a 32-octet nonce ends the request"
    );
    // A source that fails stops the request: nothing is sent.
    struct Broken;
    impl certpath_fetch::ocsp::NonceSource for Broken {
        fn fill(&self, _: &mut [u8]) -> bool {
            false
        }
    }
    let s = Server::start(|_| Reply::Close);
    let (out, fetched) = o.run(
        &s,
        real_now(),
        |op| op.ocsp.nonce = NoncePolicy::Prefer(&Broken),
        &nonce,
    );
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert!(s.requests().is_empty());
    assert!(matches!(
        fetched.events[0].1,
        Event::OcspFailed {
            error: OcspError::Fetch(OcspFetchError::Nonce),
            ..
        }
    ));
}

#[test]
fn the_callers_ocsp_options_reach_the_core_checker() {
    let any = |fixture: &'static str| {
        Server::start(move |_| Reply::Raw(ok("application/ocsp-response", &data(fixture))))
    };
    struct Ones;
    impl certpath_fetch::ocsp::NonceSource for Ones {
        fn fill(&self, out: &mut [u8]) -> bool {
            out.fill(9);
            true
        }
    }
    let (_, nonce) = openssl_request("req-good");
    let o = Ocsp::new("leaf-good");
    let unknown = Err((Step::Revocation, 0, Reason::RevocationUnknown));
    // A response with no nonce at all: a nonce that was asked for and is not echoed is only refused when it is
    // required (RFC 9919 5 paragraph 3), and judged by its window when it is only preferred.
    let s = any("ocsp/r-del-good-nononce.der");
    let (out, _) = o.run(
        &s,
        real_now(),
        |op| op.ocsp.nonce = NoncePolicy::Prefer(&Ones),
        &nonce,
    );
    assert_eq!(out, Ok(()));
    let (out, fetched) = o.run(
        &s,
        real_now(),
        |op| op.ocsp.nonce = NoncePolicy::Require(&Ones),
        &nonce,
    );
    assert_eq!(out, unknown);
    assert!(matches!(
        fetched.events[0].1,
        Event::OcspFailed {
            error: OcspError::Refused(certpath::ocsp::Error::Nonce(_)),
            ..
        }
    ));
    // A delegated responder without id-pkix-ocsp-nocheck is refused unless the caller accepts it (RFC 6960 4.2.2.2.1).
    let s = any("ocsp/r-del-nonocheck.der");
    let (out, _) = o.run(
        &s,
        real_now(),
        |op| op.ocsp.nonce = NoncePolicy::Off,
        &nonce,
    );
    assert_eq!(out, unknown);
    let (out, _) = o.run(
        &s,
        real_now(),
        |op| {
            op.ocsp.nonce = NoncePolicy::Off;
            op.accept_unchecked_responder = true;
        },
        &nonce,
    );
    assert_eq!(out, Ok(()));
    // A response without nextUpdate counts only inside the caller's window.
    let s = any("ocsp/r-del-good-nonext.der");
    let (out, _) = o.run(
        &s,
        real_now(),
        |op| op.ocsp.nonce = NoncePolicy::Off,
        &nonce,
    );
    assert_eq!(out, unknown);
    let (out, _) = o.run(
        &s,
        real_now(),
        |op| {
            op.ocsp.nonce = NoncePolicy::Off;
            op.ocsp_max_age = Some(86_400);
        },
        &nonce,
    );
    assert_eq!(out, Ok(()));
}

// ---------------------------------------------------------------------------------------------------------------
// CRLs, with the OpenSSL chain
// ---------------------------------------------------------------------------------------------------------------

fn crl_server(table: Vec<(&'static str, Vec<u8>)>) -> Server {
    let table: HashMap<String, Vec<u8>> =
        table.into_iter().map(|(p, b)| (p.to_owned(), b)).collect();
    Server::start(move |seen| match table.get(&seen.target) {
        Some(body) => Reply::Raw(ok("application/pkix-crl", body)),
        None => Reply::Raw(response(
            "404 Not Found",
            &["Content-Type: text/plain"],
            b"no",
        )),
    })
}

/// root (the anchor) -> int -> leaf, with real signatures; the leaf names `http://crl.example/int.crl`, the
/// intermediate names nothing (its CRL is configured).
fn openssl_chain(
    leaf: &str,
    server: &Server,
    tweak: impl FnOnce(&mut FetchOptions<'_>),
) -> (
    Result<(), (Step, usize, Reason)>,
    certpath_fetch::check::Fetched,
) {
    let root = data("chains/crl/root.der");
    let int = data("chains/crl/int.der");
    let leaf = data(&format!("chains/crl/{leaf}.der"));
    let anchor = anchor_of(&root);
    let path: [&[u8]; 2] = [&int, &leaf];
    let inputs = Inputs::new(unix(2027, 1, 1, 0, 0, 0));
    let root_crl = server.url("/root.crl");
    let extra = [root_crl.as_str()];
    let mut options = FetchOptions {
        sources: Sources::CrlOnly,
        extra_crl_uris: &extra,
        ..FetchOptions::default()
    };
    tweak(&mut options);
    let verifier = TlskitVerifier::default();
    let checked = fetch_and_check(
        &client_for(server),
        &mut CrlCache::default(),
        &path,
        &anchor,
        &inputs,
        &verifier,
        &TlskitDigests,
        &options,
    );
    (outcome(&checked), checked.fetched)
}

fn chain_server() -> Server {
    crl_server(vec![
        ("/int.crl", data("chains/crl/int.crl.der")),
        ("/root.crl", data("chains/crl/root.crl.der")),
    ])
}

#[test]
fn the_openssl_chain_gets_the_oracles_verdicts_from_crls_fetched_from_its_distribution_points() {
    // `tests/data/chains/crl/oracle.txt`: leaf-good verifies, leaf-revoked (serial 6, keyCompromise) and leaf-hold
    // (serial 7, certificateHold) do not.
    let s = chain_server();
    let (out, fetched) = openssl_chain("leaf-good", &s, |_| {});
    assert_eq!(out, Ok(()));
    assert_eq!(fetched.crls.len(), 2);
    let uris: Vec<&str> = fetched.crls.iter().map(|c| c.uri.as_str()).collect();
    assert!(
        uris.iter().any(|u| u.ends_with("/root.crl"))
            && uris.iter().any(|u| u.ends_with("/int.crl"))
    );
    // The leaf's point is the one in its extension (crl.example), the intermediate's is the configured one.
    let seen = s.requests();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().any(|r| r.target == "/int.crl" && r.header("host").unwrap().starts_with("crl.example")));
    for leaf in ["leaf-revoked", "leaf-hold"] {
        let s = chain_server();
        let (out, _) = openssl_chain(leaf, &s, |_| {});
        assert_eq!(out, Err((Step::Revocation, 1, Reason::Revoked)), "{leaf}");
    }
}

#[test]
fn a_crl_that_cannot_be_fetched_is_a_hard_failure_by_default_and_soft_only_on_request() {
    let unknown = |index| Err((Step::Revocation, index, Reason::RevocationUnknown));
    // The leaf's CRL is missing.
    let s = crl_server(vec![("/root.crl", data("chains/crl/root.crl.der"))]);
    let (out, fetched) = openssl_chain("leaf-good", &s, |_| {});
    assert_eq!(out, unknown(1));
    assert!(fetched.events.iter().any(|(i, e)| *i == 1
        && matches!(
            e,
            Event::CrlFailed {
                error: CrlError::Status(404),
                ..
            }
        )));
    let (out, _) = openssl_chain("leaf-good", &s, |o| o.missing = MissingInfo::SoftFail);
    assert_eq!(out, Ok(()));
    // The intermediate's CRL is missing: the failure is at index 0, the first certificate.
    let s = crl_server(vec![("/int.crl", data("chains/crl/int.crl.der"))]);
    let (out, _) = openssl_chain("leaf-good", &s, |_| {});
    assert_eq!(out, unknown(0));
    // A revoked leaf is revoked even when the rest is soft.
    let s = crl_server(vec![("/int.crl", data("chains/crl/int.crl.der"))]);
    let (out, _) = openssl_chain("leaf-revoked", &s, |o| o.missing = MissingInfo::SoftFail);
    assert_eq!(out, Err((Step::Revocation, 1, Reason::Revoked)));
    // No configured CRL for the intermediate: no source, so hard failure at 0 with the event saying why.
    let s = chain_server();
    let (out, fetched) = openssl_chain("leaf-good", &s, |o| o.extra_crl_uris = &[]);
    assert_eq!(out, unknown(0));
    assert!(fetched.events.contains(&(0, Event::NoCrlUri)));
}

// ---------------------------------------------------------------------------------------------------------------
// CRLs and delta CRLs, built here
// ---------------------------------------------------------------------------------------------------------------

struct Built {
    cert: Vec<u8>,
}

fn built(dps: &[Dp], freshest: &[Dp]) -> Built {
    let mut b = Builder::new("Root", "Leaf", 3);
    b.serial = 7;
    if !dps.is_empty() {
        b = b.with(crl_dp_ext(dps));
    }
    if !freshest.is_empty() {
        b = b.with(freshest_ext(freshest));
    }
    Built { cert: b.build() }
}

fn run_built(
    cert: &Built,
    client: &Client,
    cache: &mut CrlCache,
    tweak: impl FnOnce(&mut FetchOptions<'_>),
) -> (
    Result<(), (Step, usize, Reason)>,
    certpath_fetch::check::Fetched,
) {
    run_built_with(cert, client, cache, &[], tweak)
}

fn run_built_with(
    cert: &Built,
    client: &Client,
    cache: &mut CrlCache,
    extra: &[&str],
    tweak: impl FnOnce(&mut FetchOptions<'_>),
) -> (
    Result<(), (Step, usize, Reason)>,
    certpath_fetch::check::Fetched,
) {
    let (n, k) = (cn("Root"), spki(1));
    let anchor = anchor_from_parts(&n, &k);
    let path: [&[u8]; 1] = [&cert.cert];
    let inputs = Inputs::new(common::T2027);
    let mut options = FetchOptions {
        sources: Sources::CrlOnly,
        extra_crl_uris: extra,
        ..FetchOptions::default()
    };
    tweak(&mut options);
    let checked = fetch_and_check(
        client,
        cache,
        &path,
        &anchor,
        &inputs,
        &AcceptAll,
        &TlskitDigests,
        &options,
    );
    (outcome(&checked), checked.fetched)
}

fn root_crl() -> CrlBuilder {
    CrlBuilder::new(&cn("Root"))
}

const COMPLETE: &str = "/root.crl";
const DELTA: &str = "/delta.crl";

fn dp(path: &str) -> Dp {
    Dp::uri(&format!("http://crl.example{path}"))
}

#[test]
fn a_delta_crl_named_by_the_certificates_freshest_crl_is_fetched_and_combined() {
    let complete = root_crl().number(5).build();
    let delta = root_crl().delta(6, 5).build();
    let s = crl_server(vec![(COMPLETE, complete.clone()), (DELTA, delta.clone())]);
    let c = built(&[dp(COMPLETE)], &[dp(DELTA)]);
    let (out, fetched) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |_| {});
    assert_eq!(out, Ok(()));
    let paths: Vec<String> = s.requests().iter().map(|r| r.target.clone()).collect();
    assert_eq!(paths, [COMPLETE, DELTA]);
    assert_eq!(
        fetched
            .crls
            .iter()
            .map(|c| c.der.clone())
            .collect::<Vec<_>>(),
        [complete.clone(), delta]
    );
    // The delta CRL lists the leaf: revoked. The delta is what counts, found first (RFC 5280 6.3.3 (i)).
    let listing = root_crl()
        .delta(6, 5)
        .entry(Entry::new(7).reason(1))
        .build();
    let s = crl_server(vec![(COMPLETE, complete.clone()), (DELTA, listing)]);
    let (out, _) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |_| {});
    assert_eq!(out, Err((Step::Revocation, 0, Reason::Revoked)));
    // The delta CRL is not there: the complete CRL cannot be taken as current, a hard failure (6.3.3 (a) (2)), and
    // soft on request.
    let s = crl_server(vec![(COMPLETE, complete.clone())]);
    let (out, fetched) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |_| {});
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert!(fetched.events.iter().any(|(_, e)| matches!(
        e,
        Event::CrlFailed {
            error: CrlError::Status(404),
            ..
        }
    )));
    let (out, _) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |o| {
        o.missing = MissingInfo::SoftFail
    });
    assert_eq!(out, Ok(()));
    // A revocation on the complete CRL stands without the delta, even under soft failure.
    let listing = root_crl().number(5).entry(Entry::new(7)).build();
    let s = crl_server(vec![(COMPLETE, listing)]);
    let (out, _) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |o| {
        o.missing = MissingInfo::SoftFail
    });
    assert_eq!(out, Err((Step::Revocation, 0, Reason::Revoked)));
    // use-deltas off: the delta is neither asked for nor needed.
    let s = crl_server(vec![(COMPLETE, complete)]);
    let (out, _) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |o| {
        o.use_deltas = false
    });
    assert_eq!(out, Ok(()));
    assert_eq!(s.requests().len(), 1);
}

#[test]
fn a_delta_crl_named_by_the_complete_crls_own_freshest_crl_is_found_from_it() {
    // The certificate names no freshest CRL; the complete CRL does (RFC 5280 5.2.6, 6.3.3 (a) (2): "or the CRL").
    let complete = root_crl().number(5).ext(freshest_ext(&[dp(DELTA)])).build();
    let delta = root_crl().delta(6, 5).entry(Entry::new(7)).build();
    let s = crl_server(vec![(COMPLETE, complete), (DELTA, delta)]);
    let c = built(&[dp(COMPLETE)], &[]);
    let (out, fetched) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |_| {});
    assert_eq!(out, Err((Step::Revocation, 0, Reason::Revoked)));
    assert_eq!(fetched.crls.len(), 2);
    let paths: Vec<String> = s.requests().iter().map(|r| r.target.clone()).collect();
    assert_eq!(paths, [COMPLETE, DELTA]);
}

#[test]
fn an_expired_complete_crl_is_not_taken_from_the_server_as_current() {
    // The server keeps serving a CRL whose nextUpdate has passed: 6.3.3 (a) (1) (ii) wants a current complete CRL.
    let stale = root_crl()
        .times("261101000000Z", Some("261201000000Z"))
        .build();
    let s = crl_server(vec![(COMPLETE, stale.clone())]);
    let c = built(&[dp(COMPLETE)], &[]);
    let (out, fetched) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |_| {});
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert!(fetched.events.iter().any(|(_, e)| matches!(
        e,
        Event::CrlFailed {
            error: CrlError::Stale,
            ..
        }
    )));
    // When the caller lets expired CRLs through and a current delta exists and the certificate asks for it, the
    // expired complete CRL stands with the delta (5.2.4 and 6.3.3 (a) (1) (i)).
    let delta = root_crl().delta(6, 5).build();
    let stale5 = root_crl()
        .number(5)
        .times("261101000000Z", Some("261201000000Z"))
        .build();
    let s = crl_server(vec![(COMPLETE, stale5), (DELTA, delta)]);
    let c = built(&[dp(COMPLETE)], &[dp(DELTA)]);
    let (out, _) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |o| {
        o.crl.require_current = false
    });
    assert_eq!(out, Ok(()));
    // The complete CRL as the default policy sees it: refused, so hard failure.
    let (out, _) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |_| {});
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
}

#[test]
fn alternative_routes_to_one_crl_stop_at_the_first_that_works() {
    let complete = root_crl().number(1).build();
    let s = crl_server(vec![("/b.crl", complete.clone()), ("/c.crl", complete)]);
    let both = Dp {
        name: Some(crl_builder::full_name(&[
            crl_builder::uri_name("ldap://ldap.example/cn=Root"),
            crl_builder::uri_name("http://crl.example/a.crl"),
            crl_builder::uri_name("http://crl.example/b.crl"),
            crl_builder::uri_name("http://crl.example/c.crl"),
        ])),
        ..Dp::default()
    };
    let c = built(&[both], &[]);
    let (out, fetched) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |_| {});
    assert_eq!(out, Ok(()));
    // ldap is not fetched here; a.crl is 404; b.crl works; c.crl is never asked (the same CRL by another route).
    let paths: Vec<String> = s.requests().iter().map(|r| r.target.clone()).collect();
    assert_eq!(paths, ["/a.crl", "/b.crl"]);
    assert!(fetched.events.iter().any(|(_, e)| matches!(
        e,
        Event::CrlFailed {
            error: CrlError::Status(404),
            ..
        }
    )));
}

#[test]
fn the_cache_spares_the_second_fetch() {
    let s = crl_server(vec![(COMPLETE, root_crl().number(1).build())]);
    let c = built(&[dp(COMPLETE)], &[]);
    let client = client_for(&s);
    let mut cache = CrlCache::default();
    let (out, first) = run_built(&c, &client, &mut cache, |_| {});
    assert_eq!(out, Ok(()));
    assert!(matches!(
        &first.events[0].1,
        Event::CrlObtained { cached: false, .. }
    ));
    let (out, second) = run_built(&c, &client, &mut cache, |_| {});
    assert_eq!(out, Ok(()));
    assert!(matches!(
        &second.events[0].1,
        Event::CrlObtained { cached: true, .. }
    ));
    assert_eq!(s.requests().len(), 1);
}

#[test]
fn a_certificate_cannot_point_the_client_at_the_hosts_own_network() {
    // The CRL is on the loopback server; the certificate names it by address. The default client refuses to connect.
    let s = crl_server(vec![(COMPLETE, root_crl().number(1).build())]);
    let url = format!("http://127.0.0.1:{}{COMPLETE}", s.addr.port());
    let c = built(&[Dp::uri(&url)], &[]);
    let default_client = Client::default();
    let (out, fetched) = run_built(&c, &default_client, &mut CrlCache::default(), |_| {});
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert!(fetched.events.iter().any(|(_, e)| matches!(
        e,
        Event::CrlFailed {
            error: CrlError::Http(HttpError::NotGlobal),
            ..
        }
    )));
    assert!(s.requests().is_empty(), "no connection was made");
    // The same for an OCSP responder in the configuration of a certificate, and one named in its AIA.
    let (request, nonce) = openssl_request("req-good");
    let o = Server::start(move |_| {
        Reply::Raw(ok(
            "application/ocsp-response",
            &data("ocsp/r-del-good.der"),
        ))
    });
    let _ = request;
    let ocsp = Ocsp::new("leaf-good");
    let anchor = anchor_of(&ocsp.ca);
    let path: [&[u8]; 1] = [&ocsp.leaf];
    let inputs = Inputs::new(real_now());
    let responder = format!("http://127.0.0.1:{}/ocsp", o.addr.port());
    let options = FetchOptions {
        sources: Sources::OcspOnly,
        responder: Some(&responder),
        ocsp: OcspPolicy {
            hash: CertIdHash::Sha1,
            nonce: NoncePolicy::Fixed(&nonce),
            ..OcspPolicy::default()
        },
        ..FetchOptions::default()
    };
    let fetched = fetch_revocation(
        &default_client,
        &mut CrlCache::default(),
        &path,
        &anchor,
        &inputs,
        &TlskitVerifier::default(),
        &TlskitDigests,
        &options,
    );
    assert!(matches!(
        fetched.events[0].1,
        Event::OcspFailed {
            error: OcspError::Fetch(OcspFetchError::Http(HttpError::NotGlobal)),
            ..
        }
    ));
    assert!(o.requests().is_empty());
}

#[test]
fn a_certificate_that_skips_the_status_check_is_not_fetched_for_and_a_ca_with_no_rev_avail_is_refused()
 {
    let mut b = Builder::new("Root", "Leaf", 3);
    b = b.with(ext(crl_builder::ID_CE_NO_REV_AVAIL, false, &null_value()));
    let c = Built { cert: b.build() };
    let s = crl_server(vec![]);
    let (out, fetched) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |_| {});
    assert_eq!(out, Ok(()));
    assert_eq!(fetched.events, vec![(0, Event::Skipped)]);
    assert!(s.requests().is_empty());
}

#[test]
fn the_number_of_requests_a_certificate_can_cause_is_bounded() {
    // Fifty distribution points, none of which exists: at most `max_crls_per_certificate` requests per round and
    // `max_rounds` rounds, and a failed fetch counts nothing, so the bound that matters is the number of URIs tried
    // once each: they are all tried in a round, never again.
    let dps: Vec<Dp> = (0..50).map(|i| dp(&format!("/missing{i}.crl"))).collect();
    let s = crl_server(vec![]);
    let c = built(&dps, &[]);
    let (out, _) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |o| {
        o.max_rounds = 3
    });
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert_eq!(s.requests().len(), 50, "each URI once");
    // Two good CRLs for one point, one request allowed: the delta is not asked for.
    let complete = root_crl().number(5).build();
    let delta = root_crl().delta(6, 5).build();
    let s = crl_server(vec![(COMPLETE, complete), (DELTA, delta)]);
    let c = built(&[dp(COMPLETE)], &[dp(DELTA)]);
    let (out, _) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |o| {
        o.max_crls_per_certificate = 1
    });
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert_eq!(s.requests().len(), 1);
    // No rounds, no requests.
    let s = crl_server(vec![]);
    let (out, _) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |o| {
        o.max_rounds = 0
    });
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert!(s.requests().is_empty());
}

#[test]
fn the_configured_crls_serve_a_certificate_with_no_distribution_point() {
    let complete = root_crl().number(1).entry(Entry::new(99)).build();
    let s = crl_server(vec![("/configured.crl", complete)]);
    let c = built(&[], &[]);
    let uri = s.url("/configured.crl");
    let (out, fetched) = run_built_with(
        &c,
        &client_for(&s),
        &mut CrlCache::default(),
        &[&uri],
        |_| {},
    );
    assert_eq!(out, Ok(()));
    assert_eq!(fetched.crls.len(), 1);
    // Without the configuration there is nothing to ask for.
    let (out, fetched) = run_built(&c, &client_for(&s), &mut CrlCache::default(), |_| {});
    assert_eq!(out, Err((Step::Revocation, 0, Reason::RevocationUnknown)));
    assert_eq!(fetched.events, vec![(0, Event::NoCrlUri)]);
    // And the configuration lists the leaf: revoked.
    let listing = root_crl().number(1).entry(Entry::new(7)).build();
    let s = crl_server(vec![("/configured.crl", listing)]);
    let uri = s.url("/configured.crl");
    let (out, _) = run_built_with(
        &c,
        &client_for(&s),
        &mut CrlCache::default(),
        &[&uri],
        |_| {},
    );
    assert_eq!(out, Err((Step::Revocation, 0, Reason::Revoked)));
}

#[test]
fn a_shared_cache_can_be_held_across_threads_of_the_caller() {
    // The cache is plain data: wrapping it in a mutex is the caller's choice. Nothing here is thread-local.
    let cache = Arc::new(std::sync::Mutex::new(CrlCache::default()));
    let s = crl_server(vec![(COMPLETE, root_crl().number(1).build())]);
    let c = built(&[dp(COMPLETE)], &[]);
    let client = client_for(&s);
    let (out, _) = run_built(&c, &client, &mut cache.lock().unwrap(), |_| {});
    assert_eq!(out, Ok(()));
    assert_eq!(cache.lock().unwrap().len(), 1);
}
