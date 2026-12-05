//! Fetching the certificates of `id-ad-caIssuers` locations (RFC 5280 4.2.2.1, `certpath_fetch::issuers`): one URI
//! (a DER certificate, a certs-only message, the content types, PEM, size, status, `ldap` and `ftp`, the address policy),
//! and the pool filled for the gaps of a certificate (RFC 4158 6.3): what is fetched, when it is not, the budget. The
//! certificates come from the shared DER writer (the signatures are dummies: the verifier of the end to end tests in
//! `build.rs` decides who signed whom); the certs-only messages are OpenSSL's (`tests/data/caissuers`).
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty,
    clippy::large_types_passed_by_value
)]
mod support;

#[path = "../../../tests/common/mod.rs"]
mod common;

use certpath::{CertView, Inputs, TrustAnchor};
use certpath_fetch::cms::CmsError;
use certpath_fetch::http::{Client, HttpError};
use certpath_fetch::issuers::{
    IssuerError, IssuerEvent, IssuerPolicy, PoolOptions, fetch_issuer_pool, fetch_issuers,
    issuer_uris,
};
use common::{Builder, T2027, ext, oid, seq, tlv};
use support::{Reply, Routed, Server, client_for, data, ok, redirect, response};
use x509kit::Policy;

const CA_ISSUERS: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 2];
const OCSP: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1];

/// An `authorityInfoAccess` extension with these `(method, location)` pairs.
fn aia(entries: &[(&[u64], &str)]) -> Vec<u8> {
    let descs: Vec<Vec<u8>> = entries
        .iter()
        .map(|(m, uri)| seq(&[&oid(m), &tlv(0x86, uri.as_bytes())]))
        .collect();
    let refs: Vec<&[u8]> = descs.iter().map(Vec::as_slice).collect();
    ext(&[1, 3, 6, 1, 5, 5, 7, 1, 1], false, &seq(&refs))
}

fn ca_cert(issuer: &str, subject: &str, key: u8, uris: &[&str]) -> Vec<u8> {
    let entries: Vec<(&[u64], &str)> = uris.iter().map(|u| (CA_ISSUERS, *u)).collect();
    let mut b = Builder::new(issuer, subject, key).ca(None);
    if !entries.is_empty() {
        b = b.with(aia(&entries));
    }
    b.build()
}

fn view(der: &[u8]) -> CertView<'_> {
    CertView::read(der, &Policy::STRICT).unwrap()
}

fn read_all() -> IssuerPolicy {
    IssuerPolicy::default()
}

fn fetch(s: &Routed, path: &str) -> Result<certpath_fetch::issuers::FetchedIssuers, IssuerError> {
    fetch_issuers(&s.client(), &s.url(path), &read_all(), &Policy::STRICT)
}

#[test]
fn the_ca_issuers_locations_are_read_and_only_those() {
    let der = Builder::new("Root", "Leaf", 3)
        .with(aia(&[
            (OCSP, "http://ocsp.example/"),
            (CA_ISSUERS, "http://ca.example/int.cer"),
            (
                CA_ISSUERS,
                "ldap://ldap.example/cn=Int?cACertificate;binary",
            ),
            (CA_ISSUERS, "ftp://ftp.example/int.cer"),
        ]))
        .build();
    assert_eq!(
        issuer_uris(&view(&der)),
        Some(vec![
            "http://ca.example/int.cer",
            "ldap://ldap.example/cn=Int?cACertificate;binary",
            "ftp://ftp.example/int.cer"
        ])
    );
    // No authorityInfoAccess: none, which is an answer. An extension that does not decode: no answer.
    let none = Builder::new("Root", "Leaf", 3).build();
    assert_eq!(issuer_uris(&view(&none)), Some(vec![]));
    let only_ocsp = Builder::new("Root", "Leaf", 3)
        .with(aia(&[(OCSP, "http://ocsp.example/")]))
        .build();
    assert_eq!(issuer_uris(&view(&only_ocsp)), Some(vec![]));
    let broken = Builder::new("Root", "Leaf", 3)
        .with(ext(&[1, 3, 6, 1, 5, 5, 7, 1, 1], false, &tlv(0x04, b"xx")))
        .build();
    assert_eq!(issuer_uris(&view(&broken)), None);
}

#[test]
fn a_single_der_certificate_is_fetched_and_the_content_decides() {
    let int = ca_cert("Root", "Int", 2, &[]);
    for ct in [
        "application/pkix-cert",
        "Application/PKIX-Cert; charset=binary",
        "application/x-x509-ca-cert",
        "application/octet-stream",
        // The type is a hint (RFC 5280 4.2.2.1 paragraph 15): a CMS type with a certificate in it is a certificate.
        "application/pkcs7-mime",
    ] {
        let s = Routed::start();
        s.serve("/int.cer", ct, &int);
        let got = fetch(&s, "/int.cer").unwrap_or_else(|e| panic!("{ct}: {e:?}"));
        assert_eq!(got.certificates, vec![int.clone()]);
        assert_eq!(got.skipped, 0);
        assert_eq!(got.uri, s.url("/int.cer"));
        let seen = &s.server.requests()[0];
        assert!(
            seen.header("accept")
                .unwrap()
                .contains("application/pkix-cert")
        );
    }
    for ct in [
        "text/html",
        "text/plain",
        "application/pkix-crl",
        "application/ocsp-response",
        "garbage",
        "",
    ] {
        let s = Routed::start();
        s.serve("/int.cer", ct, &int);
        assert_eq!(
            fetch(&s, "/int.cer"),
            Err(IssuerError::ContentType),
            "{ct:?}"
        );
    }
    // No Content-Type at all: a SHOULD, so allowed by default and refusable.
    let s = Routed::start();
    s.serve_raw("/int.cer", response("200 OK", &[], &int));
    assert!(fetch(&s, "/int.cer").is_ok());
    let strict = IssuerPolicy {
        allow_missing_content_type: false,
        ..IssuerPolicy::default()
    };
    assert_eq!(
        fetch_issuers(&s.client(), &s.url("/int.cer"), &strict, &Policy::STRICT),
        Err(IssuerError::ContentType)
    );
}

#[test]
fn pem_garbage_and_the_wrong_status_are_refused_by_their_own_reasons() {
    let int = ca_cert("Root", "Int", 2, &[]);
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        certpath_fetch::ocsp::base64(&int)
    );
    let s = Routed::start();
    s.serve("/pem", "application/pkix-cert", pem.as_bytes());
    s.serve(
        "/pem2",
        "application/octet-stream",
        format!("\r\n  {pem}").as_bytes(),
    );
    s.serve("/junk", "application/pkix-cert", b"<html>sorry</html>");
    s.serve("/empty", "application/pkix-cert", b"");
    // A SEQUENCE that is no certificate and no message.
    s.serve("/seq", "application/pkix-cert", &seq(&[&tlv(0x02, &[1])]));
    assert_eq!(fetch(&s, "/pem"), Err(IssuerError::Pem));
    assert_eq!(fetch(&s, "/pem2"), Err(IssuerError::Pem));
    assert_eq!(fetch(&s, "/junk"), Err(IssuerError::NotACertificate));
    assert_eq!(fetch(&s, "/empty"), Err(IssuerError::NotACertificate));
    assert_eq!(fetch(&s, "/seq"), Err(IssuerError::NotACertificate));
    assert_eq!(fetch(&s, "/missing"), Err(IssuerError::Status(404)));
    s.serve_raw("/moved", redirect(301, "/int.cer"));
    s.serve("/int.cer", "application/pkix-cert", &int);
    assert_eq!(fetch(&s, "/moved").unwrap().certificates, vec![int]);
    // The size cap, enforced as the HTTP client enforces it.
    s.serve("/big", "application/pkix-cert", &vec![0x30; 4096]);
    let tiny = IssuerPolicy {
        max_len: 1024,
        ..IssuerPolicy::default()
    };
    assert_eq!(
        fetch_issuers(&s.client(), &s.url("/big"), &tiny, &Policy::STRICT),
        Err(IssuerError::Http(HttpError::BodyTooLarge))
    );
}

#[test]
fn a_certs_only_message_gives_its_certificates_whatever_its_type() {
    let three = data("caissuers/root-int-leaf.p7c");
    let s = Routed::start();
    s.serve("/bundle.p7c", "application/pkcs7-mime", &three);
    s.serve("/bundle-as-cert", "application/pkix-cert", &three);
    s.serve("/bundle-octets", "application/octet-stream", &three);
    for path in ["/bundle.p7c", "/bundle-as-cert", "/bundle-octets"] {
        let got = fetch(&s, path).unwrap();
        assert_eq!(
            got.certificates,
            vec![
                data("chains/root.der"),
                data("chains/int-ca.der"),
                data("chains/leaf.der")
            ],
            "{path}"
        );
    }
    // A member that is a SEQUENCE and no certificate is skipped and counted, the others stay.
    let root = data("chains/root.der");
    let junk = seq(&[&tlv(0x02, &[1])]);
    let msg = cms_with(&[&junk, &root, &root]);
    s.serve("/mixed", "application/pkcs7-mime", &msg);
    let got = fetch(&s, "/mixed").unwrap();
    assert_eq!(got.certificates, vec![root.clone()]);
    assert_eq!(got.skipped, 1);
    // Nothing usable in it.
    s.serve("/useless", "application/pkcs7-mime", &cms_with(&[&junk]));
    assert_eq!(fetch(&s, "/useless"), Err(IssuerError::NoUsableCertificate));
    // A message that carries a signer is not certs-only; a CMS message of another type is no certificate.
    s.serve("/signed", "application/pkcs7-mime", &cms_signed(&root));
    assert_eq!(
        fetch(&s, "/signed"),
        Err(IssuerError::Cms(CmsError::NotCertsOnly))
    );
    let other = seq(&[
        &oid(&[1, 2, 840, 113_549, 1, 7, 1]),
        &tlv(0xa0, &tlv(0x04, b"x")),
    ]);
    s.serve("/data", "application/pkcs7-mime", &other);
    assert_eq!(fetch(&s, "/data"), Err(IssuerError::NotACertificate));
}

fn cms_with(certs: &[&[u8]]) -> Vec<u8> {
    let encap = seq(&[&oid(&[1, 2, 840, 113_549, 1, 7, 1])]);
    let signed = seq(&[
        &tlv(0x02, &[1]),
        &common::set(&[]),
        &encap,
        &tlv(0xa0, &common::cat(certs)),
        &common::set(&[]),
    ]);
    seq(&[&oid(&[1, 2, 840, 113_549, 1, 7, 2]), &tlv(0xa0, &signed)])
}

fn cms_signed(cert: &[u8]) -> Vec<u8> {
    let encap = seq(&[&oid(&[1, 2, 840, 113_549, 1, 7, 1])]);
    let signed = seq(&[
        &tlv(0x02, &[1]),
        &common::set(&[]),
        &encap,
        &tlv(0xa0, cert),
        &common::set(&[&seq(&[&tlv(0x02, &[1])])]),
    ]);
    seq(&[&oid(&[1, 2, 840, 113_549, 1, 7, 2]), &tlv(0xa0, &signed)])
}

#[test]
fn ldap_and_ftp_are_refused_by_name_and_nothing_is_sent() {
    let s = Routed::start();
    let c = s.client();
    let p = IssuerPolicy::default();
    for (uri, why) in [
        (
            "ldap://ldap.example/cn=Int,dc=example?cACertificate;binary",
            IssuerError::Ldap,
        ),
        (
            "LDAP://ldap.example/cn=Int?cACertificate;binary",
            IssuerError::Ldap,
        ),
        ("ldap:///cn=Int?cACertificate;binary", IssuerError::Ldap),
        ("ftp://ftp.example/int.cer", IssuerError::Ftp),
        ("Ftp://ftp.example/int.cer", IssuerError::Ftp),
        ("file:///etc/int.cer", IssuerError::UnsupportedScheme),
        (
            "data:application/pkix-cert;base64,AAAA",
            IssuerError::UnsupportedScheme,
        ),
    ] {
        assert_eq!(
            fetch_issuers(&c, uri, &p, &Policy::STRICT),
            Err(why),
            "{uri}"
        );
    }
    for uri in ["http://user:pw@host.example/x", "no scheme at all", ""] {
        assert!(
            matches!(
                fetch_issuers(&c, uri, &p, &Policy::STRICT),
                Err(IssuerError::Url(_))
            ),
            "{uri:?}"
        );
    }
    assert!(s.server.requests().is_empty());
}

#[test]
fn a_certificate_cannot_point_the_client_at_the_hosts_own_network() {
    let s = Routed::start();
    s.serve(
        "/int.cer",
        "application/pkix-cert",
        &ca_cert("Root", "Int", 2, &[]),
    );
    let url = format!("http://127.0.0.1:{}/int.cer", s.server.addr.port());
    let r = fetch_issuers(&Client::default(), &url, &read_all(), &Policy::STRICT);
    assert_eq!(r, Err(IssuerError::Http(HttpError::NotGlobal)));
    assert!(s.server.requests().is_empty(), "no connection was made");
}

// ---------------------------------------------------------------------------------------------------------------
// The pool
// ---------------------------------------------------------------------------------------------------------------

fn pool_of(
    s: &Routed,
    target: &[u8],
    pool: &[&[u8]],
    anchors: &[TrustAnchor<'_>],
    options: &PoolOptions,
) -> certpath_fetch::issuers::IssuerPool {
    fetch_issuer_pool(
        &s.client(),
        target,
        pool,
        anchors,
        &Inputs::new(T2027),
        options,
    )
}

#[test]
fn the_gap_below_an_anchor_is_filled_from_the_ca_issuers_location() {
    let s = Routed::start();
    let root = ca_cert("Root", "Root", 1, &[]);
    let int = ca_cert("Root", "Int", 2, &[]);
    let leaf = ca_cert("Int", "Leaf", 3, &[&s.url("/int.cer")]);
    s.serve("/int.cer", "application/pkix-cert", &int);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let got = pool_of(&s, &leaf, &[], &anchors, &PoolOptions::default());
    assert_eq!(got.fetched, vec![int.clone()]);
    assert_eq!(
        got.events,
        vec![(
            0,
            IssuerEvent::Fetched {
                uri: s.url("/int.cer"),
                added: 1,
                skipped: 0
            }
        )]
    );
    // Int's issuer is the anchor: nothing more to ask for, one request in all.
    assert_eq!(s.server.requests().len(), 1);
}

#[test]
fn what_is_fetched_is_followed_up_to_the_anchor_and_no_further() {
    let s = Routed::start();
    let root = ca_cert("Root", "Root", 1, &[]);
    let int1 = ca_cert("Root", "Int1", 2, &[]);
    let int2 = ca_cert("Int1", "Int2", 3, &[&s.url("/int1.cer")]);
    let leaf = ca_cert("Int2", "Leaf", 4, &[&s.url("/int2.cer")]);
    s.serve("/int1.cer", "application/pkix-cert", &int1);
    s.serve("/int2.cer", "application/pkix-cert", &int2);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let got = pool_of(&s, &leaf, &[], &anchors, &PoolOptions::default());
    assert_eq!(got.fetched, vec![int2.clone(), int1]);
    assert_eq!(got.events.len(), 2);
    // The second event is about the first fetched certificate: index 1 (the target is 0, the pool is empty).
    assert_eq!(got.events[1].0, 1);
    // Rounds are a budget: with one round only the first hop is made.
    let s2 = Routed::start();
    let int2b = ca_cert("Int1", "Int2", 3, &[&s2.url("/int1.cer")]);
    let leaf2 = ca_cert("Int2", "Leaf", 4, &[&s2.url("/int2.cer")]);
    s2.serve(
        "/int1.cer",
        "application/pkix-cert",
        &ca_cert("Root", "Int1", 2, &[]),
    );
    s2.serve("/int2.cer", "application/pkix-cert", &int2b);
    let one_round = PoolOptions {
        max_rounds: 1,
        ..PoolOptions::default()
    };
    let got = pool_of(&s2, &leaf2, &[], &anchors, &one_round);
    assert_eq!(got.fetched, vec![int2b]);
    assert_eq!(s2.server.requests().len(), 1);
}

#[test]
fn a_gap_that_is_not_one_is_not_fetched_for() {
    let s = Routed::start();
    let root = ca_cert("Root", "Root", 1, &[]);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let loc = s.url("/x.cer");
    // The issuer is an anchor.
    let under_root = ca_cert("Root", "Int", 2, &[&loc]);
    assert!(
        pool_of(&s, &under_root, &[], &anchors, &PoolOptions::default())
            .events
            .is_empty()
    );
    // The issuer is in the pool.
    let int = ca_cert("Root", "Int", 2, &[]);
    let leaf = ca_cert("Int", "Leaf", 3, &[&loc]);
    assert!(
        pool_of(&s, &leaf, &[&int], &anchors, &PoolOptions::default())
            .events
            .is_empty()
    );
    // The certificate is self-issued (a root that is not an anchor asks nobody).
    let other_root = ca_cert("Other", "Other", 5, &[&loc]);
    assert!(
        pool_of(&s, &other_root, &[], &anchors, &PoolOptions::default())
            .events
            .is_empty()
    );
    // A certificate that no certificate of the pool is the issuer of, and no location: told so.
    let orphan = ca_cert("Nobody", "Orphan", 6, &[]);
    let got = pool_of(&s, &orphan, &[], &anchors, &PoolOptions::default());
    assert_eq!(got.events, vec![(0, IssuerEvent::NoUri)]);
    // One whose extension cannot be read: not "no location".
    let broken = Builder::new("Nobody", "Orphan", 6)
        .with(ext(&[1, 3, 6, 1, 5, 5, 7, 1, 1], false, &tlv(0x04, b"xx")))
        .build();
    let got = pool_of(&s, &broken, &[], &anchors, &PoolOptions::default());
    assert_eq!(got.events, vec![(0, IssuerEvent::Unreadable)]);
    assert!(s.server.requests().is_empty());
}

#[test]
fn a_candidate_whose_key_identifier_says_it_is_another_key_does_not_close_the_gap() {
    // RFC 4158 5.3 makes identifiers hints and never eliminations: the decoy is still in the pool for the search to
    // try, but it does not stop the location of the certificate from being asked.
    let s = Routed::start();
    let ski = |id: &[u8]| ext(&[2, 5, 29, 14], false, &common::octets(id));
    let aki = |id: &[u8]| ext(&[2, 5, 29, 35], false, &seq(&[&tlv(0x80, id)]));
    let root = ca_cert("Root", "Root", 1, &[]);
    let decoy = Builder::new("Root", "Int", 9)
        .ca(None)
        .with(ski(&[9]))
        .build();
    let real = Builder::new("Root", "Int", 2)
        .ca(None)
        .with(ski(&[2]))
        .build();
    let leaf = Builder::new("Int", "Leaf", 3)
        .with(aki(&[2]))
        .with(aia(&[(CA_ISSUERS, &s.url("/int.cer"))]))
        .build();
    s.serve("/int.cer", "application/pkix-cert", &real);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let got = pool_of(&s, &leaf, &[&decoy], &anchors, &PoolOptions::default());
    assert_eq!(got.fetched, vec![real.clone()]);
    // With the right certificate already known, nothing is asked.
    let s2 = Routed::start();
    let leaf2 = Builder::new("Int", "Leaf", 3)
        .with(aki(&[2]))
        .with(aia(&[(CA_ISSUERS, &s2.url("/int.cer"))]))
        .build();
    assert!(
        pool_of(
            &s2,
            &leaf2,
            &[&decoy, &real],
            &anchors,
            &PoolOptions::default()
        )
        .events
        .is_empty()
    );
    assert!(s2.server.requests().is_empty());
}

#[test]
fn alternative_locations_are_tried_in_order_until_one_gives_the_issuer() {
    let s = Routed::start();
    let root = ca_cert("Root", "Root", 1, &[]);
    let int = ca_cert("Root", "Int", 2, &[]);
    let wrong = ca_cert("Root", "Elsewhere", 7, &[]);
    let leaf = ca_cert(
        "Int",
        "Leaf",
        3,
        &[
            &s.url("/gone.cer"),
            &s.url("/wrong.cer"),
            "ldap://ldap.example/cn=Int?cACertificate;binary",
            "ftp://ftp.example/int.cer",
            &s.url("/int.cer"),
            &s.url("/never.cer"),
        ],
    );
    s.serve("/wrong.cer", "application/pkix-cert", &wrong);
    s.serve("/int.cer", "application/pkix-cert", &int);
    s.serve("/never.cer", "application/pkix-cert", &int);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let got = pool_of(&s, &leaf, &[], &anchors, &PoolOptions::default());
    // The certificate of the wrong subject is kept (it is untrusted data for the search to judge), the issuer is found
    // at the fifth location and the sixth is not asked.
    assert_eq!(got.fetched, vec![wrong, int]);
    let targets: Vec<String> = s
        .server
        .requests()
        .iter()
        .map(|r| r.target.clone())
        .collect();
    assert_eq!(targets, ["/gone.cer", "/wrong.cer", "/int.cer"]);
    assert!(matches!(
        got.events[0].1,
        IssuerEvent::Failed {
            error: IssuerError::Status(404),
            ..
        }
    ));
    assert!(matches!(
        got.events[2].1,
        IssuerEvent::Failed {
            error: IssuerError::Ldap,
            ..
        }
    ));
    assert!(matches!(
        got.events[3].1,
        IssuerEvent::Failed {
            error: IssuerError::Ftp,
            ..
        }
    ));
}

#[test]
fn the_budgets_bound_what_a_chain_of_locations_can_cost() {
    let s = Routed::start();
    // A chain of eight CAs, each naming the next one's location; the anchor is none of them.
    let n = 8usize;
    let mut certs: Vec<Vec<u8>> = Vec::new();
    for i in 0..n {
        let uri = s.url(&format!("/c{}.cer", i + 1));
        certs.push(ca_cert(
            &format!("C{}", i + 1),
            &format!("C{i}"),
            u8::try_from(i + 10).unwrap(),
            &[&uri],
        ));
        s.serve(&format!("/c{i}.cer"), "application/pkix-cert", &certs[i]);
    }
    let anchor_cert = ca_cert("Z", "Z", 99, &[]);
    let av = view(&anchor_cert);
    let anchors = [TrustAnchor::from_certificate(&av)];
    let target = ca_cert("C0", "Target", 50, &[&s.url("/c0.cer")]);
    let all = pool_of(
        &s,
        &target,
        &[],
        &anchors,
        &PoolOptions {
            max_rounds: 20,
            max_fetches: 100,
            max_pool: 100,
            ..PoolOptions::default()
        },
    );
    assert_eq!(
        all.fetched.len(),
        n,
        "every hop is followed when the budget allows"
    );
    // Fetches.
    let few = PoolOptions {
        max_rounds: 20,
        max_fetches: 3,
        max_pool: 100,
        ..PoolOptions::default()
    };
    let target3 = ca_cert("C0", "Target", 50, &[&s.url("/c0.cer")]);
    let before = s.server.requests().len();
    let got = pool_of(&s, &target3, &[], &anchors, &few);
    assert_eq!(s.server.requests().len() - before, 3);
    assert_eq!(got.fetched.len(), 3);
    assert!(
        got.events
            .iter()
            .any(|(_, e)| *e == IssuerEvent::BudgetExhausted)
    );
    // Pool size: the pool never grows past max_pool.
    let before = s.server.requests().len();
    let small = PoolOptions {
        max_rounds: 20,
        max_fetches: 100,
        max_pool: 3,
        ..PoolOptions::default()
    };
    let got = pool_of(&s, &target3, &[], &anchors, &small);
    assert_eq!(
        got.fetched.len(),
        2,
        "the target and two fetched fill a pool of three"
    );
    assert!(s.server.requests().len() - before <= 3);
    // Rounds.
    let before = s.server.requests().len();
    let two = PoolOptions {
        max_rounds: 2,
        max_fetches: 100,
        max_pool: 100,
        ..PoolOptions::default()
    };
    let got = pool_of(&s, &target3, &[], &anchors, &two);
    assert_eq!(got.fetched.len(), 2);
    assert_eq!(s.server.requests().len() - before, 2);
}

#[test]
fn a_location_that_names_itself_or_a_cycle_is_fetched_once() {
    let s = Routed::start();
    // A names B's location, B names A's: every URI is asked once.
    let a = ca_cert("B", "A", 2, &[&s.url("/b.cer")]);
    let b = ca_cert("A", "B", 3, &[&s.url("/a.cer")]);
    s.serve("/a.cer", "application/pkix-cert", &a);
    s.serve("/b.cer", "application/pkix-cert", &b);
    let target = ca_cert("A", "T", 4, &[&s.url("/a.cer")]);
    let anchor_cert = ca_cert("Z", "Z", 99, &[]);
    let av = view(&anchor_cert);
    let anchors = [TrustAnchor::from_certificate(&av)];
    let got = pool_of(
        &s,
        &target,
        &[],
        &anchors,
        &PoolOptions {
            max_rounds: 50,
            max_fetches: 50,
            max_pool: 50,
            ..PoolOptions::default()
        },
    );
    assert_eq!(got.fetched.len(), 2);
    assert_eq!(s.server.requests().len(), 2);
}

#[test]
fn a_location_is_asked_once_whatever_certificate_names_it_and_in_whatever_spelling() {
    // Two certificates with a gap name the same location (spelled with another case, and with an explicit empty path
    // segment normalised) and the answer closes neither: one request in all, the second certificate is not told "asked
    // again".
    let s = Routed::start();
    let root = ca_cert("Root", "Root", 1, &[]);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let wrong = ca_cert("Root", "Elsewhere", 7, &[]);
    s.serve("/int.cer", "application/pkix-cert", &wrong);
    let port = s.server.addr.port();
    let one = ca_cert(
        "Int",
        "Leaf1",
        3,
        &[&format!("http://test.example:{port}/int.cer")],
    );
    let two = ca_cert(
        "Int",
        "Leaf2",
        4,
        &[&format!("HTTP://TEST.example:{port}/int.cer")],
    );
    let got = pool_of(&s, &one, &[&two], &anchors, &PoolOptions::default());
    assert_eq!(s.server.requests().len(), 1);
    assert_eq!(got.fetched, vec![wrong]);
}

#[test]
fn what_is_already_known_is_not_added_again_and_the_pool_cap_is_exact() {
    let s = Routed::start();
    let root = ca_cert("Root", "Root", 1, &[]);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    // The location serves a certificate the pool already has: nothing is added.
    let known = ca_cert("Root", "Elsewhere", 7, &[]);
    let leaf = ca_cert("Int", "Leaf", 3, &[&s.url("/int.cer")]);
    s.serve("/int.cer", "application/pkix-cert", &known);
    let got = pool_of(&s, &leaf, &[&known], &anchors, &PoolOptions::default());
    assert!(got.fetched.is_empty());
    assert!(matches!(
        got.events[0].1,
        IssuerEvent::Fetched { added: 0, .. }
    ));
    // A pool of one holds the target and nothing is asked for.
    let got = pool_of(
        &s,
        &leaf,
        &[],
        &anchors,
        &PoolOptions {
            max_pool: 1,
            ..PoolOptions::default()
        },
    );
    assert_eq!(got.events, vec![(0, IssuerEvent::BudgetExhausted)]);
    assert_eq!(s.server.requests().len(), 1, "only the first call asked");
    // A message of three certificates is cut to what the pool has room for (the target is one of them).
    let nobody = ca_cert("Nobody", "Orphan", 6, &[&s.url("/bundle.p7c")]);
    s.serve(
        "/bundle.p7c",
        "application/pkcs7-mime",
        &data("caissuers/root-int-leaf.p7c"),
    );
    for (cap, added) in [(3usize, 2usize), (4, 3), (64, 3)] {
        let got = pool_of(
            &s,
            &nobody,
            &[],
            &anchors,
            &PoolOptions {
                max_pool: cap,
                max_rounds: 1,
                ..PoolOptions::default()
            },
        );
        assert_eq!(got.fetched.len(), added, "pool of {cap}");
    }
}

#[test]
fn hostile_answers_cost_a_bounded_amount_and_add_nothing() {
    let leaf_of = |s: &Routed| ca_cert("Int", "Leaf", 3, &[&s.url("/int.cer")]);
    let root = ca_cert("Root", "Root", 1, &[]);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    // A body that is endless: cut at the size cap, nothing is added.
    let endless = Server::start(|_| {
        Reply::Endless(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\n\r\n".to_vec(),
            vec![0x30; 1024],
        )
    });
    let leaf = ca_cert("Int", "Leaf", 3, &[&endless.url("/int.cer")]);
    let got = fetch_issuer_pool(
        &client_for(&endless),
        &leaf,
        &[],
        &anchors,
        &Inputs::new(T2027),
        &PoolOptions {
            policy: IssuerPolicy {
                max_len: 64 * 1024,
                ..IssuerPolicy::default()
            },
            ..PoolOptions::default()
        },
    );
    assert!(got.fetched.is_empty());
    assert!(matches!(
        got.events[0].1,
        IssuerEvent::Failed {
            error: IssuerError::Http(HttpError::BodyTooLarge),
            ..
        }
    ));
    // A server that closes without a byte, and one that sends junk.
    let closing = Server::start(|_| Reply::Close);
    let junk = Server::start(|_| Reply::Raw(b"not http at all".to_vec()));
    for server in [&closing, &junk] {
        let leaf = ca_cert("Int", "Leaf", 3, &[&server.url("/int.cer")]);
        let got = fetch_issuer_pool(
            &client_for(server),
            &leaf,
            &[],
            &anchors,
            &Inputs::new(T2027),
            &PoolOptions::default(),
        );
        assert!(got.fetched.is_empty());
        assert!(matches!(got.events[0].1, IssuerEvent::Failed { .. }));
    }
    // A body that answers with a certificate that is not a certificate once read (damaged): nothing is added.
    let s = Routed::start();
    let leaf = leaf_of(&s);
    let mut damaged = ca_cert("Root", "Int", 2, &[]);
    damaged[10] ^= 0xff;
    s.serve("/int.cer", "application/pkix-cert", &damaged);
    let got = pool_of(&s, &leaf, &[], &anchors, &PoolOptions::default());
    assert!(got.fetched.is_empty());
    let _ = (ok("x", b""), redirect(302, "/"));
}
