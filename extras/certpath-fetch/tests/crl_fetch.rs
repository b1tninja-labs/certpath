//! Fetching a CRL (RFC 5280 4.2.1.13 paragraph 5, RFC 2585 4): the content type, DER and not PEM, the size cap, the
//! freshness policy, and the cache keyed by URI. The CRL is the OpenSSL-built `int.crl.der` of
//! `tests/data/chains/crl` (this update 2026-11-01, next update 2027-11-01) or one built with the core's test writer.
#![allow(
    clippy::large_types_passed_by_value,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]
mod support;

#[path = "../../../tests/common/mod.rs"]
mod common;
#[path = "../../../tests/support/crl_builder.rs"]
mod crl_builder;

use certpath_fetch::crl::{
    ACCEPT, CrlCache, CrlError, CrlPolicy, FetchedCrl, fetch_cached, fetch_crl,
};
use certpath_fetch::http::HttpError;
use certpath_fetch::ocsp::base64;
use common::cn;
use crl_builder::CrlBuilder;
use support::{Reply, Server, client_for, data, ok, response, unix};

fn now() -> i64 {
    unix(2027, 1, 1, 0, 0, 0)
}

fn int_crl() -> Vec<u8> {
    data("chains/crl/int.crl.der")
}

fn serve_with_type(content_type: &str, body: Vec<u8>) -> Server {
    let content_type = content_type.to_owned();
    Server::start(move |_| Reply::Raw(ok(&content_type, &body)))
}

#[test]
fn a_der_crl_is_fetched_and_its_times_are_read() {
    let s = serve_with_type("application/pkix-crl", int_crl());
    let c = client_for(&s);
    let crl = fetch_crl(&c, &s.url("/int.crl"), now(), &CrlPolicy::default()).unwrap();
    assert_eq!(crl.der, int_crl());
    assert_eq!(crl.this_update, unix(2026, 11, 1, 0, 0, 0));
    assert_eq!(crl.next_update, Some(unix(2027, 11, 1, 0, 0, 0)));
    assert_eq!(crl.uri, s.url("/int.crl"));
    assert!(crl.is_current(now()));
    assert!(crl.is_current(unix(2027, 11, 1, 0, 0, 0)));
    assert!(!crl.is_current(unix(2027, 11, 1, 0, 0, 1)));
    assert!(!crl.is_current(unix(2026, 10, 31, 23, 59, 59)));
    // It asked for a CRL, by the types RFC 2585 and 4.2.1.13 name.
    let seen = &s.requests()[0];
    assert_eq!(seen.header("accept"), Some(ACCEPT));
    assert_eq!(seen.target, "/int.crl");
}

#[test]
fn only_the_content_types_of_a_crl_are_accepted() {
    for ct in [
        "application/pkix-crl",
        "Application/PKIX-CRL",
        "application/pkix-crl; version=1",
        "application/octet-stream",
        "APPLICATION/OCTET-STREAM; charset=binary",
    ] {
        let s = serve_with_type(ct, int_crl());
        let r = fetch_crl(&client_for(&s), &s.url("/"), now(), &CrlPolicy::default());
        assert!(r.is_ok(), "{ct}: {r:?}");
    }
    for ct in [
        "text/html",
        "text/plain",
        "application/x-pem-file",
        "application/pkix-cert",
        "application/ocsp-response",
        "application/pkcs7-mime",
        "application/pkix-crl-extra",
        "application",
        "garbage",
        "",
    ] {
        let s = serve_with_type(ct, int_crl());
        let r = fetch_crl(&client_for(&s), &s.url("/"), now(), &CrlPolicy::default());
        assert_eq!(r, Err(CrlError::ContentType), "{ct:?}");
    }
    // No Content-Type at all: a SHOULD in RFC 5280 4.2.1.13, so allowed by default and refusable.
    let body = int_crl();
    let s = Server::start(move |_| Reply::Raw(response("200 OK", &[], &body)));
    let c = client_for(&s);
    assert!(fetch_crl(&c, &s.url("/"), now(), &CrlPolicy::default()).is_ok());
    let strict = CrlPolicy {
        allow_missing_content_type: false,
        ..CrlPolicy::default()
    };
    assert_eq!(
        fetch_crl(&c, &s.url("/"), now(), &strict),
        Err(CrlError::ContentType)
    );
}

#[test]
fn pem_is_refused_whatever_the_type_says_and_so_is_everything_that_is_not_a_crl() {
    let der = int_crl();
    let pem = format!(
        "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
        base64(&der)
    )
    .into_bytes();
    for ct in ["application/pkix-crl", "application/octet-stream"] {
        let s = serve_with_type(ct, pem.clone());
        assert_eq!(
            fetch_crl(&client_for(&s), &s.url("/"), now(), &CrlPolicy::default()),
            Err(CrlError::Pem)
        );
    }
    let mut spaced = b"\r\n  ".to_vec();
    spaced.extend_from_slice(&pem);
    let s = serve_with_type("application/pkix-crl", spaced);
    assert_eq!(
        fetch_crl(&client_for(&s), &s.url("/"), now(), &CrlPolicy::default()),
        Err(CrlError::Pem)
    );
    // A certificate, a truncated CRL, a CRL with an octet more, an empty body, text.
    let mut longer = der.clone();
    longer.push(0);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("a certificate", data("chains/crl/root.der")),
        ("a truncated CRL", der[..der.len() - 1].to_vec()),
        ("half a CRL", der[..der.len() / 2].to_vec()),
        ("a CRL and an octet", longer),
        ("nothing", Vec::new()),
        ("text", b"<html>404 not found</html>".to_vec()),
        ("a bare sequence", vec![0x30, 0x00]),
    ];
    for (what, body) in cases {
        let s = serve_with_type("application/pkix-crl", body);
        assert_eq!(
            fetch_crl(&client_for(&s), &s.url("/"), now(), &CrlPolicy::default()),
            Err(CrlError::NotACrl),
            "{what}"
        );
    }
}

#[test]
fn statuses_schemes_and_sizes_are_refused() {
    for status in [
        "404 Not Found",
        "500 Internal Server Error",
        "403 Forbidden",
        "204 No Content",
    ] {
        let body = int_crl();
        let s = Server::start(move |_| {
            Reply::Raw(response(
                status,
                &["Content-Type: application/pkix-crl"],
                &body,
            ))
        });
        let r = fetch_crl(&client_for(&s), &s.url("/"), now(), &CrlPolicy::default());
        let code: u16 = status[..3].parse().unwrap();
        assert_eq!(r, Err(CrlError::Status(code)), "{status}");
    }
    // ldap, ftp and others are not fetched here.
    let s = serve_with_type("application/pkix-crl", int_crl());
    let c = client_for(&s);
    for (uri, why) in [
        (
            "ldap://ldap.example/cn=CA,dc=example?certificateRevocationList;binary",
            CrlError::Ldap,
        ),
        (
            "LDAP:///cn=CA?certificateRevocationList;binary",
            CrlError::Ldap,
        ),
        ("ftp://ftp.example/ca.crl", CrlError::Ftp),
        ("FTP://ftp.example/ca.crl", CrlError::Ftp),
        ("file:///etc/ca.crl", CrlError::UnsupportedScheme),
    ] {
        assert_eq!(
            fetch_crl(&c, uri, now(), &CrlPolicy::default()),
            Err(why),
            "{uri}"
        );
    }
    assert!(matches!(
        fetch_crl(&c, "not a uri", now(), &CrlPolicy::default()),
        Err(CrlError::Url(_) | CrlError::UnsupportedScheme)
    ));
    assert!(s.requests().is_empty());
    // The size cap, enforced as the HTTP client enforces it.
    let tiny = CrlPolicy {
        max_len: int_crl().len() - 1,
        ..CrlPolicy::default()
    };
    assert_eq!(
        fetch_crl(&c, &s.url("/"), now(), &tiny),
        Err(CrlError::Http(HttpError::BodyTooLarge))
    );
    let exact = CrlPolicy {
        max_len: int_crl().len(),
        ..CrlPolicy::default()
    };
    assert!(fetch_crl(&c, &s.url("/"), now(), &exact).is_ok());
    // An endless body is cut at the policy's cap, not the client's.
    let s = Server::start(|_| {
        Reply::Endless(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\n\r\n".to_vec(),
            vec![0x30; 8192],
        )
    });
    let capped = CrlPolicy {
        max_len: 50_000,
        ..CrlPolicy::default()
    };
    assert_eq!(
        fetch_crl(&client_for(&s), &s.url("/"), now(), &capped),
        Err(CrlError::Http(HttpError::BodyTooLarge))
    );
}

#[test]
fn the_freshness_policy_follows_this_update_and_next_update() {
    let s = serve_with_type("application/pkix-crl", int_crl());
    let c = client_for(&s);
    let default = CrlPolicy::default();
    assert_eq!(
        fetch_crl(&c, &s.url("/"), unix(2026, 10, 31, 23, 59, 59), &default),
        Err(CrlError::NotYetValid)
    );
    assert!(fetch_crl(&c, &s.url("/"), unix(2026, 11, 1, 0, 0, 0), &default).is_ok());
    assert!(fetch_crl(&c, &s.url("/"), unix(2027, 11, 1, 0, 0, 0), &default).is_ok());
    assert_eq!(
        fetch_crl(&c, &s.url("/"), unix(2027, 11, 1, 0, 0, 1), &default),
        Err(CrlError::Stale)
    );
    // The caller who wants the expired CRL (to use beside a current delta, RFC 5280 6.3.3 (a) (1) (i)) says so.
    let lax = CrlPolicy {
        require_current: false,
        ..default
    };
    let crl = fetch_crl(&c, &s.url("/"), unix(2030, 1, 1, 0, 0, 0), &lax).unwrap();
    assert!(!crl.is_current(unix(2030, 1, 1, 0, 0, 0)));
    // A CRL with no nextUpdate is never current (certpath does not use one), so it is refused under the policy.
    let open = CrlBuilder::new(&cn("Root"))
        .times("261101000000Z", None)
        .build();
    let s = serve_with_type("application/pkix-crl", open);
    assert_eq!(
        fetch_crl(&client_for(&s), &s.url("/"), now(), &default),
        Err(CrlError::NoNextUpdate)
    );
    assert!(fetch_crl(&client_for(&s), &s.url("/"), now(), &lax).is_ok());
}

fn crl_with(this: &str, next: &str, number: u64) -> Vec<u8> {
    CrlBuilder::new(&cn("Root"))
        .number(number)
        .times(this, Some(next))
        .build()
}

#[test]
fn the_cache_keeps_a_crl_until_its_next_update_and_is_keyed_by_the_normalized_uri() {
    let first = crl_with("261101000000Z", "261201000000Z", 1);
    let second = crl_with("261201000000Z", "270101000000Z", 2);
    let (a, b) = (first.clone(), second.clone());
    // The first answer until 2026-12-01 (the CRL's nextUpdate), the second after.
    let s = Server::start(move |seen| {
        let n = seen
            .target
            .trim_start_matches("/n")
            .parse::<u32>()
            .unwrap_or(0);
        Reply::Raw(ok("application/pkix-crl", if n == 0 { &a } else { &b }))
    });
    let c = client_for(&s);
    let policy = CrlPolicy::default();
    let mut cache = CrlCache::default();
    let t1 = unix(2026, 11, 15, 0, 0, 0);
    let got = fetch_cached(&mut cache, &c, &s.url("/crl"), t1, &policy).unwrap();
    assert_eq!(got.der, first);
    assert_eq!((cache.len(), s.requests().len()), (1, 1));
    // Inside its window: from the cache, and the key is the normalized URL (case, default port, dot segments).
    let t2 = unix(2026, 11, 30, 0, 0, 0);
    let again = fetch_cached(&mut cache, &c, &s.url("/crl"), t2, &policy).unwrap();
    assert_eq!(again, got);
    assert_eq!(s.requests().len(), 1);
    let port = s.addr.port();
    assert!(
        cache
            .get(&format!("HTTP://TEST.example:{port}/x/../crl"), t2)
            .is_some()
    );
    assert!(
        cache
            .get(&format!("http://test.example:{}/crl", port + 1), t2)
            .is_none()
    );
    // Past nextUpdate it is not served from the cache and is fetched again (the server has moved on only for /n1).
    let t3 = unix(2026, 12, 2, 0, 0, 0);
    assert!(cache.get(&s.url("/crl"), t3).is_none());
    let err = fetch_cached(&mut cache, &c, &s.url("/crl"), t3, &policy);
    assert_eq!(
        err,
        Err(CrlError::Stale),
        "the same expired answer is not kept as current"
    );
    assert_eq!(s.requests().len(), 2);
    let fresh = fetch_cached(&mut cache, &c, &s.url("/n1"), t3, &policy).unwrap();
    assert_eq!(fresh.der, second);
    assert_eq!(s.requests().len(), 3);
    // An entry that is not current when offered is not kept.
    let mut cache = CrlCache::default();
    let dead = FetchedCrl {
        uri: "http://x.example/a".to_owned(),
        der: first.clone(),
        this_update: unix(2026, 11, 1, 0, 0, 0),
        next_update: Some(unix(2026, 12, 1, 0, 0, 0)),
    };
    assert!(!cache.insert(dead.clone(), unix(2026, 12, 2, 0, 0, 0)));
    assert!(cache.is_empty());
    assert!(cache.insert(dead, unix(2026, 11, 2, 0, 0, 0)));
    assert_eq!(cache.bytes(), first.len());
    cache.purge(unix(2026, 12, 2, 0, 0, 0));
    assert_eq!((cache.len(), cache.bytes()), (0, 0));
}

#[test]
fn the_cache_is_bounded_in_entries_and_in_octets() {
    let t = unix(2026, 11, 15, 0, 0, 0);
    let mk = |name: &str, next: &str, pad: usize| {
        let der = CrlBuilder::new(&cn(name))
            .times("261101000000Z", Some(next))
            .ext(common::ext(
                &[1, 2, 3, 4, 5],
                false,
                &common::octets(&vec![0u8; pad]),
            ))
            .build();
        FetchedCrl {
            uri: format!("http://{}.example/crl", name.to_ascii_lowercase()),
            this_update: unix(2026, 11, 1, 0, 0, 0),
            next_update: None,
            der,
        }
    };
    let mut cache = CrlCache::new(2, usize::MAX);
    let mut a = mk("A", "261201000000Z", 0);
    a.next_update = Some(unix(2026, 12, 1, 0, 0, 0));
    let mut b = mk("B", "270101000000Z", 0);
    b.next_update = Some(unix(2027, 1, 1, 0, 0, 0));
    let mut c = mk("C", "270201000000Z", 0);
    c.next_update = Some(unix(2027, 2, 1, 0, 0, 0));
    assert!(cache.insert(a.clone(), t));
    assert!(cache.insert(b.clone(), t));
    // Full: the entry that expires soonest goes.
    assert!(cache.insert(c.clone(), t));
    assert_eq!(cache.len(), 2);
    assert!(cache.get(&a.uri, t).is_none());
    assert!(cache.get(&b.uri, t).is_some() && cache.get(&c.uri, t).is_some());
    // The same URI replaces its entry and does not grow the cache.
    assert!(cache.insert(b.clone(), t));
    assert_eq!(cache.len(), 2);
    // By octets: one entry that is larger than the whole cache is not kept, and does not evict the others.
    let big_len = b.der.len();
    let mut cache = CrlCache::new(10, big_len * 2 + 10);
    assert!(cache.insert(b.clone(), t));
    assert!(cache.insert(c.clone(), t));
    let mut huge = mk("D", "270301000000Z", 4096);
    huge.next_update = Some(unix(2027, 3, 1, 0, 0, 0));
    assert!(!cache.insert(huge, t));
    assert_eq!(cache.len(), 2);
    assert!(cache.bytes() <= big_len * 2 + 10);
    // A third entry that fits by itself but not beside the two evicts the one that expires soonest.
    let mut e = mk("E", "270401000000Z", 0);
    e.next_update = Some(unix(2027, 4, 1, 0, 0, 0));
    assert!(e.der.len() <= big_len + 10);
    assert!(cache.insert(e.clone(), t));
    assert_eq!(cache.len(), 2);
    assert!(cache.bytes() <= big_len * 2 + 10);
    assert!(cache.get(&b.uri, t).is_none() && cache.get(&e.uri, t).is_some());
    // A cache of nothing keeps nothing.
    let mut none = CrlCache::new(0, 100);
    assert!(!none.insert(b, t));
}
