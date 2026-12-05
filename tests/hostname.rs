//! Hostname verification: RFC 9525 section 6 against a leaf's `subjectAltName` (`src/hostname.rs`,
//! `docs/notes/hostname.md`). Certificates are built with the shared DER writer. The examples are those of RFC 9525
//! 6.1.2 and 6.3; the hostile inputs run under `catch_unwind`; the OpenSSL comparison is the fixture set of
//! `tests/data/chains/hostname` (`docs/notes/oracles.md`).
#![allow(clippy::too_many_lines)]
mod common;

use std::panic::catch_unwind;

use certpath::CertView;
use certpath::hostname::{Error, Matched, Options, Reference, dns_matches, verify, verify_names};
use common::{Builder, cat, ext, oid, seq, tlv};
use x509kit::{GeneralNames, Policy};

const SAN: &[u64] = &[2, 5, 29, 17];
const ID_ON_DNS_SRV: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 8, 7];
const WILD: Options = Options { wildcards: true };
const PLAIN: Options = Options { wildcards: false };

// ----- GeneralName encodings (RFC 5280 A.2, IMPLICIT TAGS) -----

fn dns(s: &str) -> Vec<u8> {
    tlv(0x82, s.as_bytes())
}
fn mail(s: &str) -> Vec<u8> {
    tlv(0x81, s.as_bytes())
}
fn uri(s: &str) -> Vec<u8> {
    tlv(0x86, s.as_bytes())
}
fn ip(octets: &[u8]) -> Vec<u8> {
    tlv(0x87, octets)
}
fn dir_cn(text: &str) -> Vec<u8> {
    tlv(0xa4, &common::cn(text))
}
/// An `otherName` of `type_id` whose value is the `IA5String` `text`.
fn other_ia5(type_id: &[u64], text: &[u8]) -> Vec<u8> {
    other_raw(type_id, &tlv(0x16, text))
}
fn other_raw(type_id: &[u64], element: &[u8]) -> Vec<u8> {
    tlv(0xa0, &cat(&[&oid(type_id), &tlv(0xa0, element)]))
}
fn srv(text: &str) -> Vec<u8> {
    other_ia5(ID_ON_DNS_SRV, text.as_bytes())
}

fn san_ext(entries: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
    ext(SAN, false, &seq(&refs))
}

/// A leaf whose subject is `CN=<subject_cn>` and whose subjectAltName holds `entries` (none: no extension).
fn leaf(subject_cn: &str, entries: &[Vec<u8>]) -> Vec<u8> {
    let b = Builder::new("issuer", subject_cn, 1);
    if entries.is_empty() {
        b.build()
    } else {
        b.with(san_ext(entries)).build()
    }
}

fn check(entries: &[Vec<u8>], refs: &[Reference<'_>], options: Options) -> Result<usize, Error> {
    let der = leaf("host", entries);
    let view = CertView::read(&der, &Policy::STRICT).expect("certificate reads");
    verify(&view, refs, options).map(|m| m.index)
}

fn is_error<E: core::error::Error>(_: &E) {}

fn matches_one(entries: &[Vec<u8>], reference: Reference<'_>, options: Options) -> bool {
    check(entries, &[reference], options) == Ok(0)
}

// ----- the rows -----

#[test]
fn reference_identifiers_are_caller_inputs() {
    let sans = [dns("www.bigcompany.example")];
    // RFC 9525 6.1.2 example 1: a single DNS-ID reference identifier.
    assert_eq!(
        check(&sans, &[Reference::Dns("www.bigcompany.example")], PLAIN),
        Ok(0)
    );
    // The matched reference is reported with its index (6.6 paragraph 1), in the caller's order of priority.
    let der = leaf("host", &sans);
    let view = CertView::read(&der, &Policy::STRICT).unwrap();
    let list = [
        Reference::Dns("web.bigcompany.example"),
        Reference::Dns("WWW.bigcompany.example"),
        Reference::Dns("www.bigcompany.example"),
    ];
    assert_eq!(
        verify(&view, &list, PLAIN),
        Ok(Matched {
            index: 1,
            reference: Reference::Dns("WWW.bigcompany.example")
        })
    );
    // 6.1.2 paragraph 4: web.bigcompany.example is a mismatch.
    assert_eq!(
        check(&sans, &[Reference::Dns("web.bigcompany.example")], PLAIN),
        Err(Error::Mismatch)
    );
    // The list is the caller's: an empty list never matches, and an invalid entry refuses the whole call even when a
    // later entry would match.
    assert_eq!(check(&sans, &[], PLAIN), Err(Error::NoReferenceIdentifiers));
    assert_eq!(
        check(
            &sans,
            &[
                Reference::Dns("www.bigcompany.example"),
                Reference::Dns("bad name.example")
            ],
            PLAIN
        ),
        Err(Error::InvalidReference(1))
    );
    // The presented identifiers are those of the subjectAltName in their own types: a name in the wrong entry type or
    // in a directoryName is not a DNS-ID.
    let others = [
        mail("www.bigcompany.example"),
        uri("https://www.bigcompany.example/"),
        dir_cn("www.bigcompany.example"),
        ip(&[192, 0, 2, 1]),
    ];
    assert_eq!(
        check(&others, &[Reference::Dns("www.bigcompany.example")], WILD),
        Err(Error::Mismatch)
    );
    // verify_names works on decoded GeneralNames directly.
    let seq_der = seq(&[&dns("a.example"), &dns("b.example")]);
    let names = GeneralNames::decode(&seq_der, &Policy::STRICT).unwrap();
    assert_eq!(
        verify_names(&names, &[Reference::Dns("B.EXAMPLE")], PLAIN).map(|m| m.index),
        Ok(0)
    );
    assert_eq!(
        verify_names(&names, &[], PLAIN),
        Err(Error::NoReferenceIdentifiers)
    );
}

#[test]
fn subject_common_name_is_never_a_fallback() {
    // A subject CN that is exactly the reference, and no subjectAltName at all.
    let der = leaf("www.bigcompany.example", &[]);
    let view = CertView::read(&der, &Policy::STRICT).unwrap();
    assert_eq!(
        verify(&view, &[Reference::Dns("www.bigcompany.example")], WILD),
        Err(Error::NoSubjectAltName)
    );
    // The same CN with a subjectAltName that names something else, of the same type and of other types.
    for entries in [
        vec![dns("other.example")],
        vec![ip(&[192, 0, 2, 1])],
        vec![mail("a@www.bigcompany.example")],
        vec![uri("https://other.example/")],
    ] {
        let der = leaf("www.bigcompany.example", &entries);
        let view = CertView::read(&der, &Policy::STRICT).unwrap();
        assert_eq!(
            verify(&view, &[Reference::Dns("www.bigcompany.example")], WILD),
            Err(Error::Mismatch)
        );
    }
    // An IP-looking CN is no more an IP-ID than a name-looking one is a DNS-ID.
    let der = leaf("192.0.2.107", &[]);
    let view = CertView::read(&der, &Policy::STRICT).unwrap();
    assert_eq!(
        verify(&view, &[Reference::Ip(&[192, 0, 2, 107])], WILD),
        Err(Error::NoSubjectAltName)
    );
    // Another RDN (organizationName) is not used either.
    let der = Builder {
        subject: common::name(&[common::attr(
            common::ORG,
            common::UTF8,
            "www.bigcompany.example",
        )]),
        ..Builder::new("issuer", "x", 1)
    }
    .build();
    let view = CertView::read(&der, &Policy::STRICT).unwrap();
    assert_eq!(
        verify(&view, &[Reference::Dns("www.bigcompany.example")], WILD),
        Err(Error::NoSubjectAltName)
    );
    // An unreadable subjectAltName is an error, not an absent one.
    let der = Builder::new("issuer", "www.bigcompany.example", 1)
        .with(ext(SAN, false, &[0xff, 0x01]))
        .build();
    let view =
        CertView::read(&der, &Policy::STRICT).expect("an undecodable extension is read lazily");
    assert_eq!(
        verify(&view, &[Reference::Dns("www.bigcompany.example")], WILD),
        Err(Error::UnreadableSubjectAltName)
    );
}

#[test]
fn dns_id_matches_label_by_label_case_insensitively() {
    // RFC 9525 6.3 paragraph 2: WWW.BigCompany.Example compares as www.bigcompany.example, whichever side has it.
    let m = |refer: &str, pres: &str| matches_one(&[dns(pres)], Reference::Dns(refer), PLAIN);
    assert!(m("WWW.BigCompany.Example", "www.bigcompany.example"));
    assert!(m("www.bigcompany.example", "WWW.BIGCOMPANY.EXAMPLE"));
    assert!(m("www.bigcompany.example", "www.bigcompany.example"));
    // Every label must match, in order; no prefix, suffix or substring match.
    assert!(!m("www.bigcompany.example", "web.bigcompany.example"));
    assert!(!m("www.bigcompany.example", "bigcompany.example"));
    assert!(!m("bigcompany.example", "www.bigcompany.example"));
    assert!(!m("www.bigcompany.example", "www.bigcompany.example.com"));
    assert!(!m("www.bigcompany.example", "www.bigcompany.exampl"));
    assert!(!m("www.bigcompany.example", "xwww.bigcompany.example"));
    assert!(!m("www.bigcompany.example", "bigcompany.www.example"));
    // 6.3 paragraph 3: A-labels compare as case-insensitive ASCII.
    assert!(m("xn--bcher-kva.example", "XN--BCHER-KVA.example"));
    assert!(!m("xn--bcher-kva.example", "xn--bcher-kvb.example"));
    // A U-label in a reference identifier is refused, not converted and not matched.
    for refer in [
        "bücher.example",
        "b\u{fc}cher.example",
        "例え.example",
        "a.b\u{80}",
    ] {
        assert_eq!(
            check(
                &[dns("xn--bcher-kva.example")],
                &[Reference::Dns(refer)],
                WILD
            ),
            Err(Error::InvalidReference(0)),
            "{refer}"
        );
    }
    // A non-ASCII presented identifier never matches (and cannot be a presented A-label).
    assert!(!dns_matches(
        "xn--bcher-kva.example",
        "bücher.example",
        true
    ));
    // Reference identifiers that are not in preferred name syntax are refused, never matched leniently.
    for bad in [
        "",
        ".",
        "example.",
        "www.example.",
        ".example",
        "www..example",
        "-a.example",
        "a-.example",
        "a_b.example",
        "a b.example",
        "a\0b.example",
        "www.example\0.evil",
        "www.example.com\0",
        "*.example",
        "w*.example",
        "192.0.2.107",
        "2001:db8::1",
        "[2001:db8::1]",
        "a.example:80",
        "a.example/",
        "a@example",
    ] {
        assert_eq!(
            check(&[dns("www.example")], &[Reference::Dns(bad)], WILD),
            Err(Error::InvalidReference(0)),
            "{bad:?}"
        );
    }
    // A presented identifier with a NUL (the classic truncation attack) never matches the prefix before it.
    assert!(!dns_matches(
        "www.example.com",
        "www.example.com\0.evil.example",
        true
    ));
    assert!(!dns_matches("www.example.com", "www.example.com\0", true));
    // Lengths: a label of 63 octets is fine, 64 is not; a name of 253 octets is fine, 254 is not.
    let l63 = "a".repeat(63);
    let l64 = "a".repeat(64);
    assert!(dns_matches(
        &format!("{l63}.example"),
        &format!("{l63}.example"),
        false
    ));
    assert!(!dns_matches(
        &format!("{l64}.example"),
        &format!("{l64}.example"),
        false
    ));
    let long = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(long.len(), 253);
    assert!(dns_matches(&long, &long, false));
    assert!(!dns_matches(
        &format!("{long}e"),
        &format!("{long}e"),
        false
    ));
    // Hostile inputs under catch_unwind: nothing panics.
    let hostile: Vec<String> = vec![
        String::new(),
        "\0".into(),
        ".".repeat(1000),
        "a.".repeat(5000),
        "a".repeat(100_000),
        format!("{}.example", "x".repeat(70_000)),
        "\u{ffff}\u{10ffff}.example".into(),
        "*".into(),
        "*.".into(),
        "*.*".into(),
        "xn--".into(),
        "-".into(),
        "0".into(),
    ];
    let outcome = catch_unwind(|| {
        for a in &hostile {
            for b in &hostile {
                for w in [false, true] {
                    let _ = dns_matches(a, b, w);
                }
            }
            for b in 0..=u8::MAX {
                let one = String::from_utf8_lossy(&[b]).into_owned();
                let name = format!("{one}.example");
                let _ = dns_matches(&name, a, true);
                let _ = dns_matches(a, &name, true);
                let _ = dns_matches(&one, &one, true);
            }
        }
    });
    assert!(outcome.is_ok(), "a hostile name panicked");
    // A certificate whose dNSName holds embedded NULs, a non-ASCII IA5 octet or an over-long label is read without a
    // panic and matches nothing (the reader may also refuse such a certificate outright).
    let outcome = catch_unwind(|| {
        for text in [
            b"www.example.com\0.evil".as_slice(),
            b"www.example.com\0",
            b"\0",
            b"b\xc3\xbccher.example",
            &[b'a'; 300],
            b"a..b",
        ] {
            let der = leaf("host", &[tlv(0x82, text)]);
            if let Ok(view) = CertView::read(&der, &Policy::STRICT) {
                let r = verify(&view, &[Reference::Dns("www.example.com")], WILD);
                assert!(r.is_err());
            }
        }
    });
    assert!(outcome.is_ok());
}

#[test]
fn wildcard_is_left_most_whole_label_and_one_label() {
    let w = |refer: &str, pres: &str| matches_one(&[dns(pres)], Reference::Dns(refer), WILD);
    // 7.1 paragraph 2: *.bigcompany.example, one wildcard, as the left-most label.
    assert!(w("www.bigcompany.example", "*.bigcompany.example"));
    assert!(w("WWW.BigCompany.Example", "*.BIGCOMPANY.example"));
    assert!(w("a.bigcompany.example", "*.bigcompany.example"));
    // 6.3 paragraph 7: one label only: not none, not two.
    assert!(!w("bigcompany.example", "*.bigcompany.example"));
    assert!(!w("a.b.bigcompany.example", "*.bigcompany.example"));
    assert!(!w("www.bigcompany.example.com", "*.bigcompany.example"));
    assert!(!w("www.other.example", "*.bigcompany.example"));
    // A wildcard stands for a label that exists: a reference without one more label has nothing to match.
    assert!(!w("example", "*.example"));
    assert!(!w("localhost", "*.localhost"));
    assert!(!w("bigcompany", "*.bigcompany.example"));
    // The wildcard covers the whole first label only: the rest still compares label by label.
    assert!(!w("www.bigcompany.example", "*.igcompany.example"));
    assert!(!w("xbigcompany.example", "*bigcompany.example"));
    // The wildcard certificate is considered only when the technology allows it.
    assert!(!matches_one(
        &[dns("*.bigcompany.example")],
        Reference::Dns("www.bigcompany.example"),
        PLAIN
    ));
    // Requirement 1 and 2 not met: the presented identifier is invalid and ignored, which is not an error: a later
    // valid entry of the same certificate still matches.
    for bad in [
        "*.*.bigcompany.example",
        "www.*.bigcompany.example",
        "w*.bigcompany.example",
        "*w.bigcompany.example",
        "w*w.bigcompany.example",
        "**.bigcompany.example",
        "*.bigcompany.*",
        "www.bigcompany.*",
        "*",
        "*.",
        "*..bigcompany.example",
        ".*.bigcompany.example",
        "xn--*.bigcompany.example",
        "*.bigcompany.example.",
        "*.*",
    ] {
        assert!(!w("www.bigcompany.example", bad), "{bad:?}");
        assert_eq!(
            check(
                &[dns(bad), dns("www.bigcompany.example")],
                &[Reference::Dns("www.bigcompany.example")],
                WILD
            ),
            Ok(0),
            "{bad:?}: ignored, not an error"
        );
        assert_eq!(
            check(
                &[dns(bad)],
                &[Reference::Dns("www.bigcompany.example")],
                WILD
            ),
            Err(Error::Mismatch),
            "{bad:?}"
        );
    }
    // A wildcard in a reference identifier is refused (6.3 paragraph 7: only presented identifiers).
    assert_eq!(
        check(
            &[dns("*.bigcompany.example")],
            &[Reference::Dns("*.bigcompany.example")],
            WILD
        ),
        Err(Error::InvalidReference(0))
    );
    // A wildcard never matches an empty or a hostile label.
    assert!(!dns_matches(
        ".bigcompany.example",
        "*.bigcompany.example",
        true
    ));
    assert!(!dns_matches(
        "\0.bigcompany.example",
        "*.bigcompany.example",
        true
    ));
    assert!(!dns_matches(
        "a b.bigcompany.example",
        "*.bigcompany.example",
        true
    ));
    assert!(!dns_matches(
        "ü.bigcompany.example",
        "*.bigcompany.example",
        true
    ));
    assert!(!dns_matches(
        &format!("{}.bigcompany.example", "a".repeat(64)),
        "*.bigcompany.example",
        true
    ));
    // The wildcard does not turn into an SRV or URI match for a different service type.
    assert!(!matches_one(
        &[dns("*.isp.example")],
        Reference::Srv("_imaps.isp.example"),
        WILD
    ));
    assert!(!matches_one(
        &[dns("*.college.example")],
        Reference::Uri("sip://voice.college.example"),
        WILD
    ));
}

#[test]
fn ip_id_is_an_octet_for_octet_match_with_san_ipaddress() {
    let v4 = [192, 0, 2, 107];
    let v6 = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xab, 0xcd,
    ];
    // RFC 9525 6.1.2 example 2: 192.0.2.107 and 2001:db8::abcd.
    assert!(matches_one(&[ip(&v4)], Reference::Ip(&v4), PLAIN));
    assert!(matches_one(&[ip(&v6)], Reference::Ip(&v6), PLAIN));
    assert!(matches_one(
        &[dns("x.example"), ip(&v6), ip(&v4)],
        Reference::Ip(&v4),
        PLAIN
    ));
    // Any other octet differs.
    for i in 0..4 {
        let mut other = v4;
        other[i] ^= 1;
        assert!(!matches_one(&[ip(&v4)], Reference::Ip(&other), PLAIN));
    }
    for i in 0..16 {
        let mut other = v6;
        other[i] ^= 0x80;
        assert!(!matches_one(&[ip(&v6)], Reference::Ip(&other), PLAIN));
    }
    // No network matching: an address in the certificate does not cover its neighbours.
    assert!(!matches_one(
        &[ip(&[192, 0, 2, 0])],
        Reference::Ip(&[192, 0, 2, 107]),
        PLAIN
    ));
    // The family is part of the value: an IPv4-mapped IPv6 address is not the IPv4 address, in either direction.
    let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 107];
    assert!(!matches_one(&[ip(&v4)], Reference::Ip(&mapped), PLAIN));
    assert!(!matches_one(&[ip(&mapped)], Reference::Ip(&v4), PLAIN));
    // A reference that is not 4 or 16 octets is refused.
    for len in [0usize, 1, 3, 5, 8, 15, 17, 32] {
        let bytes = vec![0u8; len];
        assert_eq!(
            check(&[ip(&v4)], &[Reference::Ip(&bytes)], PLAIN),
            Err(Error::InvalidReference(0)),
            "{len}"
        );
    }
    // A DNS name is never matched against an iPAddress entry, and an IP-ID is not matched against a dNSName that
    // spells the address (or against a URI or a directoryName).
    assert!(!matches_one(
        &[ip(b"www.example.com\0\0\0\0\0")],
        Reference::Dns("www.example.com"),
        WILD
    ));
    assert!(!matches_one(
        &[ip(&v4)],
        Reference::Dns("192.0.2.107"),
        WILD
    ));
    assert_eq!(
        check(&[ip(&v4)], &[Reference::Dns("192.0.2.107")], WILD),
        Err(Error::InvalidReference(0))
    );
    assert!(!matches_one(
        &[dns("192.0.2.107")],
        Reference::Ip(&v4),
        WILD
    ));
    assert!(!matches_one(
        &[uri("https://192.0.2.107/"), dir_cn("192.0.2.107")],
        Reference::Ip(&v4),
        WILD
    ));
    // The subject is not consulted (see the Common Name row).
    let der = leaf("192.0.2.107", &[dns("x.example")]);
    let view = CertView::read(&der, &Policy::STRICT).unwrap();
    assert_eq!(
        verify(&view, &[Reference::Ip(&v4)], WILD),
        Err(Error::Mismatch)
    );
}

#[test]
fn outcome_is_the_matched_reference_or_a_mismatch() {
    let der = leaf(
        "host",
        &[
            dns("*.example.com"),
            ip(&[10, 0, 0, 1]),
            dns("exact.example"),
        ],
    );
    let view = CertView::read(&der, &Policy::STRICT).unwrap();
    // A match is the matched reference identifier (6.6 paragraph 1), with its position.
    assert_eq!(
        verify(
            &view,
            &[
                Reference::Dns("nope.example"),
                Reference::Ip(&[10, 0, 0, 1])
            ],
            WILD
        ),
        Ok(Matched {
            index: 1,
            reference: Reference::Ip(&[10, 0, 0, 1])
        })
    );
    assert_eq!(
        verify(&view, &[Reference::Dns("EXACT.example")], PLAIN),
        Ok(Matched {
            index: 0,
            reference: Reference::Dns("EXACT.example")
        })
    );
    // No match is a typed mismatch, with or without the wildcard option: there is no switch that accepts.
    for options in [PLAIN, WILD] {
        assert_eq!(
            verify(&view, &[Reference::Dns("a.b.example.com")], options),
            Err(Error::Mismatch)
        );
        assert_eq!(
            verify(&view, &[Reference::Ip(&[10, 0, 0, 2])], options),
            Err(Error::Mismatch)
        );
    }
    // The error is a plain value: it implements the error trait, prints a fixed text and never the input.
    let secret = "very-secret-host.example";
    let e = verify(&view, &[Reference::Dns(secret)], WILD).unwrap_err();
    is_error(&e);
    assert_eq!(e, Error::Mismatch);
    let shown = format!("{e} {e:?}");
    assert!(
        !shown.contains("secret") && !shown.contains("example"),
        "{shown}"
    );
    let e = verify(&view, &[Reference::Dns("bad name")], WILD).unwrap_err();
    let shown = format!("{e} {e:?}");
    assert!(!shown.contains("bad name"), "{shown}");
    assert_eq!(e, Error::InvalidReference(0));
    // No subjectAltName and no references are errors of their own.
    let bare = leaf("host", &[]);
    let bare = CertView::read(&bare, &Policy::STRICT).unwrap();
    assert_eq!(
        verify(&bare, &[Reference::Dns("a.example")], WILD),
        Err(Error::NoSubjectAltName)
    );
    assert_eq!(verify(&bare, &[], WILD), Err(Error::NoReferenceIdentifiers));
    // Many names and many references stay exact.
    let many: Vec<Vec<u8>> = (0..500).map(|i| dns(&format!("h{i}.example"))).collect();
    let der = leaf("host", &many);
    let view = CertView::read(&der, &Policy::STRICT).unwrap();
    let names: Vec<String> = (0..500).map(|i| format!("h{}.example", 1000 + i)).collect();
    let refs: Vec<Reference<'_>> = names.iter().map(|n| Reference::Dns(n)).collect();
    assert_eq!(verify(&view, &refs, WILD), Err(Error::Mismatch));
    assert_eq!(
        verify(&view, &[Reference::Dns("h499.example")], WILD).map(|m| m.index),
        Ok(0)
    );
}

#[test]
fn srv_and_uri_ids_match_with_their_service_type() {
    let imaps = [srv("_imaps.isp.example")];
    // SRV-ID: RFC 9525 6.1.2 example 3 and 6.5 paragraph 3 (the service is case-insensitive, the underscore is part
    // of it).
    assert!(matches_one(
        &imaps,
        Reference::Srv("_imaps.isp.example"),
        PLAIN
    ));
    assert!(matches_one(
        &imaps,
        Reference::Srv("_IMAPS.ISP.Example"),
        PLAIN
    ));
    assert!(!matches_one(
        &imaps,
        Reference::Srv("_imap.isp.example"),
        PLAIN
    ));
    assert!(!matches_one(
        &imaps,
        Reference::Srv("_imaps.app.example"),
        PLAIN
    ));
    assert!(!matches_one(
        &imaps,
        Reference::Srv("_imaps.mail.isp.example"),
        PLAIN
    ));
    // 6.5 paragraph 2: the service type combines only with its own domain. The XMPP example: an SRV-ID of
    // _xmpp-client.messenger.example plus a DNS-ID of app.example never gives _xmpp-client.app.example.
    let xmpp = [srv("_xmpp-client.messenger.example"), dns("app.example")];
    assert_eq!(
        check(
            &xmpp,
            &[
                Reference::Srv("_xmpp-client.messenger.example"),
                Reference::Dns("app.example")
            ],
            PLAIN
        ),
        Ok(0)
    );
    assert!(!matches_one(
        &xmpp,
        Reference::Srv("_xmpp-client.app.example"),
        PLAIN
    ));
    assert!(matches_one(&xmpp, Reference::Dns("app.example"), PLAIN));
    // A DNS-ID presented does not satisfy an SRV-ID reference (no service type), nor an SRV name a DNS-ID.
    assert!(!matches_one(
        &[dns("isp.example"), dns("_imaps.isp.example")],
        Reference::Srv("_imaps.isp.example"),
        WILD
    ));
    assert!(!matches_one(&imaps, Reference::Dns("isp.example"), WILD));
    assert!(!matches_one(
        &imaps,
        Reference::Dns("_imaps.isp.example"),
        WILD
    ));
    // An otherName of another type, a value that is not exactly one IA5String, or one that is not ASCII, is no
    // SRVName.
    let other_oid: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 8, 5];
    let long_form = {
        // A DER-invalid long form of a short length.
        let mut v = vec![0x16, 0x81, 18];
        v.extend_from_slice(b"_imaps.isp.example");
        v
    };
    for entry in [
        other_ia5(other_oid, b"_imaps.isp.example"),
        other_raw(ID_ON_DNS_SRV, &tlv(0x0c, b"_imaps.isp.example")),
        other_raw(
            ID_ON_DNS_SRV,
            &cat(&[&tlv(0x16, b"_imaps.isp.example"), &[0]]),
        ),
        other_raw(ID_ON_DNS_SRV, &long_form),
        other_raw(ID_ON_DNS_SRV, &[0x16, 0x05, b'_']),
        other_ia5(ID_ON_DNS_SRV, b"_imaps.isp.example\0.evil.example"),
        other_ia5(ID_ON_DNS_SRV, "_imaps.isp.exämple".as_bytes()),
        other_ia5(ID_ON_DNS_SRV, b"imaps.isp.example"),
        other_ia5(ID_ON_DNS_SRV, b"_imaps"),
        other_ia5(ID_ON_DNS_SRV, b"_imaps."),
        other_ia5(ID_ON_DNS_SRV, b"_.isp.example"),
        other_ia5(ID_ON_DNS_SRV, b""),
    ] {
        // The reader may refuse the extension outright (a value that is not exactly one element); either way no match.
        let got = check(
            std::slice::from_ref(&entry),
            &[Reference::Srv("_imaps.isp.example")],
            WILD,
        );
        assert!(
            matches!(got, Err(Error::Mismatch | Error::UnreadableSubjectAltName)),
            "{entry:02x?}: {got:?}"
        );
    }
    // A long-form length that DER requires (a name over 127 octets) is read.
    let long_name = format!(
        "_imaps.{}.{}.{}.example",
        "a".repeat(50),
        "b".repeat(50),
        "c".repeat(50)
    );
    let mut v = vec![0x16, 0x81, u8::try_from(long_name.len()).unwrap()];
    v.extend_from_slice(long_name.as_bytes());
    assert!(matches_one(
        &[other_raw(ID_ON_DNS_SRV, &v)],
        Reference::Srv(&long_name),
        PLAIN
    ));
    // Bad SRV references are refused.
    for bad in [
        "imaps.isp.example",
        "_imaps",
        "_imaps.",
        "_.isp.example",
        "_imaps.isp.example.",
        "__a.b.example",
        "_a b.example",
    ] {
        assert_eq!(
            check(&imaps, &[Reference::Srv(bad)], PLAIN),
            Err(Error::InvalidReference(0)),
            "{bad:?}"
        );
    }
    // Wildcards in the domain of a presented SRV-ID follow the same rule as DNS-IDs.
    assert!(matches_one(
        &[srv("_imaps.*.isp.example")],
        Reference::Srv("_imaps.mail.isp.example"),
        WILD
    ));
    assert!(!matches_one(
        &[srv("_imaps.*.isp.example")],
        Reference::Srv("_imaps.mail.isp.example"),
        PLAIN
    ));
    assert!(!matches_one(
        &[srv("_imaps.*.isp.example")],
        Reference::Srv("_imaps.a.b.isp.example"),
        WILD
    ));

    // URI-ID: RFC 9525 6.1.2 example 4 and 6.2: the scheme is the service type, the host the domain. The RFC writes
    // <sip:voice.college.example>, which has no authority; a URI-ID here needs a host, so `sip://host` is the form.
    assert_eq!(
        check(
            &[uri("sip://voice.college.example")],
            &[Reference::Uri("sip:voice.college.example")],
            PLAIN
        ),
        Err(Error::InvalidReference(0))
    );
    let sip = [uri("sip://voice.college.example")];
    assert!(matches_one(
        &sip,
        Reference::Uri("sip://voice.college.example"),
        PLAIN
    ));
    // Scheme case-insensitive (6.5 paragraph 4), host case-insensitive, every other part ignored.
    assert!(matches_one(
        &sip,
        Reference::Uri("SIP://VOICE.college.example"),
        PLAIN
    ));
    assert!(matches_one(
        &sip,
        Reference::Uri("sip://alice@voice.college.example:5061/x?y#z"),
        PLAIN
    ));
    assert!(matches_one(
        &[uri("sip://bob@voice.college.example:5060/a")],
        Reference::Uri("sip://voice.college.example"),
        PLAIN
    ));
    // 6.1.2 paragraph 4: sip://www.college.example is a mismatch; a DNS-ID lacks the service type; another scheme
    // is another service type.
    assert!(!matches_one(
        &sip,
        Reference::Uri("sip://www.college.example"),
        PLAIN
    ));
    assert!(!matches_one(
        &sip,
        Reference::Uri("sips://voice.college.example"),
        PLAIN
    ));
    assert!(!matches_one(
        &sip,
        Reference::Uri("tel://voice.college.example"),
        PLAIN
    ));
    assert!(!matches_one(
        &[dns("voice.college.example")],
        Reference::Uri("sip://voice.college.example"),
        WILD
    ));
    assert!(!matches_one(
        &sip,
        Reference::Dns("voice.college.example"),
        WILD
    ));
    // Presented URI-IDs that are not valid ones (no host that is a reg-name, an address as host) are ignored.
    for bad in [
        "sip:voice.college.example",
        "sip://[2001:db8::1]/",
        "sip://192.0.2.1/",
        "sip://voice.college.example%2e/",
        "sip://a@b@voice.college.example/",
        "sip://x@voice.college.example@evil.example/",
        "sip://voice.college.example:port/",
        "sip://",
        "//voice.college.example",
        "://voice.college.example",
        "1sip://voice.college.example",
        "sip://voice.college.exämple",
        "sip://\0voice.college.example",
        "sip://voice.college.example\0.evil",
    ] {
        assert!(
            !matches_one(
                &[uri(bad)],
                Reference::Uri("sip://voice.college.example"),
                WILD
            ),
            "{bad:?}"
        );
    }
    // Bad URI references are refused.
    for bad in [
        "voice.college.example",
        "sip:alice@voice.college.example",
        "sip://[2001:db8::1]/",
        "sip://192.0.2.107/",
        "sip://*.college.example",
        "sip://voice.college.exämple",
        "",
    ] {
        assert_eq!(
            check(&sip, &[Reference::Uri(bad)], PLAIN),
            Err(Error::InvalidReference(0)),
            "{bad:?}"
        );
    }
    // A wildcard host in a presented URI-ID follows the DNS rule.
    assert!(matches_one(
        &[uri("sip://*.college.example/")],
        Reference::Uri("sip://voice.college.example"),
        WILD
    ));
    assert!(!matches_one(
        &[uri("sip://*.college.example/")],
        Reference::Uri("sip://voice.college.example"),
        PLAIN
    ));
    assert!(!matches_one(
        &[uri("sip://w*.college.example/")],
        Reference::Uri("sip://voice.college.example"),
        WILD
    ));
    // Mixed lists: the first reference in the caller's order that has a match is reported.
    let both = [
        dns("voice.college.example"),
        uri("sip://voice.college.example"),
    ];
    assert_eq!(
        check(
            &both,
            &[
                Reference::Uri("sip://voice.college.example"),
                Reference::Dns("voice.college.example")
            ],
            PLAIN
        ),
        Ok(0)
    );
}

// ----- beyond the rows -----

#[test]
fn hostile_certificates_and_references_never_panic() {
    let outcome = catch_unwind(|| {
        let nasty: Vec<Vec<u8>> = vec![
            tlv(0x82, &[]),
            tlv(0x82, &[0u8; 5]),
            tlv(0x86, b"sip://\0"),
            tlv(0x87, &[]),
            tlv(0x87, &[0xff; 300]),
            tlv(0xa0, &[]),
            tlv(0xa0, &oid(ID_ON_DNS_SRV)),
            other_raw(ID_ON_DNS_SRV, &[0x16, 0x82, 0x00, 0x05, b'x']),
            other_raw(ID_ON_DNS_SRV, &[0x16, 0x82, 0xff, 0xff]),
            other_raw(ID_ON_DNS_SRV, &[0x16, 0x84, 1, 2, 3, 4]),
            other_raw(ID_ON_DNS_SRV, &[0x16]),
            other_raw(ID_ON_DNS_SRV, &[]),
        ];
        for n in &nasty {
            let der = leaf("host", std::slice::from_ref(n));
            if let Ok(view) = CertView::read(&der, &Policy::STRICT) {
                for r in [
                    Reference::Dns("www.example.com"),
                    Reference::Ip(&[1, 2, 3, 4]),
                    Reference::Srv("_a.example.com"),
                    Reference::Uri("sip://a.example.com"),
                ] {
                    let _ = verify(&view, &[r], WILD);
                }
            }
        }
        let huge = "a".repeat(200_000);
        let zeros = vec![0u8; 100_000];
        for r in [
            Reference::Dns(&huge),
            Reference::Srv(&huge),
            Reference::Uri(&huge),
            Reference::Ip(&zeros),
        ] {
            let der = leaf("host", &[dns("a.example")]);
            let view = CertView::read(&der, &Policy::STRICT).unwrap();
            assert_eq!(verify(&view, &[r], WILD), Err(Error::InvalidReference(0)));
        }
    });
    assert!(outcome.is_ok());
}

// ----- the OpenSSL oracle -----

/// `tests/data/chains/hostname/oracle.txt` is the output of `openssl verify -verify_hostname` and `-verify_ip` (Git's
/// OpenSSL 3.5.6, run once, `docs/notes/oracles.md`) over eight certificates. certpath must give the same accept or
/// reject for every case except the listed differences, which are certpath refusing what OpenSSL accepts.
#[test]
fn openssl_hostname_fixtures_agree_with_the_oracle() {
    use std::net::IpAddr;

    /// Cases where OpenSSL accepts and certpath does not, each with the reason.
    const DIFFERENCES: &[(&str, Error)] = &[
        // OpenSSL matches `f*` against `foo` and `f` (partial-label wildcards, on by default); RFC 9525 6.3 allows a
        // wildcard only as the complete left-most label.
        ("host partial foo.example.net", Error::Mismatch),
        ("host partial f.example.net", Error::Mismatch),
        // OpenSSL falls back to the subject CN when the certificate has no dNSName entries; RFC 9525 2 forbids it.
        ("host cnonly www.cn-only.example", Error::NoSubjectAltName),
    ];
    let oracle = include_str!("data/chains/hostname/oracle.txt");
    let mut seen = 0;
    let mut differences = 0;
    for line in oracle.lines().filter(|l| !l.starts_with('#')) {
        let (case, result) = line.split_once('\t').expect("case and result");
        let mut parts = case.split(' ');
        let (kind, fixture, value) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        let der = std::fs::read(format!(
            "{}/tests/data/chains/hostname/hostname-{fixture}.der",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("fixture");
        let view = CertView::read(&der, &Policy::STRICT).expect("fixture reads");
        let openssl_ok = result.ends_with(": OK");
        let got = if kind == "ip" {
            let octets = match value.parse::<IpAddr>().expect("address") {
                IpAddr::V4(a) => a.octets().to_vec(),
                IpAddr::V6(a) => a.octets().to_vec(),
            };
            verify(&view, &[Reference::Ip(&octets)], WILD).map(|m| m.index)
        } else {
            verify(&view, &[Reference::Dns(value)], WILD).map(|m| m.index)
        };
        seen += 1;
        if let Some((_, why)) = DIFFERENCES.iter().find(|(c, _)| *c == case) {
            assert!(
                openssl_ok,
                "{case}: a listed difference is an OpenSSL accept"
            );
            assert_eq!(got, Err(*why), "{case}");
            differences += 1;
        } else {
            assert_eq!(got.is_ok(), openssl_ok, "{case}: {result}");
        }
    }
    assert_eq!(seen, 19);
    assert_eq!(differences, DIFFERENCES.len());
}
