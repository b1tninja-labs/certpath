//! Tests added with the RFC 5280 / RFC 9525 / RFC 6960 conformance matrix (`docs/compliance/*.tsv`): the rows whose
//! behaviour no earlier test pinned. Certificates are built with the small DER writer of `tests/common`; signatures
//! are dummies and the verifier accepts everything, so each test is about a field, not about cryptography.
//!
//! The stubs at the end are the matrix's open rows (`ROADMAP.md` M11): filled in when the work is done, never deleted.
mod common;
#[path = "support/crl_builder.rs"]
mod crl_builder;
#[path = "support/polcerts.rs"]
mod polcerts;

use certpath::{AssumeNotRevoked, Inputs, Reason, Step, validate};
use common::{
    AcceptAll, Builder, T2027, anchor_from_parts, basic_constraints, cn, ed25519_alg, ext, integer,
    oid, seq, spki, tlv, utc,
};

/// A one-certificate path under the anchor `Root` (key fill 1): the certificate is `Leaf`, issued by `Root`.
struct Raw {
    /// Contents octets of `serialNumber` (a complete two's-complement integer).
    serial: Vec<u8>,
    /// `Some(2)` is version 3, `Some(1)` is version 2, `None` is version 1 (the field omitted).
    version: Option<u8>,
    issuer: Vec<u8>,
    unique_ids: bool,
    exts: Vec<Vec<u8>>,
}

impl Raw {
    fn new() -> Self {
        Self {
            serial: vec![1],
            version: Some(2),
            issuer: cn("Root"),
            unique_ids: false,
            exts: Vec::new(),
        }
    }

    fn build(&self) -> Vec<u8> {
        let version = self.version.map(|v| tlv(0xa0, &integer(v)));
        let serial = tlv(0x02, &self.serial);
        let validity = seq(&[&utc("260101000000Z"), &utc("360101000000Z")]);
        let subject = cn("Leaf");
        let key = spki(2);
        let alg = ed25519_alg();
        let mut parts: Vec<&[u8]> = Vec::new();
        if let Some(v) = &version {
            parts.push(v);
        }
        parts.extend([
            serial.as_slice(),
            &alg,
            &self.issuer,
            &validity,
            &subject,
            &key,
        ]);
        let issuer_uid = tlv(0x81, &[0, 0xA5]);
        let subject_uid = tlv(0x82, &[0, 0x5A]);
        if self.unique_ids {
            parts.push(&issuer_uid);
            parts.push(&subject_uid);
        }
        let ext_list;
        if !self.exts.is_empty() {
            let refs: Vec<&[u8]> = self.exts.iter().map(Vec::as_slice).collect();
            ext_list = tlv(0xa3, &seq(&refs));
            parts.push(&ext_list);
        }
        let tbs = seq(&parts);
        seq(&[&tbs, &alg, &tlv(0x03, &[&[0u8][..], &[0xAA; 64]].concat())])
    }
}

fn validate_one(der: &[u8]) -> Result<(), certpath::Error> {
    let (n, k) = (cn("Root"), spki(1));
    let anchor = anchor_from_parts(&n, &k);
    validate(
        &[der],
        &anchor,
        &Inputs::new(T2027),
        &AcceptAll,
        &AssumeNotRevoked,
    )
    .map(|_| ())
}

/// RFC 5280 4.1.2.2 paragraphs 2 and 3, Appendix B paragraph 2: serial numbers up to 20 octets are handled, and a
/// zero or negative one (from a non-conforming CA) is handled gracefully, not by a panic or a refusal of the path.
#[test]
fn serial_numbers_up_to_twenty_octets_are_handled_and_odd_ones_gracefully() {
    let ok = |serial: Vec<u8>| {
        let mut raw = Raw::new();
        raw.serial = serial;
        validate_one(&raw.build())
    };
    // 20 octets, high bit clear.
    assert_eq!(ok([vec![0x7f], vec![0xAB; 19]].concat()), Ok(()));
    // 20 octets whose value needs the leading zero octet: 21 contents octets, still a valid certificate to process.
    assert_eq!(ok([vec![0x00, 0xFF], vec![0xAB; 19]].concat()), Ok(()));
    // Zero and negative serials.
    assert_eq!(ok(vec![0x00]), Ok(()));
    assert_eq!(ok(vec![0xFF]), Ok(()));
    assert_eq!(ok(vec![0x80, 0x00]), Ok(()));
}

/// RFC 5280 4.1.2.8 paragraph 1: applications SHOULD be able to parse certificates with unique identifiers, and no
/// processing is attached to them.
#[test]
fn unique_identifiers_are_parsed_and_have_no_effect() {
    let mut raw = Raw::new();
    raw.version = Some(2);
    raw.unique_ids = true;
    assert_eq!(validate_one(&raw.build()), Ok(()));
    // Version 2 may carry them as well.
    raw.version = Some(1);
    assert_eq!(validate_one(&raw.build()), Ok(()));
    // Version 1 may not (4.1.2.8 paragraph 1): the certificate is refused as unreadable, never accepted.
    raw.version = None;
    let e = validate_one(&raw.build()).unwrap_err();
    assert_eq!((e.step, e.reason), (Step::Reading, Reason::Unreadable));
}

/// RFC 5280 4.1.2.9 paragraph 1: extensions only in a version 3 certificate.
#[test]
fn extensions_are_refused_in_a_version_1_or_2_certificate() {
    for version in [None, Some(1)] {
        let mut raw = Raw::new();
        raw.version = version;
        raw.exts = vec![ext(
            common::ID_BASIC_CONSTRAINTS,
            false,
            &basic_constraints(false, None),
        )];
        let e = validate_one(&raw.build()).unwrap_err();
        assert_eq!(
            (e.step, e.reason),
            (Step::Reading, Reason::Unreadable),
            "{version:?}"
        );
    }
    let mut raw = Raw::new();
    raw.exts = vec![ext(
        common::ID_BASIC_CONSTRAINTS,
        false,
        &basic_constraints(false, None),
    )];
    assert_eq!(validate_one(&raw.build()), Ok(()));
}

/// RFC 5280 4.1.2.4 paragraph 1 and 6.1.3 (a) (4): an issuer name is a non-empty DN. A certificate with an empty
/// issuer does not chain to an anchor that has a name, and the name check never takes an empty name for a match of
/// a non-empty one.
#[test]
fn an_empty_issuer_does_not_chain_to_a_named_anchor() {
    let mut raw = Raw::new();
    raw.issuer = seq(&[]);
    let e = validate_one(&raw.build()).unwrap_err();
    assert!(
        matches!(e.reason, Reason::IssuerMismatch | Reason::Unreadable),
        "{e:?}"
    );
}

/// RFC 5280 Appendix B paragraph 15: OIDs with arc values up to 2^28 - 1, of up to 20 elements and 100 characters in
/// dotted form, are handled. A policy identifier is the test: it is compared, held and returned.
#[test]
fn oids_at_the_appendix_b_limits_are_handled() {
    use certpath::policy::PolicyOid;
    // 20 elements, seven of them the largest arc: 99 characters in dotted form.
    let mut at_limit: Vec<u64> = vec![2, 16];
    at_limit.extend(std::iter::repeat_n(268_435_455u64, 7));
    at_limit.extend([1; 11]);
    assert_eq!(at_limit.len(), 20);
    let dotted = at_limit
        .iter()
        .map(|a| a.to_string().len() + 1)
        .sum::<usize>()
        - 1;
    assert!(dotted <= 100, "{dotted}");
    for case in [at_limit, vec![2, 16, 268_435_455]] {
        let cert = Builder::new("Root", "Leaf", 2)
            .with(ext(
                polcerts::ID_CERT_POLICIES,
                false,
                &seq(&[&seq(&[&oid(&case)])]),
            ))
            .build();
        let (n, k) = (cn("Root"), spki(1));
        let anchor = anchor_from_parts(&n, &k);
        let out = validate(
            &[&cert],
            &anchor,
            &Inputs::new(T2027),
            &AcceptAll,
            &AssumeNotRevoked,
        )
        .unwrap();
        let want = PolicyOid::from_arcs(&case).expect("the arcs encode");
        assert!(
            out.policy
                .authority_constrained
                .iter()
                .any(|e| e.policy == want),
            "{case:?}"
        );
    }
}

/// An authority information access extension with one access method.
fn aia(method: &[u64]) -> Vec<u8> {
    ext(
        &[1, 3, 6, 1, 5, 5, 7, 1, 1],
        false,
        &seq(&[&seq(&[&oid(method), &tlv(0x86, b"http://x.example/")])]),
    )
}

/// RFC 9608 3 paragraphs 1 to 3: a certificate with `noRevAvail` that is a CA, or that also carries a CRL
/// distribution points, a freshest CRL or an `id-ad-ocsp` access method, is invalid. `noRevAvail` alone, and beside
/// a caIssuers access method, is fine and skips the status check; `ocsp-nocheck` is not subject to the rule.
#[test]
fn no_rev_avail_in_a_ca_or_beside_revocation_pointers_is_invalid() {
    use crl_builder::{
        Dp, ID_CE_NO_REV_AVAIL, ID_OCSP_NOCHECK, crl_dp_ext, freshest_ext, null_value,
    };
    let ad_ocsp: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1];
    let ad_ca_issuers: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 2];
    let dp = [Dp::uri("http://crl.example/a.crl")];
    let target = |arcs: &[u64], extra: Option<Vec<u8>>| {
        let mut b = Builder::new("Root", "Leaf", 2).with(ext(arcs, false, &null_value()));
        if let Some(e) = extra {
            b = b.with(e);
        }
        validate_one(&b.build())
    };
    assert_eq!(target(ID_CE_NO_REV_AVAIL, None), Ok(()));
    assert_eq!(target(ID_CE_NO_REV_AVAIL, Some(aia(ad_ca_issuers))), Ok(()));
    for (what, extra) in [
        ("cRLDistributionPoints", crl_dp_ext(&dp)),
        ("freshestCRL", freshest_ext(&dp)),
        ("id-ad-ocsp", aia(ad_ocsp)),
    ] {
        let e = target(ID_CE_NO_REV_AVAIL, Some(extra.clone())).unwrap_err();
        assert_eq!(
            (e.step, e.index, e.reason),
            (Step::Revocation, 0, Reason::NoRevAvailMisused),
            "{what}"
        );
        // ocsp-nocheck beside the same pointers is not covered by RFC 9608 3.
        assert_eq!(target(ID_OCSP_NOCHECK, Some(extra)), Ok(()), "{what}");
    }
    // A CA certificate (the anchor's direct subject, with a leaf below it) that carries noRevAvail.
    let int = Builder::new("Root", "Int", 2)
        .ca(None)
        .with(ext(ID_CE_NO_REV_AVAIL, false, &null_value()))
        .build();
    let leaf = Builder::new("Int", "Leaf", 3).build();
    let (n, k) = (cn("Root"), spki(1));
    let anchor = anchor_from_parts(&n, &k);
    let e = validate(
        &[&int, &leaf],
        &anchor,
        &Inputs::new(T2027),
        &AcceptAll,
        &AssumeNotRevoked,
    )
    .unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Revocation, 0, Reason::NoRevAvailMisused)
    );
    // An extension the lint cannot decode beside noRevAvail is not taken for harmless.
    let e = target(
        ID_CE_NO_REV_AVAIL,
        Some(ext(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            false,
            &[0x30, 0x01, 0x00],
        )),
    )
    .unwrap_err();
    assert_eq!(e.reason, Reason::NoRevAvailMisused);
}

/// Stub for the open row that names this test in `ROADMAP.md` (M11), backlog B1.
#[test]
#[ignore = "not implemented: RFC 4518 preparation of TeletexString, BMPString and UniversalString values"]
fn teletex_bmp_and_universal_strings_are_prepared_for_comparison() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Backlog B2 (`ROADMAP.md` M11, `docs/notes/idna.md`): U-labels are converted to A-labels by IDNA2008 for reference
/// identifiers (RFC 9525 6.3 paragraph 3, the former deviation D9) and for domainComponent values (RFC 9549 2.4), and
/// A-labels are checked for validity everywhere a name is compared. The detail is `tests/idna.rs`.
#[test]
fn u_labels_are_converted_by_idna2008_for_references_and_domain_components() {
    use certpath::CertView;
    use certpath::hostname::{Error, Options, Reference, verify};
    use certpath::names::{NameError, dn_matches, idna};
    use common::{UTF8, attr, name};
    use x509kit::{Name, Policy};

    fn n(bytes: &[u8]) -> Name<'_> {
        Name::decode(bytes, &Policy::STRICT).unwrap()
    }

    // A reference identifier given in Unicode matches the A-label the certificate carries; a reference that is
    // not valid IDNA2008 (upper case: no mapping) is refused, as is a certificate-side fake A-label.
    let san = |names: &[&str]| {
        let entries: Vec<Vec<u8>> = names.iter().map(|n| tlv(0x82, n.as_bytes())).collect();
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        ext(&[2, 5, 29, 17], false, &seq(&refs))
    };
    let der = Builder::new("Root", "Leaf", 2)
        .with(san(&["www.xn--bcher-kva.example"]))
        .build();
    let view = CertView::read(&der, &Policy::STRICT).unwrap();
    let plain = Options { wildcards: false };
    assert_eq!(
        verify(&view, &[Reference::DnsU("www.b\u{fc}cher.example")], plain).map(|m| m.index),
        Ok(0)
    );
    assert_eq!(
        verify(&view, &[Reference::Dns("www.b\u{fc}cher.example")], plain),
        Err(Error::InvalidReference(0)),
        "the A-label-only reference stays refused"
    );
    assert_eq!(
        verify(&view, &[Reference::DnsU("www.B\u{fc}cher.example")], plain),
        Err(Error::InvalidReference(0))
    );
    assert_eq!(
        verify(&view, &[Reference::Dns("www.xn--bcher-kv.example")], plain),
        Err(Error::InvalidReference(0))
    );
    // Conversion helpers for a caller who wants the A-label text.
    assert_eq!(
        idna::domain_to_ascii("www.b\u{fc}cher.example").unwrap(),
        "www.xn--bcher-kva.example"
    );
    assert_eq!(
        idna::domain_to_unicode("www.xn--bcher-kva.example").unwrap(),
        "www.b\u{fc}cher.example"
    );

    // domainComponent: a U-label equals its A-label; an invalid one is malformed, not a mismatch (RFC 9549 2.4).
    let dc = |tag, s: &str| name(&[attr(common::DC, tag, s)]);
    let (a, u) = (dc(common::IA5, "xn--bcher-kva"), dc(UTF8, "b\u{fc}cher"));
    assert_eq!(dn_matches(n(&a), n(&u)), Ok(true));
    assert_eq!(dn_matches(n(&u), n(&dc(common::IA5, "example"))), Ok(false));
    assert_eq!(
        dn_matches(n(&dc(UTF8, "B\u{fc}cher")), n(&a)),
        Err(NameError::Malformed)
    );
    assert_eq!(
        dn_matches(n(&dc(common::IA5, "xn--bcher-kv")), n(&a)),
        Err(NameError::Malformed)
    );
}

/// Backlog B3 (`ROADMAP.md` M11, `docs/notes/idna.md`): the IRI to URI mapping of RFC 3987 3.1, the syntax-based and
/// scheme-based normalization RFC 5280 7.4 requires (ldap, http, https and ftp are the recognized schemes), and the
/// host of a URI name under a name constraint: percent-encodings normalized and an internationalized host converted to
/// A-labels by IDNA2008. The detail is `tests/uri.rs` and `tests/idna.rs`.
#[test]
fn iris_and_uri_normalisation_for_uri_name_constraints() {
    use certpath::name_constraints::{MatchError, uri_within};
    use certpath::names::uri::{iri_to_uri, normalize, uris_equal};

    // RFC 3987 3.1 paragraphs 12 and 30: the mapping, NFC first (RFC 5280 7.4 paragraph 3), the host not converted
    // before it (paragraph 5).
    assert_eq!(
        iri_to_uri("http://www.example.org/red%09ros\u{e9}#red").unwrap(),
        "http://www.example.org/red%09ros%C3%A9#red"
    );
    assert_eq!(
        iri_to_uri("http://r\u{e9}sum\u{e9}.example.org/").unwrap(),
        "http://r%C3%A9sum%C3%A9.example.org/"
    );
    // RFC 3986 6.2.2 and 6.2.3 and RFC 9110 4.2.3 examples.
    assert_eq!(
        uris_equal(
            "example://a/b/c/%7Bfoo%7D",
            "eXAMPLE://a/./b/../b/%63/%7bfoo%7d"
        ),
        Ok(true)
    );
    for u in [
        "http://example.com",
        "http://example.com:/",
        "http://example.com:80/",
    ] {
        assert_eq!(uris_equal(u, "http://example.com/"), Ok(true), "{u}");
    }
    assert_eq!(
        uris_equal("http://example.com/?", "http://example.com/"),
        Ok(false)
    );
    assert_eq!(
        uris_equal("foo://h:80/", "foo://h/"),
        Ok(false),
        "no scheme-based step for an unrecognized scheme"
    );
    assert_eq!(normalize("ldap://H:389/dc=x").unwrap(), "ldap://h/dc=x");
    assert_eq!(normalize("ftp://H:21").unwrap(), "ftp://h/");
    // A URI name under a name constraint: the host after normalization, an IDN host as A-labels.
    assert_eq!(
        uri_within(
            "https://r%C3%A9sum%C3%A9.example/x",
            "xn--rsum-bpad.example"
        ),
        Ok(true)
    );
    assert_eq!(
        uri_within("https://ex%61mple.example:443/", "example.example"),
        Ok(true)
    );
    assert_eq!(
        uri_within(
            "https://www.r%C3%A9sum%C3%A9.example/",
            ".xn--rsum-bpad.example"
        ),
        Ok(true)
    );
    assert_eq!(
        uri_within("https://r%C3%89sum%C3%A9.example/", "example"),
        Err(MatchError::NotConstrainable),
        "an upper-case U-label is no IDNA2008 label"
    );
}

/// Stub for the open row that names this test in `ROADMAP.md` (M11), backlog B4.
#[test]
#[ignore = "not implemented: freshestCRL pointers drive delta CRL selection and cache update"]
fn freshest_crl_pointers_select_the_delta_crl() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md` (M11), backlog B5.
#[test]
#[ignore = "not implemented: an opt-in strict profile mode that refuses certificates x509kit lints as MUST violations"]
fn the_profile_lint_is_an_opt_in_input_to_validate() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md` (M11), backlog B6.
#[test]
#[ignore = "not implemented: RFC 5914 TrustAnchorInfo and its CertPathControls as an anchor source"]
fn trust_anchor_info_is_read_for_cert_path_controls() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md` (M11), backlog B7.
#[test]
#[ignore = "not implemented: the RFC 5280 appendix A ub-* upper bounds are measured and enforced"]
fn asn1_upper_bounds_are_enforced() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md` (M11), backlog B8.
#[test]
#[ignore = "not implemented: authority and subject key identifiers join the recognised extension set"]
fn key_identifiers_are_recognised_extensions() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}
