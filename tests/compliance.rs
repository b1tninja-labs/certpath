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

/// Stub for the open row that names this test in `ROADMAP.md` (M11), backlog B2.
#[test]
#[ignore = "not implemented: IDNA2008 U-label to A-label conversion for reference identifiers and domainComponent values"]
fn u_labels_are_converted_by_idna2008_for_references_and_domain_components() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md` (M11), backlog B3.
#[test]
#[ignore = "not implemented: IRI to URI mapping and URI normalisation for URI name constraints"]
fn iris_and_uri_normalisation_for_uri_name_constraints() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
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
