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
    AcceptAll, Builder, T2027, anchor_from_parts, anchor_of, attr, basic_constraints, cn,
    ed25519_alg, ext, integer, oid, seq, set, spki, tlv, utc,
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

/// A one-attribute RDN `O = <octets>` of string type `tag`, for names that hold the legacy `DirectoryString` choices.
fn legacy_org(tag: u8, octets: &[u8]) -> Vec<u8> {
    seq(&[&oid(common::ORG), &tlv(tag, octets)])
}

/// RFC 5280 4.1.2.4 paragraph 10 and 7.1: names that carry a `TeletexString`, `BMPString` or `UniversalString` are
/// compared by the 7.1 rules after RFC 4518 preparation, for chaining (6.1.3 (a) (4)), self-issuance and the
/// `directoryName` name constraints (6.1.3 (b), (c)). BMP and Universal values are transcoded (4518 2.1); a Teletex
/// value is refused unless `Inputs::teletex_mapping` selects the Latin-1 reading (4518 2.1 paragraph 4: local).
#[test]
#[allow(clippy::too_many_lines)]
fn teletex_bmp_and_universal_strings_are_prepared_for_comparison() {
    use certpath::TeletexMapping;
    let cafe_utf8 = legacy_org(common::UTF8, "caf\u{e9}".as_bytes());
    let cafe_teletex = legacy_org(0x14, &[b'C', b'A', b'F', 0xC9]);
    let cafe_bmp = legacy_org(0x1e, &[0, b'C', 0, b'a', 0, b'f', 0, 0xE9]);
    let cafe_universal = legacy_org(
        0x1c,
        &[0, 0, 0, b'C', 0, 0, 0, b'a', 0, 0, 0, b'f', 0, 0, 0, 0xE9],
    );
    let org_name = |rdn: &Vec<u8>| seq(&[&set(&[rdn])]);
    let root_key = spki(1);
    let anchor_name = cn("Anchor");
    let anchor = anchor_from_parts(&anchor_name, &root_key);

    // (1) Chaining: the issuer of the leaf names the anchor's `O` as a UTF8String, the anchor's name holds the legacy value.
    for (legacy, needs_mapping) in [
        (&cafe_teletex, true),
        (&cafe_bmp, false),
        (&cafe_universal, false),
    ] {
        let anchor_name = org_name(legacy);
        let anchor = anchor_from_parts(&anchor_name, &root_key);
        let mut b = Builder::new("x", "Leaf", 2);
        b.issuer = org_name(&cafe_utf8);
        let leaf = b.build();
        let mut inputs = Inputs::new(T2027);
        let refused = validate(&[&leaf], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked);
        if needs_mapping {
            let e = refused.unwrap_err();
            assert_eq!(
                (e.step, e.reason),
                (Step::IssuerName, Reason::NameComparisonUnsupported)
            );
            inputs.teletex_mapping = TeletexMapping::Latin1;
        }
        assert!(validate(&[&leaf], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_ok());
        // A different text is a mismatch, not an unsupported comparison.
        let mut b = Builder::new("x", "Leaf", 2);
        b.issuer = org_name(&legacy_org(common::UTF8, b"cafe"));
        let other = b.build();
        let e = validate(&[&other], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).unwrap_err();
        assert_eq!(
            (e.step, e.reason),
            (Step::IssuerName, Reason::IssuerMismatch)
        );
    }

    // (2) directoryName name constraints (6.1.3 (b), (c)): the leaf subject is `O = <legacy>, CN = Leaf`, the intermediate
    // permits or excludes the subtree `O = caf<e acute>` written as a UTF8String.
    let constraint = |permitted: bool| {
        let base = tlv(0xa4, &org_name(&cafe_utf8));
        let tree = seq(&[&base]);
        let list = tlv(if permitted { 0xa0 } else { 0xa1 }, &tree);
        ext(common::ID_NAME_CONSTRAINTS, true, &seq(&[&list]))
    };
    for (legacy, needs_mapping) in [
        (&cafe_teletex, true),
        (&cafe_bmp, false),
        (&cafe_universal, false),
    ] {
        let subject = seq(&[
            &set(&[legacy]),
            &set(&[&attr(common::CN, common::PRINTABLE, "Leaf")]),
        ]);
        let outcome = |permitted: bool, mapping: TeletexMapping| {
            let mid = Builder::new("Anchor", "Mid", 2)
                .ca(None)
                .with(constraint(permitted))
                .build();
            let mut b = Builder::new("Mid", "Leaf", 3);
            b.subject = subject.clone();
            let leaf = b.build();
            let mut inputs = Inputs::new(T2027);
            inputs.teletex_mapping = mapping;
            validate(
                &[&mid, &leaf],
                &anchor,
                &inputs,
                &AcceptAll,
                &AssumeNotRevoked,
            )
            .map(|_| ())
            .map_err(|e| (e.step, e.index, e.reason))
        };
        if needs_mapping {
            let want = Err((Step::NameConstraints, 1, Reason::NameConstraintUnsupported));
            assert_eq!(outcome(true, TeletexMapping::Refuse), want);
            assert_eq!(outcome(false, TeletexMapping::Refuse), want);
        }
        assert_eq!(outcome(true, TeletexMapping::Latin1), Ok(()));
        assert_eq!(
            outcome(false, TeletexMapping::Latin1),
            Err((Step::NameConstraints, 1, Reason::NameExcluded))
        );
        if !needs_mapping {
            assert_eq!(outcome(true, TeletexMapping::Refuse), Ok(()));
            assert_eq!(
                outcome(false, TeletexMapping::Refuse),
                Err((Step::NameConstraints, 1, Reason::NameExcluded))
            );
        }
    }

    // (5) 6.1.4 (g) (1): a second intermediate's permitted subtree is intersected with the first's, which compares the two
    // spellings (the Teletex one against the UTF8 one) under the same mapping.
    {
        let permit = |base: &Vec<u8>| {
            let tree = seq(&[&tlv(0xa4, &org_name(base))]);
            ext(
                common::ID_NAME_CONSTRAINTS,
                true,
                &seq(&[&tlv(0xa0, &tree)]),
            )
        };
        let first = Builder::new("Anchor", "First", 2)
            .ca(None)
            .with(permit(&cafe_utf8))
            .build();
        let second_name = seq(&[
            &set(&[&cafe_utf8]),
            &set(&[&attr(common::CN, common::PRINTABLE, "Second")]),
        ]);
        let mut second = Builder::new("First", "Second", 3)
            .ca(None)
            .with(permit(&cafe_teletex));
        second.subject = second_name.clone();
        let second = second.build();
        let mut leaf = Builder::new("Second", "Leaf", 4);
        leaf.issuer = second_name;
        leaf.subject = seq(&[
            &set(&[&cafe_bmp]),
            &set(&[&attr(common::CN, common::PRINTABLE, "Leaf")]),
        ]);
        let leaf = leaf.build();
        let path: [&[u8]; 3] = [&first, &second, &leaf];
        let mut inputs = Inputs::new(T2027);
        let e = validate(&path, &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).unwrap_err();
        assert_eq!(
            (e.step, e.index, e.reason),
            (Step::NameConstraints, 1, Reason::NameConstraintUnsupported)
        );
        inputs.teletex_mapping = TeletexMapping::Latin1;
        assert!(validate(&path, &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_ok());
    }

    // (4) Self-issuance (6.1 paragraph 15, 6.1.4 (l)): an intermediate whose subject is the Teletex spelling of its issuer is
    // self-issued only under the Latin-1 mapping, and then does not count against the first intermediate's pathLenConstraint 0.
    {
        let anchor_name = org_name(&cafe_utf8);
        let anchor = anchor_from_parts(&anchor_name, &root_key);
        let mut first = Builder::new("x", "First", 2).ca(Some(0));
        first.issuer = anchor_name.clone();
        first.subject = org_name(&cafe_utf8);
        let first = first.build();
        let mut second = Builder::new("x", "Second", 3).ca(None);
        second.issuer = org_name(&cafe_utf8);
        second.subject = org_name(&cafe_teletex);
        let second = second.build();
        let mut leaf = Builder::new("x", "Leaf", 4);
        leaf.issuer = org_name(&cafe_teletex);
        let leaf = leaf.build();
        let path: [&[u8]; 3] = [&first, &second, &leaf];
        let mut inputs = Inputs::new(T2027);
        let e = validate(&path, &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).unwrap_err();
        assert_eq!(
            (e.step, e.index, e.reason),
            (Step::PathLength, 1, Reason::NameComparisonUnsupported)
        );
        inputs.teletex_mapping = TeletexMapping::Latin1;
        assert!(validate(&path, &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_ok());
        // Under a non-self-issued reading the same intermediate would exceed the path length: the text "caf\u{e9}" in another
        // name is not self-issued, and 6.1.4 (l) counts it.
        let mut other = Builder::new("x", "Second", 3).ca(None);
        other.issuer = org_name(&cafe_utf8);
        other.subject = org_name(&legacy_org(common::UTF8, b"other"));
        let other = other.build();
        let mut leaf2 = Builder::new("x", "Leaf", 4);
        leaf2.issuer = org_name(&legacy_org(common::UTF8, b"other"));
        let leaf2 = leaf2.build();
        let e = validate(
            &[&first, &other, &leaf2],
            &anchor,
            &inputs,
            &AcceptAll,
            &AssumeNotRevoked,
        )
        .unwrap_err();
        assert_eq!((e.step, e.index), (Step::PathLength, 1));
    }

    // (3) The OpenSSL-built chains (`tests/data/chains/legacy`, `docs/notes/oracles.md`): a T61String or BMPString root
    // and a leaf whose issuer is the same text as a UTF8String; OpenSSL verifies both (`verify.txt`).
    for (tag, needs_mapping) in [("t61", true), ("bmp", false)] {
        let (root, leaf) = (
            common::fixture(&format!("legacy/lg-{tag}-root")),
            common::fixture(&format!("legacy/lg-{tag}-leaf")),
        );
        let anchor = anchor_of(&root);
        let mut inputs = Inputs::new(T2027);
        let default = validate(&[&leaf], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked);
        assert_eq!(default.is_ok(), !needs_mapping, "{tag}");
        inputs.teletex_mapping = TeletexMapping::Latin1;
        assert!(validate(&[&leaf], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_ok());
    }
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

/// RFC 5280 A.1 paragraph 162 (backlog B7), measured through `validate`: x509kit's reader enforces none of the `ub-*`
/// bounds on names (a 65-character common name reads, and so does an empty value), so certpath measures them
/// (`certpath::profile`) and refuses the certificate only under `Inputs::strict_profile`, because real certificates exceed
/// them. Every attribute type of A.1 that carries a bound is run at the bound and one above it.
#[test]
fn asn1_upper_bounds_are_enforced() {
    // (attribute type, string type used, the bound in characters): the A.1 table, `ub-name` for the X520name attributes.
    let table: [(&[u64], u8, usize); 12] = [
        (&[2, 5, 4, 41], 0x0c, 32768),
        (&[2, 5, 4, 3], 0x0c, 64),
        (&[2, 5, 4, 7], 0x0c, 128),
        (&[2, 5, 4, 8], 0x13, 128),
        (&[2, 5, 4, 10], 0x0c, 64),
        (&[2, 5, 4, 11], 0x0c, 64),
        (&[2, 5, 4, 12], 0x0c, 64),
        (&[2, 5, 4, 5], 0x13, 64),
        (&[2, 5, 4, 65], 0x0c, 128),
        (&[1, 2, 840, 113_549, 1, 9, 1], 0x16, 255),
        (&[2, 5, 4, 6], 0x13, 2),
        (&[2, 5, 4, 42], 0x0c, 32768),
    ];
    let run = |subject: Vec<u8>, strict: bool| {
        let mut b = Builder::new("Root", "Leaf", 2);
        b.subject = subject;
        let der = b.build();
        let (n, k) = (cn("Root"), spki(1));
        let anchor = anchor_from_parts(&n, &k);
        let mut inputs = Inputs::new(T2027);
        inputs.strict_profile = strict;
        validate(&[&der], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked)
            .map(|_| ())
            .map_err(|e| (e.step, e.reason))
    };
    for (arcs, tag, bound) in table {
        let at = |n: usize| common::name(&[seq(&[&oid(arcs), &tlv(tag, &vec![b'a'; n])])]);
        // Measured: the reader lets the long value through, default validation accepts it, the strict profile refuses it.
        assert_eq!(run(at(bound), true), Ok(()), "{arcs:?} at {bound}");
        assert_eq!(run(at(bound + 1), false), Ok(()), "{arcs:?} above, lenient");
        assert_eq!(
            run(at(bound + 1), true),
            Err((Step::Reading, Reason::UpperBoundExceeded)),
            "{arcs:?} above {bound}"
        );
    }
    // The bounds that remain unenforced are those of A.1 that no name attribute uses (the X.411 O/R address bounds such as
    // ub-domain-name-length and ub-x121-address-length, which RFC 5280 keeps only for the extension attributes it
    // no longer processes); `docs/notes/names.md` lists them.
}

/// RFC 5280 4.2 paragraph 5 (backlog B8): applications should recognise the authority and subject key identifier. They are
/// decoded and have no effect on the path: a critical one is judged by its decoding, not refused as unrecognised, and
/// a malformed one is refused whatever its criticality. cRLDistributionPoints is treated the same way (the CRL checker
/// reads it; 4.2.1.13 asks for it to be non-critical, which is an issuer duty).
#[test]
fn key_identifiers_are_recognised_extensions() {
    let (n, k) = (cn("Root"), spki(1));
    let anchor = anchor_from_parts(&n, &k);
    let run = |extension: Vec<u8>| {
        let der = Builder::new("Root", "Leaf", 2).with(extension).build();
        validate(
            &[&der],
            &anchor,
            &Inputs::new(T2027),
            &AcceptAll,
            &AssumeNotRevoked,
        )
        .map(|_| ())
        .map_err(|e| (e.step, e.reason))
    };
    let id = tlv(0x04, &[0x5A; 20]);
    let aki_value = seq(&[&tlv(0x80, &[0x5A; 20])]);
    // A dummy distribution point with a URI: DistributionPoint { distributionPoint [0] { fullName [0] { uri } } }.
    let dp = seq(&[&seq(&[&tlv(
        0xa0,
        &tlv(0xa0, &tlv(0x86, b"http://x.test/a.crl")),
    )])]);
    for critical in [false, true] {
        assert_eq!(
            run(ext(&[2, 5, 29, 14], critical, &id)),
            Ok(()),
            "SKI {critical}"
        );
        assert_eq!(
            run(ext(&[2, 5, 29, 35], critical, &aki_value)),
            Ok(()),
            "AKI {critical}"
        );
        assert_eq!(
            run(ext(&[2, 5, 29, 31], critical, &dp)),
            Ok(()),
            "CRLDP {critical}"
        );
        // Malformed: refused, critical or not.
        let bad = (Step::Extensions, Reason::UndecodableExtension);
        assert_eq!(
            run(ext(&[2, 5, 29, 14], critical, &[0x05, 0x00])),
            Err(bad),
            "SKI {critical}"
        );
        assert_eq!(
            run(ext(&[2, 5, 29, 35], critical, &[0x05, 0x00])),
            Err(bad),
            "AKI {critical}"
        );
        assert_eq!(
            run(ext(&[2, 5, 29, 31], critical, &[0x05, 0x00])),
            Err(bad),
            "CRLDP {critical}"
        );
        // An authority key identifier with an issuer and no serial number is not the module's type.
        let half = seq(&[&tlv(0xa1, &seq(&[&tlv(0x82, b"a.test")]))]);
        assert_eq!(
            run(ext(&[2, 5, 29, 35], critical, &half)),
            Err(bad),
            "AKI pairing {critical}"
        );
    }
    // Unrecognised critical extensions are still refused, and authorityInfoAccess is still not recognised.
    assert_eq!(
        run(ext(&[1, 3, 6, 1, 5, 5, 7, 1, 1], true, &seq(&[]))),
        Err((Step::Extensions, Reason::UnrecognisedCriticalExtension))
    );
}
