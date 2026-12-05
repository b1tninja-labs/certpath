//! Extension recognition and critical extension handling, RFC 5280 6.1.4 (o) and 6.1.5 (f).
mod common;

use certpath::critical::{Class, Position, classify};
use certpath::{CertView, Reason, Step};
use common::{
    AcceptAll, Builder, ID_BASIC_CONSTRAINTS, ID_KEY_USAGE, T2027, anchor_of, basic_constraints,
    ext, fixture, key_usage, octets, oid, run, seq, table_for, tlv,
};
use x509kit::{Extension, Policy, oids};

const UNKNOWN: &[u64] = &[1, 3, 6, 1, 4, 1, 99999, 1];

fn class_of(arcs: &[u64], pos: Position) -> Class {
    let der = Builder::new("A", "B", 1)
        .with(ext(arcs, false, &[0x05, 0x00]))
        .build();
    let v = CertView::read(&der, &Policy::STRICT).unwrap();
    let e = v.extensions().iter().next().unwrap();
    let Extension::Parsed(p) = e else {
        panic!("unparsed")
    };
    classify(&p.oid, pos)
}

#[test]
fn recognised_set_is_declared_once() {
    for arcs in [
        oids::BASIC_CONSTRAINTS,
        oids::KEY_USAGE,
        oids::EXT_KEY_USAGE,
        oids::SUBJECT_ALT_NAME,
        oids::CERTIFICATE_POLICIES,
        oids::POLICY_MAPPINGS,
        oids::POLICY_CONSTRAINTS,
        oids::INHIBIT_ANY_POLICY,
        // RFC 5280 4.2 paragraph 5 (backlog B8): the key identifiers are recognised, decoded and otherwise unused; so is
        // cRLDistributionPoints, which the CRL checker reads.
        oids::SUBJECT_KEY_IDENTIFIER,
        oids::AUTHORITY_KEY_IDENTIFIER,
        oids::CRL_DISTRIBUTION_POINTS,
    ] {
        assert_eq!(
            class_of(arcs, Position::Intermediate),
            Class::Processed,
            "{arcs:?}"
        );
        assert_eq!(
            class_of(arcs, Position::Target),
            Class::Processed,
            "{arcs:?}"
        );
    }
    // Every recognised extension is processed since M7; `Class::NotBuilt` is no longer produced.
    // Name constraints are processed in an intermediate (6.1.4 (g)) and merely decoded in the target.
    assert_eq!(
        class_of(oids::NAME_CONSTRAINTS, Position::Intermediate),
        Class::Processed
    );
    assert_eq!(
        class_of(oids::NAME_CONSTRAINTS, Position::Target),
        Class::Processed
    );
    // Everything else, including authorityInfoAccess, which the algorithm never reads.
    for arcs in [UNKNOWN, oids::AUTHORITY_INFO_ACCESS] {
        assert_eq!(
            class_of(arcs, Position::Intermediate),
            Class::Unrecognised,
            "{arcs:?}"
        );
    }
}

fn anchored() -> Vec<u8> {
    Builder::new("R", "Anchor", 1).build()
}

#[test]
fn unrecognised_critical_extension_fails_an_intermediate() {
    let anchor_der = anchored();
    let anchor = anchor_of(&anchor_der);
    let leaf = Builder::new("Mid", "Leaf", 3).build();
    let critical = Builder::new("Anchor", "Mid", 2)
        .ca(None)
        .with(ext(UNKNOWN, true, &[0x05, 0x00]))
        .build();
    let e = run(&[&critical, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Extensions, 0, Reason::UnrecognisedCriticalExtension)
    );
    // The same extension non-critical is ignored.
    let soft = Builder::new("Anchor", "Mid", 2)
        .ca(None)
        .with(ext(UNKNOWN, false, &[0x05, 0x00]))
        .build();
    assert!(run(&[&soft, &leaf], &anchor, T2027, &AcceptAll).is_ok());
}

#[test]
fn unrecognised_critical_extension_fails_the_target() {
    // RFC 5280 6.1.5 (f) as read with erratum 9259: the step fails the path. OpenSSL: "unhandled critical extension".
    let (root, int) = (fixture("root"), fixture("int-ca"));
    let anchor = anchor_of(&root);
    let (cu, nu) = (fixture("leaf-cu"), fixture("leaf-nu"));
    let path: [&[u8]; 2] = [&int, &cu];
    let e = run(&path, &anchor, T2027, &table_for(&root, &path)).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Extensions, 1, Reason::UnrecognisedCriticalExtension)
    );
    let path: [&[u8]; 2] = [&int, &nu];
    assert!(run(&path, &anchor, T2027, &table_for(&root, &path)).is_ok());
}

#[test]
fn undecodable_critical_extension_fails() {
    let anchor_der = anchored();
    let anchor = anchor_of(&anchor_der);
    // A recognised extension (subjectAltName) whose value is not a GeneralNames sequence.
    for critical in [true, false] {
        let der = Builder::new("Anchor", "Leaf", 2)
            .with(ext(oids::SUBJECT_ALT_NAME, critical, &[0x05, 0x00]))
            .build();
        let e = run(&[&der], &anchor, T2027, &AcceptAll).unwrap_err();
        assert_eq!(
            (e.step, e.reason),
            (Step::Extensions, Reason::UndecodableExtension),
            "critical {critical}"
        );
    }
    // An extension x509kit cannot parse at all (an encoded DEFAULT FALSE critical): its criticality is unknown.
    let encoded_false = seq(&[&oid(UNKNOWN), &tlv(0x01, &[0x00]), &octets(&[0x05, 0x00])]);
    let der = Builder::new("Anchor", "Leaf", 2)
        .with(encoded_false)
        .build();
    let e = run(&[&der], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.reason),
        (Step::Extensions, Reason::UnparsedExtension)
    );
    // A key usage with no bit set does not decode (X.690 11.2.2 and RFC 5280 4.2.1.3).
    let der = Builder::new("Anchor", "Leaf", 2)
        .with(ext(ID_KEY_USAGE, true, &[0x03, 0x01, 0x00]))
        .build();
    assert_eq!(
        run(&[&der], &anchor, T2027, &AcceptAll).unwrap_err().reason,
        Reason::UndecodableExtension
    );
}

#[test]
fn recognised_non_critical_extensions_are_processed() {
    let anchor_der = anchored();
    let anchor = anchor_of(&anchor_der);
    let leaf = Builder::new("Mid", "Leaf", 3).build();
    // A non-critical basicConstraints with cA absent on an intermediate: processed, so the intermediate is no CA
    // (PKITS 4.6.3 shape; the critical flag makes no difference to step (k)).
    let bc = Builder::new("Anchor", "Mid", 2)
        .with(ext(
            ID_BASIC_CONSTRAINTS,
            false,
            &basic_constraints(false, None),
        ))
        .build();
    let e = run(&[&bc, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!((e.step, e.reason), (Step::BasicConstraints, Reason::NotCa));
    // A non-critical keyUsage without keyCertSign on an intermediate is processed too (PKITS 4.7.2 shape).
    let ku = Builder::new("Anchor", "Mid", 2)
        .with(ext(
            ID_BASIC_CONSTRAINTS,
            true,
            &basic_constraints(true, None),
        ))
        .with(ext(ID_KEY_USAGE, false, &key_usage(&[0])))
        .build();
    assert_eq!(
        run(&[&ku, &leaf], &anchor, T2027, &AcceptAll)
            .unwrap_err()
            .reason,
        Reason::KeyCertSignMissing
    );
    // The extensions of the targets are processed as well: a non-critical malformed subjectAltName is refused.
    let bad = Builder::new("Anchor", "Leaf", 2)
        .with(ext(oids::SUBJECT_ALT_NAME, false, &[0x30, 0x00]))
        .build();
    assert_eq!(
        run(&[&bad], &anchor, T2027, &AcceptAll).unwrap_err().reason,
        Reason::UndecodableExtension
    );
    // Name constraints are processed since M6: a chain with a critical nameConstraints validates, see
    // `tests/nameconstraints.rs`.
    let (root, int, leaf) = (fixture("root"), fixture("int-nc"), fixture("leaf-nc"));
    let a = anchor_of(&root);
    let path: [&[u8]; 2] = [&int, &leaf];
    assert!(run(&path, &a, T2027, &table_for(&root, &path)).is_ok());
    // The policy extensions are processed since M7: a critical policyConstraints with requireExplicitPolicy 0
    // requires a policy of the certificates below it, and the leaf carries none.
    let (int, leaf) = (fixture("int-pc"), fixture("leaf-pc"));
    let path: [&[u8]; 2] = [&int, &leaf];
    let e = run(&path, &a, T2027, &table_for(&root, &path)).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Policy, 1, Reason::PolicyRequired)
    );
}

#[test]
fn duplicate_extensions_fail_the_path() {
    let anchor_der = anchored();
    let anchor = anchor_of(&anchor_der);
    let der = Builder::new("Anchor", "Leaf", 2)
        .with(ext(
            ID_BASIC_CONSTRAINTS,
            false,
            &basic_constraints(false, None),
        ))
        .with(ext(
            ID_BASIC_CONSTRAINTS,
            false,
            &basic_constraints(false, None),
        ))
        .build();
    let e = run(&[&der], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Reading, 0, Reason::Unreadable)
    );
}
