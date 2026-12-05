//! CA constraints: basic constraints, path length and key usage, RFC 5280 6.1.4 (k) to (n).
mod common;

use certpath::basic;
use certpath::{AssumeNotRevoked, Inputs, Reason, Step, validate};
use common::{
    AcceptAll, Builder, ID_BASIC_CONSTRAINTS, ID_KEY_USAGE, T2027, anchor_of, basic_constraints,
    ext, fixture, key_usage, run, table_for,
};

fn chain_fixture(names: &[&str]) -> (Vec<u8>, Vec<Vec<u8>>) {
    (fixture("root"), names.iter().map(|n| fixture(n)).collect())
}

fn run_fixture(names: &[&str]) -> Result<(), certpath::Error> {
    let (root, certs) = chain_fixture(names);
    let anchor = anchor_of(&root);
    let path: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    run(&path, &anchor, T2027, &table_for(&root, &path)).map(|_| ())
}

#[test]
fn intermediate_must_assert_ca() {
    assert!(run_fixture(&["int-ca", "leaf"]).is_ok());
    // OpenSSL rejects both of these as "invalid CA certificate" (tests/data/chains/oracle.txt).
    for (int, leaf) in [("int-noca", "leaf-noca"), ("int-nobc", "leaf-nobc")] {
        let e = run_fixture(&[int, leaf]).unwrap_err();
        assert_eq!(
            (e.step, e.index, e.reason),
            (Step::BasicConstraints, 0, Reason::NotCa),
            "{int}"
        );
    }
    // The target is not an intermediate: a cA FALSE target is fine (the good chain's leaf is one).
    // A version 1 intermediate is rejected unless the caller vouches for it (RFC 5280 6.1.4 (k)).
    let anchor_der = Builder::new("R", "Anchor", 1).build();
    let anchor = anchor_of(&anchor_der);
    let mut v1 = Builder::new("Anchor", "Mid", 2);
    v1.version3 = false;
    let v1 = v1.build();
    let leaf = Builder::new("Mid", "Leaf", 3).build();
    let e = run(&[&v1, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::BasicConstraints, 0, Reason::NotCa)
    );
    let mut inputs = Inputs::new(T2027);
    inputs.accept_v1_v2_intermediates = true;
    assert!(
        validate(
            &[&v1, &leaf],
            &anchor,
            &inputs,
            &AcceptAll,
            &AssumeNotRevoked
        )
        .is_ok()
    );
    // A version 3 intermediate with cA FALSE written out as the DER default (absent cA) is not a CA.
    let no_ca = Builder::new("Anchor", "Mid", 2)
        .with(ext(
            ID_BASIC_CONSTRAINTS,
            true,
            &basic_constraints(false, Some(3)),
        ))
        .build();
    let e = run(&[&no_ca, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(e.reason, Reason::NotCa);
}

fn ca_named(issuer: &str, subject: &str, fill: u8, path_len: Option<u8>) -> Vec<u8> {
    Builder::new(issuer, subject, fill).ca(path_len).build()
}

#[test]
fn path_length_is_checked_decremented_and_lowered() {
    // The step on its own: a non-self-issued certificate needs max_path_length above zero and uses one.
    let mut max = 2usize;
    assert!(basic::path_length_step(&mut max, false, None).is_ok());
    assert_eq!(max, 1);
    // Self-issued certificates are not counted, even at zero.
    let mut zero = 0usize;
    assert!(basic::path_length_step(&mut zero, true, None).is_ok());
    assert_eq!(zero, 0);
    assert_eq!(
        basic::path_length_step(&mut zero, false, None),
        Err(Reason::PathLengthExceeded)
    );
    // A pathLenConstraint below the remaining value lowers it; one above it changes nothing.
    let mut m = 5usize;
    basic::path_length_step(&mut m, false, Some(1)).unwrap();
    assert_eq!(m, 1);
    let mut m = 5usize;
    basic::path_length_step(&mut m, false, Some(9)).unwrap();
    assert_eq!(m, 4);
    // OpenSSL agrees with these two (oracle.txt): pathlen 0 allows a leaf, not another CA.
    assert!(run_fixture(&["int-ca0", "leaf-ca0"]).is_ok());
    let e = run_fixture(&["int-ca0", "sub", "leaf-sub"]).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::PathLength, 1, Reason::PathLengthExceeded)
    );
    // Lowered by a later constraint: CA1 allows 2 intermediates, CA2 lowers it to 0: CA3 is one too many.
    let anchor_der = ca_named("R", "Anchor", 1, None);
    let anchor = anchor_of(&anchor_der);
    let ca1 = ca_named("Anchor", "CA1", 2, Some(2));
    let ca2 = ca_named("CA1", "CA2", 3, Some(0));
    let ca3 = ca_named("CA2", "CA3", 4, None);
    let leaf = Builder::new("CA3", "Leaf", 5).build();
    let e = run(&[&ca1, &ca2, &ca3, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!((e.step, e.index), (Step::PathLength, 2));
    let leaf2 = Builder::new("CA2", "Leaf", 5).build();
    assert!(run(&[&ca1, &ca2, &leaf2], &anchor, T2027, &AcceptAll).is_ok());
    // Self-issued intermediates do not count (RFC 5280 6.1 paragraph 15): CA1 has pathLenConstraint 0 and a
    // self-issued CA1 certificate (new key) follows it before the leaf.
    let c1 = ca_named("Anchor", "Rollover CA", 2, Some(0));
    let c1_new = ca_named("Rollover CA", "Rollover CA", 3, None);
    let leaf3 = Builder::new("Rollover CA", "Leaf", 6).build();
    assert!(run(&[&c1, &c1_new, &leaf3], &anchor, T2027, &AcceptAll).is_ok());
    // ... but a self-issued certificate does not lift the limit for the CA after it.
    let sub = ca_named("Rollover CA", "Sub", 7, None);
    let leaf4 = Builder::new("Sub", "Leaf", 8).build();
    let e = run(&[&c1, &c1_new, &sub, &leaf4], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::PathLength, 2, Reason::PathLengthExceeded)
    );
}

#[test]
fn key_cert_sign_is_required_when_key_usage_is_present() {
    // keyUsage present without keyCertSign: OpenSSL says "key usage does not include certificate signing".
    let e = run_fixture(&["int-noks", "leaf-noks"]).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::KeyUsage, 0, Reason::KeyCertSignMissing)
    );
    // With keyCertSign it passes; with no keyUsage at all there is no requirement.
    assert!(run_fixture(&["int-ca", "leaf"]).is_ok());
    let anchor_der = Builder::new("R", "Anchor", 1).build();
    let anchor = anchor_of(&anchor_der);
    let no_ku = Builder::new("Anchor", "Mid", 2)
        .with(ext(
            ID_BASIC_CONSTRAINTS,
            true,
            &basic_constraints(true, None),
        ))
        .build();
    let leaf = Builder::new("Mid", "Leaf", 3).build();
    assert!(run(&[&no_ku, &leaf], &anchor, T2027, &AcceptAll).is_ok());
    // The same keyUsage on the target (which signs nothing) is not examined by 6.1.4 (n).
    let target_ku = Builder::new("Mid", "Leaf", 3)
        .with(ext(ID_KEY_USAGE, true, &key_usage(&[0])))
        .build();
    assert!(run(&[&no_ku, &target_ku], &anchor, T2027, &AcceptAll).is_ok());
    // And non-critical keyUsage binds the same way (PKITS 4.7.2 shape).
    let soft = Builder::new("Anchor", "Mid", 2)
        .with(ext(
            ID_BASIC_CONSTRAINTS,
            true,
            &basic_constraints(true, None),
        ))
        .with(ext(ID_KEY_USAGE, false, &key_usage(&[0])))
        .build();
    let e = run(&[&soft, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(e.reason, Reason::KeyCertSignMissing);
}
