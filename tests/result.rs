//! Typed errors, the output and the order the steps run in.
mod common;
#[path = "support/polcerts.rs"]
mod polcerts;

use certpath::{
    AssumeNotRevoked, CertView, Error, Inputs, Reason, RevocationStatus, SignatureRequest,
    SignatureVerifier, Status, Step, Verdict, validate,
};
use common::{AcceptAll, Builder, T2027, Table, anchor_of, fixture, run, table_for, utc};

#[test]
fn errors_name_the_step_and_index_and_carry_no_input() {
    let root = fixture("root");
    let (int, leaf) = (fixture("int-ca"), fixture("leaf"));
    let anchor = anchor_of(&root);
    let path: [&[u8]; 2] = [&int, &leaf];
    // A signature that does not verify at the second certificate.
    let mut table = table_for(&root, &path);
    table.entries.clear();
    let e = run(&path, &anchor, T2027, &table).unwrap_err();
    // The error is a plain value: Copy, comparable, three small fields and no borrowed or owned input.
    let copy: Error = e;
    assert_eq!(copy, e);
    assert!(
        std::mem::size_of::<Error>() <= 24,
        "{}",
        std::mem::size_of::<Error>()
    );
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Signature, 0, Reason::SignatureRejected)
    );
    // Its text names the step and the position and none of the certificate's contents.
    let text = e.to_string();
    assert!(
        text.contains("Signature") && text.contains('0') && text.contains("SignatureRejected"),
        "{text}"
    );
    for needle in ["leaf.example.com", "certpath Test", "0x"] {
        assert!(!text.contains(needle), "{text}");
    }
    let _: &dyn std::error::Error = &e;
    // A failure at the target names its position.
    let bad_leaf = Builder::new("Nobody", "Leaf", 9).build();
    let e = run(&[&int, &bad_leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(e.index, 1);
}

#[test]
fn success_returns_the_target_key_and_path_length() {
    let root = fixture("root");
    let (int, leaf) = (fixture("int-ca"), fixture("leaf"));
    let anchor = anchor_of(&root);
    let path: [&[u8]; 2] = [&int, &leaf];
    let out = run(&path, &anchor, T2027, &table_for(&root, &path)).unwrap();
    let target = CertView::read(&leaf, &x509kit::Policy::STRICT).unwrap();
    assert_eq!(out.working_key.spki.encoding, target.spki().encoding);
    assert_eq!(out.path_len, 2);
    assert!(x509kit::oids::is(
        &out.working_key.algorithm,
        x509kit::oids::ID_EC_PUBLIC_KEY
    ));
    // The output is the target's key, not an intermediate's.
    let ca = CertView::read(&int, &x509kit::Policy::STRICT).unwrap();
    assert_ne!(out.working_key.spki.encoding, ca.spki().encoding);
}

struct Revoker;

impl RevocationStatus for Revoker {
    fn status(&self, _: usize, _: &CertView<'_>, _: i64) -> Status {
        Status::Revoked
    }
}

struct Rejector;

impl SignatureVerifier for Rejector {
    fn verify(&self, _: &SignatureRequest<'_>) -> Verdict {
        Verdict::Rejected
    }
}

#[test]
fn first_failure_is_reported_in_step_order() {
    let anchor_der = Builder::new("R", "Anchor", 1).build();
    let anchor = anchor_of(&anchor_der);
    // One certificate that fails every step of 6.1.3 (a): the signature is reported first, then (with a good
    // signature) the validity, then revocation, then the issuer name.
    let mut b = Builder::new("Not The Anchor", "Leaf", 2);
    b.not_after = utc("260102000000Z");
    let der = b.build();
    let inputs = Inputs::new(T2027);
    let e = validate(&[&der], &anchor, &inputs, &Rejector, &Revoker).unwrap_err();
    assert_eq!(e.step, Step::Signature);
    let e = validate(&[&der], &anchor, &inputs, &AcceptAll, &Revoker).unwrap_err();
    assert_eq!(e.step, Step::Validity);
    let mut fresh = Builder::new("Not The Anchor", "Leaf", 2);
    fresh.not_after = utc("360101000000Z");
    let der = fresh.build();
    let e = validate(&[&der], &anchor, &inputs, &AcceptAll, &Revoker).unwrap_err();
    assert_eq!(e.step, Step::Revocation);
    let e = validate(&[&der], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).unwrap_err();
    assert_eq!(e.step, Step::IssuerName);
    // Within the 6.1.4 steps: basicConstraints (k) before path length (l, m) before key usage (n) before the
    // extensions (o). A CA that is bad in all of them is reported as not a CA.
    let everything_wrong = Builder::new("Anchor", "Mid", 3)
        .with(common::ext(
            common::ID_KEY_USAGE,
            false,
            &common::key_usage(&[0]),
        ))
        .with(common::ext(
            &[1, 3, 6, 1, 4, 1, 99999, 1],
            true,
            &[0x05, 0x00],
        ))
        .build();
    let leaf = Builder::new("Mid", "Leaf", 4).build();
    let e = run(&[&everything_wrong, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(e.step, Step::BasicConstraints);
    // The lowest failing certificate is the one reported, even when a later one is also bad.
    let bad0 = Builder::new("Other", "Mid", 3).ca(None).build();
    let bad1 = Builder::new("Nobody", "Leaf", 4).build();
    let e = run(&[&bad0, &bad1], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(e.index, 0);
    // A bad signature at certificate 1 is not hidden by a clean certificate 0, and certificate 0 is checked first.
    let root = fixture("root");
    let (int, leaf) = (fixture("int-ca"), fixture("leaf"));
    let a = anchor_of(&root);
    let path: [&[u8]; 2] = [&int, &leaf];
    let mut table = Table::default();
    table.add(&int, &root);
    let e = run(&path, &a, T2027, &table).unwrap_err();
    assert_eq!((e.step, e.index), (Step::Signature, 1));
}

#[test]
fn success_returns_policy_set_and_target_key() {
    // RFC 9618 5.6: the user_constrained_policy_set (with qualifiers if asked) beside the target's key. The path is
    // built here: p1 and p2 asserted by the CA, p1 mapped to p5, the leaf asserts p5 and p2 (a CPS qualifier on p2).
    let anchor_der = polcerts::path_anchor();
    let anchor = anchor_of(&anchor_der);
    let ca = polcerts::path_cert(
        0,
        2,
        vec![
            polcerts::cpol_infos(
                &[
                    polcerts::pinfo("p1", &[polcerts::cps("ca")]),
                    polcerts::pinfo("p2", &[]),
                ],
                false,
            ),
            polcerts::pmap(&[("p1", "p5")]),
        ],
    );
    let leaf = polcerts::path_cert(
        1,
        2,
        vec![polcerts::cpol_infos(
            &[
                polcerts::pinfo("p5", &[]),
                polcerts::pinfo("p2", &[polcerts::cps("leaf")]),
            ],
            false,
        )],
    );
    let path: [&[u8]; 2] = [&ca, &leaf];
    let label = |set: &[certpath::policy::PolicyEntry<'_>]| {
        set.iter()
            .map(|e| polcerts::label_of(&e.policy))
            .collect::<Vec<_>>()
    };
    let validate_with = |collect: bool| {
        let mut inputs = Inputs::new(T2027);
        inputs.policy.collect_qualifiers = collect;
        validate(&path, &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).unwrap()
    };
    let out = validate_with(false);
    let target = CertView::read(&leaf, &x509kit::Policy::STRICT).unwrap();
    assert_eq!(out.working_key.spki.encoding, target.spki().encoding);
    assert_eq!(out.path_len, 2);
    assert_eq!(label(&out.policy.authority_constrained), ["p1", "p2"]);
    assert_eq!(label(&out.policy.user_constrained), ["p1", "p2"]);
    assert!(!out.policy.explicit_policy_indicator);
    assert!(
        out.policy
            .user_constrained
            .iter()
            .all(|e| e.qualifiers.is_empty())
    );
    // With the qualifiers asked for: p1 carries its own CPS pointer, p2 its descendant's.
    let out = validate_with(true);
    let q = |l: &str| {
        out.policy
            .user_constrained
            .iter()
            .find(|e| polcerts::label_of(&e.policy) == l)
            .unwrap()
            .qualifiers
            .len()
    };
    assert_eq!((q("p1"), q("p2")), (1, 1));
    // A failure returns no partial output.
    let mut inputs = Inputs::new(T2027);
    inputs.policy.initial_explicit_policy = true;
    let p9 = polcerts::arcs_of("p9");
    let list: [&[u64]; 1] = [&p9];
    inputs.policy.user_initial_policy_set = certpath::policy::UserPolicySet::Set(&list);
    assert!(validate(&path, &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_err());
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: steps run in the figure 2 order"]
fn steps_run_in_the_figure_2_order() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}
