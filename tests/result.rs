//! Typed errors, the output and the order the steps run in.
mod common;
#[path = "support/polcerts.rs"]
mod polcerts;

use certpath::policy::UserPolicySet;
use certpath::{
    AssumeNotRevoked, CertView, Error, Inputs, Reason, RevocationStatus, SignatureRequest,
    SignatureVerifier, Status, Step, Verdict, validate,
};
use common::{AcceptAll, Builder, T2027, Table, anchor_of, fixture, run, table_for, utc};
use x509kit::{GeneralName, Name, Policy};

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

/// One thing wrong with a certificate of the order path, named by the RFC 5280 6.1 step that finds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// 6.1.3 (a) (1)
    Signature,
    /// 6.1.3 (a) (2)
    Validity,
    /// 6.1.3 (a) (3)
    Revoked,
    /// 6.1.3 (a) (4)
    Issuer,
    /// 6.1.3 (b), (c): an initial excluded subtree holds the subject.
    InitialExcluded,
    /// 6.1.3 (d) to (f): no certificatePolicies while a policy is required.
    PolicyRequired,
    /// 6.1.4 (g): a name constraint the crate cannot process.
    NameConstraintSyntax,
    /// 6.1.4 (j): an inhibitAnyPolicy extension that does not decode.
    InhibitAnyPolicyUndecodable,
    /// 6.1.4 (k)
    NotCa,
    /// 6.1.4 (l): the certificate before it exhausted the path length.
    PathLength,
    /// 6.1.4 (n)
    KeyUsage,
    /// 6.1.4 (o)
    CriticalExtension,
}

/// The faults in the order of RFC 5280 6.1.3 and 6.1.4, with what each reports.
const ORDER: [(Fault, Step, Reason); 12] = [
    (Fault::Signature, Step::Signature, Reason::SignatureRejected),
    (Fault::Validity, Step::Validity, Reason::Expired),
    (Fault::Revoked, Step::Revocation, Reason::Revoked),
    (Fault::Issuer, Step::IssuerName, Reason::IssuerMismatch),
    (
        Fault::InitialExcluded,
        Step::NameConstraints,
        Reason::NameExcluded,
    ),
    (Fault::PolicyRequired, Step::Policy, Reason::PolicyRequired),
    (
        Fault::NameConstraintSyntax,
        Step::NameConstraints,
        Reason::NameConstraintUnsupported,
    ),
    (
        Fault::InhibitAnyPolicyUndecodable,
        Step::Extensions,
        Reason::UndecodableExtension,
    ),
    (Fault::NotCa, Step::BasicConstraints, Reason::NotCa),
    (
        Fault::PathLength,
        Step::PathLength,
        Reason::PathLengthExceeded,
    ),
    (Fault::KeyUsage, Step::KeyUsage, Reason::KeyCertSignMissing),
    (
        Fault::CriticalExtension,
        Step::Extensions,
        Reason::UnrecognisedCriticalExtension,
    ),
];

/// Rejects the signature of one certificate (by its signed octets) and accepts every other.
struct RejectOne(Vec<u8>);
impl SignatureVerifier for RejectOne {
    fn verify(&self, r: &SignatureRequest<'_>) -> Verdict {
        if r.signed == self.0 {
            Verdict::Rejected
        } else {
            Verdict::Accepted
        }
    }
}

/// Says the certificate at one position is revoked.
struct RevokeAt(Option<usize>);
impl RevocationStatus for RevokeAt {
    fn status(&self, index: usize, _: &CertView<'_>, _: i64) -> Status {
        if self.0 == Some(index) {
            Status::Revoked
        } else {
            Status::NotRevoked
        }
    }
}

fn any_policy() -> Vec<u8> {
    polcerts::cpol(&["any"])
}

fn unknown_critical() -> Vec<u8> {
    common::ext(&[1, 3, 6, 1, 4, 1, 99999, 9], true, &common::tlv(0x05, &[]))
}

/// Faults of the target, found by 6.1.5 (f), the purpose check and the wrap-up.
#[derive(Clone, Copy, Default)]
struct TargetFaults {
    /// 6.1.5 (f): an unrecognised critical extension.
    critical: bool,
    /// The opt-in purpose check: the `keyUsage` lacks `digitalSignature`.
    purpose: bool,
    /// The wrap-up: the user-initial-policy-set leaves nothing while a policy is required.
    outcome: bool,
}

/// A path root, int0, int1, leaf. `int1` carries the faults `on`; `int0_extra` and `leaf_extra` add extensions to the
/// other two. Returns the outcome as (step, index, reason).
fn run_faults(
    on: &[Fault],
    int0_extra: Vec<Vec<u8>>,
    target: TargetFaults,
) -> Result<(), (Step, usize, Reason)> {
    use common::{
        Builder, ID_BASIC_CONSTRAINTS, ID_KEY_USAGE, basic_constraints, cn, ext, key_usage, tlv,
        utc,
    };
    let has = |f: Fault| on.contains(&f);
    let root = Builder::new("Root", "Root", 1).ca(None).build();
    let mut int0 = Builder::new("Root", "Int0", 2).ca(has(Fault::PathLength).then_some(0));
    int0 = int0.with(any_policy());
    for e in int0_extra {
        int0 = int0.with(e);
    }
    let mut int1 = Builder::new("Int0", "Int1", 3);
    if !has(Fault::NotCa) {
        int1 = int1.with(ext(
            ID_BASIC_CONSTRAINTS,
            true,
            &basic_constraints(true, None),
        ));
    }
    let bit = if has(Fault::KeyUsage) { 0 } else { 5 };
    int1 = int1.with(ext(ID_KEY_USAGE, true, &key_usage(&[bit])));
    if !has(Fault::PolicyRequired) {
        int1 = int1.with(any_policy());
    }
    if has(Fault::Validity) {
        int1.not_after = utc("250101000000Z");
    }
    if has(Fault::Issuer) {
        int1.issuer = cn("Elsewhere");
    }
    if has(Fault::NameConstraintSyntax) {
        // A dNSName constraint with a leading period has no definition (4.2.1.10): refused when it is read.
        int1 = int1.with(ext(
            &[2, 5, 29, 30],
            true,
            &common::seq(&[&tlv(0xa0, &common::seq(&[&tlv(0x82, b".bad")]))]),
        ));
    }
    if has(Fault::InhibitAnyPolicyUndecodable) {
        int1 = int1.with(ext(&[2, 5, 29, 54], false, &tlv(0x04, &[1])));
    }
    if has(Fault::CriticalExtension) {
        int1 = int1.with(unknown_critical());
    }
    let mut leaf = Builder::new("Int1", "Leaf", 4).with(if target.outcome {
        polcerts::cpol(&["p1"])
    } else {
        any_policy()
    });
    if target.critical {
        leaf = leaf.with(unknown_critical());
    }
    if target.purpose {
        leaf = leaf.with(common::ext(
            common::ID_KEY_USAGE,
            true,
            &common::key_usage(&[2]),
        ));
    }
    let (int0, int1, leaf) = (int0.build(), int1.build(), leaf.build());
    let anchor = anchor_of(&root);
    let int1_tbs = CertView::read(&int1, &Policy::STRICT)
        .unwrap()
        .tbs_der()
        .to_vec();
    let verifier = RejectOne(if has(Fault::Signature) {
        int1_tbs
    } else {
        Vec::new()
    });
    let revocation = RevokeAt(has(Fault::Revoked).then_some(1));
    let int1_name = cn("Int1");
    let excluded = [GeneralName::DirectoryName(
        Name::decode(&int1_name, &Policy::STRICT).unwrap(),
    )];
    let mut inputs = Inputs::new(T2027);
    if has(Fault::InitialExcluded) {
        inputs.names.initial_excluded_subtrees = &excluded;
    }
    inputs.policy.initial_explicit_policy = has(Fault::PolicyRequired);
    let p9 = polcerts::arcs_of("p9");
    let user: [&[u64]; 1] = [&p9];
    if target.purpose {
        inputs.purpose.key_usage = Some(x509kit::extvals::KeyUsageBit::DigitalSignature);
    }
    if target.outcome {
        inputs.policy.initial_explicit_policy = true;
        inputs.policy.user_initial_policy_set = UserPolicySet::Set(&user);
    }
    validate(
        &[&int0, &int1, &leaf],
        &anchor,
        &inputs,
        &verifier,
        &revocation,
    )
    .map(|_| ())
    .map_err(|e| (e.step, e.index, e.reason))
}

/// RFC 5280 6.1 figure 2 and 6.1.3 to 6.1.5: the first certificate that fails is reported, and within it the first step
/// in the order of the RFC. Every fault of one certificate alone reports its own step, and every pair of faults
/// reports the earlier of the two.
#[test]
fn steps_run_in_the_figure_2_order() {
    assert_eq!(run_faults(&[], vec![], TargetFaults::default()), Ok(()));
    for (fault, step, reason) in ORDER {
        assert_eq!(
            run_faults(&[fault], vec![], TargetFaults::default()),
            Err((step, 1, reason)),
            "{fault:?} alone"
        );
    }
    for (i, (earlier, step, reason)) in ORDER.iter().enumerate() {
        for (later, ..) in &ORDER[i + 1..] {
            assert_eq!(
                run_faults(&[*later, *earlier], vec![], TargetFaults::default()),
                Err((*step, 1, *reason)),
                "{earlier:?} comes before {later:?}"
            );
        }
    }
    // All of them at once: the first of the order.
    let all: Vec<Fault> = ORDER.iter().rev().map(|(f, ..)| *f).collect();
    assert_eq!(
        run_faults(&all, vec![], TargetFaults::default()),
        Err((Step::Signature, 1, Reason::SignatureRejected))
    );
    // A later certificate's early step does not pre-empt an earlier certificate's late step: certificates are
    // processed one after the other, each through 6.1.3 and 6.1.4 before the next.
    assert_eq!(
        run_faults(
            &[Fault::Signature],
            vec![unknown_critical()],
            TargetFaults::default()
        ),
        Err((Step::Extensions, 0, Reason::UnrecognisedCriticalExtension))
    );
    // The target: 6.1.5 (f) critical extensions, then the opt-in purpose check, then the wrap-up of 6.1.5 (g) (the
    // outcome). Each fault is added on its own, with a fault of the intermediate pre-empting all of them.
    let target_faults = |critical, purpose, outcome| {
        run_faults(
            &[],
            vec![],
            TargetFaults {
                critical,
                purpose,
                outcome,
            },
        )
    };
    assert_eq!(target_faults(false, false, false), Ok(()));
    assert_eq!(
        target_faults(true, false, false),
        Err((Step::Extensions, 2, Reason::UnrecognisedCriticalExtension))
    );
    assert_eq!(
        target_faults(false, true, false),
        Err((Step::Purpose, 2, Reason::PurposeNotPermitted))
    );
    assert_eq!(
        target_faults(false, false, true),
        Err((Step::Policy, 2, Reason::PolicyRequired))
    );
    assert_eq!(
        target_faults(true, true, true),
        Err((Step::Extensions, 2, Reason::UnrecognisedCriticalExtension))
    );
    assert_eq!(
        target_faults(false, true, true),
        Err((Step::Purpose, 2, Reason::PurposeNotPermitted))
    );
}
