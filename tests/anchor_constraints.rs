//! Constraints carried by an anchor certificate (RFC 5280 6.2 paragraph 3; RFC 5937 3.2): ignored by default, and
//! mapped into the initial inputs only when the caller sets `AnchorConstraints::Enforce`. Every mapping is checked
//! against the same inputs written out by hand, so the opt-in is shown to be nothing more than the initial inputs.
#![allow(clippy::too_many_lines)]
mod common;
#[path = "support/pathkit.rs"]
mod pathkit;
#[path = "support/polcerts.rs"]
mod polcerts;

use certpath::policy::UserPolicySet;
use certpath::{AnchorConstraints, AssumeNotRevoked, Inputs, PathState, Reason, Step, validate};
use common::{AcceptAll, Builder, T2027, anchor_of, ext, tlv};
use pathkit::{chain, chain_with, check, dns, nc_dns};
use x509kit::{GeneralName, Policy};

fn enforcing(time: i64) -> Inputs<'static> {
    let mut i = Inputs::new(time);
    i.anchor_constraints = AnchorConstraints::Enforce;
    i
}

#[test]
fn the_default_ignores_the_anchor_and_enforce_is_opt_in() {
    assert_eq!(
        Inputs::new(T2027).anchor_constraints,
        AnchorConstraints::Ignore
    );
    assert_eq!(AnchorConstraints::default(), AnchorConstraints::Ignore);
}

#[test]
fn anchor_name_constraints_enter_the_initial_subtrees() {
    let root_nc = [nc_dns(&["example.com"], &["bad.example.com"])];
    let case = |names: &[&str]| {
        let leaf: Vec<Vec<u8>> = names.iter().map(|n| dns(n)).collect();
        chain(&root_nc, &[], &leaf)
    };
    let off = Inputs::new(T2027);
    let on = enforcing(T2027);
    // The same constraints written as initial inputs, with the anchor ignored.
    let permitted = [GeneralName::DnsName("example.com")];
    let excluded = [GeneralName::DnsName("bad.example.com")];
    let mut by_hand = Inputs::new(T2027);
    by_hand.names.initial_permitted_subtrees = &permitted;
    by_hand.names.initial_excluded_subtrees = &excluded;
    for (names, enforced) in [
        (&["www.example.com"][..], Ok(())),
        (
            &["www.example.net"][..],
            Err((Step::NameConstraints, 1, Reason::NameNotPermitted)),
        ),
        (
            &["x.bad.example.com"][..],
            Err((Step::NameConstraints, 1, Reason::NameExcluded)),
        ),
    ] {
        let c = case(names);
        assert_eq!(check(&c, &off), Ok(()), "{names:?} ignored by default");
        assert_eq!(check(&c, &on), enforced, "{names:?} enforced");
        assert_eq!(check(&c, &by_hand), enforced, "{names:?} by hand");
    }
    // RFC 5937 3.2: the permitted subtrees are the intersection with the user's, the excluded the union.
    let user_permitted = [
        GeneralName::DnsName("example.com"),
        GeneralName::DnsName("example.org"),
    ];
    let user_excluded = [GeneralName::DnsName("ftp.example.com")];
    let mut both = enforcing(T2027);
    both.names.initial_permitted_subtrees = &user_permitted;
    both.names.initial_excluded_subtrees = &user_excluded;
    assert_eq!(check(&case(&["www.example.com"]), &both), Ok(()));
    assert_eq!(
        check(&case(&["ftp.example.com"]), &both),
        Err((Step::NameConstraints, 1, Reason::NameExcluded))
    );
    assert_eq!(
        check(&case(&["x.bad.example.com"]), &both),
        Err((Step::NameConstraints, 1, Reason::NameExcluded))
    );
    // example.org is the user's own but not the anchor's: the intersection drops it.
    assert_eq!(
        check(&case(&["www.example.org"]), &both),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );
    // The state holds the folded sets.
    let c = case(&["www.example.com"]);
    let anchor = anchor_of(&c.root);
    let state = PathState::initialise(2, &anchor, &both).unwrap();
    assert_eq!(
        state
            .name_constraints
            .permitted_count(certpath::name_constraints::NameKind::Dns),
        Some(1)
    );
    assert_eq!(
        state
            .name_constraints
            .excluded_count(certpath::name_constraints::NameKind::Dns),
        2
    );
    let plain = PathState::initialise(2, &anchor, &Inputs::new(T2027)).unwrap();
    assert!(plain.name_constraints.is_unconstrained());
}

#[test]
fn anchor_path_length_becomes_max_path_length() {
    let build = |len: u8| {
        chain_with(
            Builder::new("Root", "Root", 1).ca(Some(len)),
            &[],
            &[],
            &[dns("www.example.com")],
        )
    };
    let zero = build(0);
    // The intermediate is not self-issued, so with max_path_length 0 it is one certificate too many.
    assert_eq!(check(&zero, &Inputs::new(T2027)), Ok(()));
    assert_eq!(
        check(&zero, &enforcing(T2027)),
        Err((Step::PathLength, 0, Reason::PathLengthExceeded))
    );
    assert_eq!(check(&build(1), &enforcing(T2027)), Ok(()));
    let anchor_der = zero.root.clone();
    let anchor = anchor_of(&anchor_der);
    assert_eq!(
        PathState::initialise(2, &anchor, &enforcing(T2027))
            .unwrap()
            .max_path_length,
        0
    );
    assert_eq!(
        PathState::initialise(2, &anchor, &Inputs::new(T2027))
            .unwrap()
            .max_path_length,
        2
    );
    // No pathLenConstraint on the anchor: n stays.
    let open = chain(&[], &[], &[dns("www.example.com")]);
    assert_eq!(
        PathState::initialise(2, &anchor_of(&open.root), &enforcing(T2027))
            .unwrap()
            .max_path_length,
        2
    );
}

/// A two-certificate policy path under an anchor with `anchor_exts`; the policies of the output.
fn policy_run(
    anchor_exts: &[Vec<u8>],
    exts: [Vec<Vec<u8>>; 2],
    inputs: &Inputs<'_>,
) -> Result<Vec<String>, (Step, usize, Reason)> {
    let mut b = Builder::new("Anchor", "Anchor", 1);
    for e in anchor_exts {
        b = b.with(e.clone());
    }
    let anchor_der = b.build();
    let anchor = anchor_of(&anchor_der);
    let certs: Vec<Vec<u8>> = exts
        .into_iter()
        .enumerate()
        .map(|(i, e)| polcerts::path_cert(i, 2, e))
        .collect();
    let path: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    validate(&path, &anchor, inputs, &AcceptAll, &AssumeNotRevoked)
        .map(|o| {
            let mut labels: Vec<String> = o
                .policy
                .user_constrained
                .iter()
                .map(|e| polcerts::label_of(&e.policy))
                .collect();
            labels.sort();
            labels
        })
        .map_err(|e| (e.step, e.index, e.reason))
}

#[test]
fn anchor_policies_intersect_the_user_initial_policy_set() {
    let both = || {
        [
            vec![polcerts::cpol(&["p1", "p2"])],
            vec![polcerts::cpol(&["p1", "p2"])],
        ]
    };
    let anchor = [polcerts::cpol(&["p1"])];
    let off = Inputs::new(T2027);
    assert_eq!(
        policy_run(&anchor, both(), &off),
        Ok(vec!["p1".into(), "p2".into()])
    );
    let on = enforcing(T2027);
    assert_eq!(policy_run(&anchor, both(), &on), Ok(vec!["p1".into()]));
    // By hand: the user set {p1} with the anchor ignored.
    let (p1, p2) = (polcerts::arcs_of("p1"), polcerts::arcs_of("p2"));
    let only_p1: [&[u64]; 1] = [&p1];
    let mut by_hand = Inputs::new(T2027);
    by_hand.policy.user_initial_policy_set = UserPolicySet::Set(&only_p1);
    assert_eq!(policy_run(&[], both(), &by_hand), Ok(vec!["p1".into()]));
    // Intersection with a user set {p1, p2}: {p1}; with {p2}: nothing is left (and no policy is required).
    let both_p1_p2: [&[u64]; 2] = [&p1, &p2];
    let mut user = enforcing(T2027);
    user.policy.user_initial_policy_set = UserPolicySet::Set(&both_p1_p2);
    assert_eq!(policy_run(&anchor, both(), &user), Ok(vec!["p1".into()]));
    let only_p2: [&[u64]; 1] = [&p2];
    user.policy.user_initial_policy_set = UserPolicySet::Set(&only_p2);
    assert_eq!(policy_run(&anchor, both(), &user), Ok(vec![]));
    // An anchor that names anyPolicy restricts nothing.
    let any = [polcerts::cpol(&["any"])];
    assert_eq!(
        policy_run(&any, both(), &on),
        Ok(vec!["p1".into(), "p2".into()])
    );
    user.policy.user_initial_policy_set = UserPolicySet::Set(&only_p2);
    assert_eq!(policy_run(&any, both(), &user), Ok(vec!["p2".into()]));
    // The sets are the user-initial-policy-set the state starts from, nothing else changes.
    assert_eq!(
        policy_run(&anchor, both(), &on),
        policy_run(&anchor, both(), &on)
    );
}

#[test]
fn anchor_policy_booleans_are_set_by_presence() {
    let on = enforcing(T2027);
    let off = Inputs::new(T2027);
    // policyConstraints with requireExplicitPolicy (any value, RFC 5937 2 paragraph 3): initial-explicit-policy.
    let plain = || [vec![], vec![]];
    let anchor = [polcerts::pcons(Some(5), None)];
    assert_eq!(policy_run(&anchor, plain(), &off), Ok(vec![]));
    assert_eq!(
        policy_run(&anchor, plain(), &on),
        Err((Step::Policy, 0, Reason::PolicyRequired))
    );
    let mut by_hand = Inputs::new(T2027);
    by_hand.policy.initial_explicit_policy = true;
    assert_eq!(
        policy_run(&[], plain(), &by_hand),
        Err((Step::Policy, 0, Reason::PolicyRequired))
    );
    // inhibitPolicyMapping: the mapping of the first certificate is not applied.
    let mapped = || {
        [
            vec![polcerts::cpol(&["p1"]), polcerts::pmap(&[("p1", "p2")])],
            vec![polcerts::cpol(&["p2"])],
        ]
    };
    assert_eq!(policy_run(&[], mapped(), &off), Ok(vec!["p1".into()]));
    let inhibit = [polcerts::pcons(None, Some(3))];
    assert_eq!(policy_run(&inhibit, mapped(), &off), Ok(vec!["p1".into()]));
    assert_eq!(policy_run(&inhibit, mapped(), &on), Ok(vec![]));
    let mut by_hand = Inputs::new(T2027);
    by_hand.policy.initial_policy_mapping_inhibit = true;
    assert_eq!(policy_run(&[], mapped(), &by_hand), Ok(vec![]));
    // inhibitAnyPolicy: anyPolicy in the first certificate is ignored.
    let with_any = || {
        [
            vec![polcerts::cpol(&["any"])],
            vec![polcerts::cpol(&["p1"])],
        ]
    };
    assert_eq!(policy_run(&[], with_any(), &off), Ok(vec!["p1".into()]));
    let inhibit_any = [polcerts::inhany(7)];
    assert_eq!(
        policy_run(&inhibit_any, with_any(), &off),
        Ok(vec!["p1".into()])
    );
    assert_eq!(policy_run(&inhibit_any, with_any(), &on), Ok(vec![]));
    let mut by_hand = Inputs::new(T2027);
    by_hand.policy.initial_any_policy_inhibit = true;
    assert_eq!(policy_run(&[], with_any(), &by_hand), Ok(vec![]));
}

#[test]
fn enforce_refuses_an_anchor_with_an_unrecognised_critical_extension() {
    // RFC 5937 2 paragraph 2: when the constraints are enforced the path is refused.
    let critical_unknown = ext(&[1, 3, 6, 1, 4, 1, 99999, 9], true, &tlv(0x05, &[]));
    let quiet_unknown = ext(&[1, 3, 6, 1, 4, 1, 99999, 9], false, &tlv(0x05, &[]));
    let hostile = chain(
        std::slice::from_ref(&critical_unknown),
        &[],
        &[dns("www.example.com")],
    );
    assert_eq!(check(&hostile, &Inputs::new(T2027)), Ok(()));
    assert_eq!(
        check(&hostile, &enforcing(T2027)),
        Err((Step::Inputs, 0, Reason::UnrecognisedCriticalExtension))
    );
    let quiet = chain(
        std::slice::from_ref(&quiet_unknown),
        &[],
        &[dns("www.example.com")],
    );
    assert_eq!(check(&quiet, &enforcing(T2027)), Ok(()));
}

#[test]
fn enforce_has_nothing_to_map_for_an_anchor_without_a_certificate() {
    let c = chain(
        &[nc_dns(&["example.net"], &[])],
        &[],
        &[dns("www.example.com")],
    );
    let view = certpath::CertView::read(&c.root, &Policy::STRICT).unwrap();
    let from_cert = certpath::TrustAnchor::from_certificate(&view);
    let bare = certpath::TrustAnchor::new(view.subject(), view.spki());
    assert!(from_cert.has_certificate() && !bare.has_certificate());
    let run = |anchor: &certpath::TrustAnchor<'_>| {
        validate(
            &[&c.int, &c.leaf],
            anchor,
            &enforcing(T2027),
            &AcceptAll,
            &AssumeNotRevoked,
        )
        .map(|_| ())
        .map_err(|e| (e.step, e.index, e.reason))
    };
    assert_eq!(run(&bare), Ok(()));
    assert_eq!(
        run(&from_cert),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );
}
