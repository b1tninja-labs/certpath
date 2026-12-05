//! Policy processing, RFC 5280 6.1.2 to 6.1.5 as RFC 9618 amends them. The step rows drive `PolicyState` with
//! certificates that carry only the extensions a case needs; the wiring rows go through `validate`.
mod common;
#[path = "support/pkits.rs"]
mod pkits;
#[path = "support/polcerts.rs"]
mod polcerts;

use certpath::policy::{
    Counters, PolicyEntry, PolicyFailure, PolicyInputs, PolicyLimits, PolicyOid, PolicyState,
    UserPolicySet,
};
use certpath::{AssumeNotRevoked, CertView, Inputs, Reason, Step, validate};
use common::{AcceptAll, anchor_of, fixture, table_for};
use polcerts::{
    ANY, cpol, cpol_infos, cps, inhany, label_of, path_anchor, path_cert, pcons, pinfo, pmap,
    unknown_qualifier, unotice,
};
use x509kit::Policy;

/// A certificate with only these extensions, leaked so that the state may borrow it for the whole test.
fn bare(exts: Vec<Vec<u8>>) -> &'static [u8] {
    Box::leak(polcerts::bare(exts).into_boxed_slice())
}

type Row = (String, Vec<String>, Vec<String>);

fn row(p: &str, expected: &[&str], parents: &[&str]) -> Row {
    (
        p.to_owned(),
        expected.iter().map(|s| (*s).to_owned()).collect(),
        parents.iter().map(|s| (*s).to_owned()).collect(),
    )
}

/// The graph as sorted rows `(policy, expected set, parent policies)` per depth, or `None` when it is NULL.
fn shape(st: &PolicyState<'_>) -> Option<Vec<Vec<Row>>> {
    let snap = st.snapshot()?;
    Some(
        snap.iter()
            .enumerate()
            .map(|(d, level)| {
                let mut rows: Vec<Row> = level
                    .iter()
                    .map(|n| {
                        let mut e: Vec<String> = n.expected.iter().map(label_of).collect();
                        e.sort();
                        let mut p: Vec<String> = n
                            .parents
                            .iter()
                            .map(|&k| label_of(&snap[d - 1][k].policy))
                            .collect();
                        p.sort();
                        (label_of(&n.policy), e, p)
                    })
                    .collect();
                rows.sort();
                rows
            })
            .collect(),
    )
}

fn new_state<'a>(n: usize, inputs: &PolicyInputs<'_>) -> PolicyState<'a> {
    PolicyState::new(n, inputs, Policy::STRICT).unwrap()
}

fn go<'a>(st: &mut PolicyState<'a>, der: &'a [u8], self_issued: bool) -> Result<(), PolicyFailure> {
    let view = CertView::read(der, &Policy::STRICT).unwrap();
    st.process(&view, self_issued)
}

fn labels(entries: &[PolicyEntry<'_>]) -> Vec<String> {
    entries.iter().map(|e| label_of(&e.policy)).collect()
}

fn counters(e: u64, m: u64, i: u64) -> Counters {
    Counters {
        explicit_policy: e,
        policy_mapping: m,
        inhibit_any_policy: i,
    }
}

fn failure(r: Result<(), PolicyFailure>) -> (Step, Reason) {
    let f = r.unwrap_err();
    (f.step, f.reason)
}

#[test]
fn graph_starts_with_a_single_any_policy_node() {
    let st = new_state(3, &PolicyInputs::new());
    assert_eq!(shape(&st), Some(vec![vec![row("any", &["any"], &[])]]));
    assert!(!st.graph_is_null());
    assert_eq!(st.snapshot().unwrap()[0][0].qualifier_count, 0);
    assert_eq!(st.counters(), counters(4, 4, 4));
}

#[test]
fn counters_are_initialised_from_the_inputs() {
    // 6.1.2 (d), (e), (f): 0 when the initial input is set, n + 1 otherwise, each on its own.
    let mut i = PolicyInputs::new();
    i.initial_explicit_policy = true;
    assert_eq!(new_state(5, &i).counters(), counters(0, 6, 6));
    let mut i = PolicyInputs::new();
    i.initial_policy_mapping_inhibit = true;
    assert_eq!(new_state(5, &i).counters(), counters(6, 0, 6));
    let mut i = PolicyInputs::new();
    i.initial_any_policy_inhibit = true;
    assert_eq!(new_state(5, &i).counters(), counters(6, 6, 0));
    assert_eq!(
        new_state(1, &PolicyInputs::new()).counters(),
        counters(2, 2, 2)
    );
}

#[test]
fn policy_oid_encodes_per_x690() {
    // X.690 8.19.2 and 8.19.4: 2.999.3 packs 2 * 40 + 999 = 1079 = 8 * 128 + 55 into 88 37, then 3.
    assert_eq!(
        PolicyOid::from_arcs(&[2, 999, 3]).unwrap().contents(),
        &[0x88, 0x37, 0x03]
    );
    assert_eq!(
        PolicyOid::from_arcs(&[2, 5, 29, 32, 0]).unwrap().contents(),
        &[0x55, 0x1d, 0x20, 0x00]
    );
    assert!(PolicyOid::from_arcs(&[3, 1]).is_none());
    assert!(PolicyOid::from_arcs(&[1, 40]).is_none());
    assert!(PolicyOid::from_arcs(&[1]).is_none());
    assert!(
        PolicyOid::from_arcs(&[2, 5, 29, 32, 0])
            .unwrap()
            .is_any_policy()
    );
    assert!(
        !PolicyOid::from_arcs(&[2, 5, 29, 32])
            .unwrap()
            .is_any_policy()
    );
}

#[test]
fn exact_match_creates_one_child_with_all_parents() {
    // RFC 9618 5.3 (d) (1) (i), Figure 4: Red {Gold, White} and Blue {Gold, Yellow} at depth i-1, then Gold and
    // Silver asserted. Gold is matched by both parents and yields ONE child; Silver matches nothing.
    // Red p1, Blue p2, Gold p3, White p4, Yellow p5, Silver p6.
    let c1 = bare(vec![
        cpol(&["p1", "p2"]),
        pmap(&[("p1", "p3"), ("p1", "p4"), ("p2", "p3"), ("p2", "p5")]),
    ]);
    let c2 = bare(vec![cpol(&["p3", "p6"])]);
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    assert_eq!(
        shape(&st).unwrap()[1],
        vec![
            row("p1", &["p3", "p4"], &["any"]),
            row("p2", &["p3", "p5"], &["any"])
        ]
    );
    go(&mut st, c2, false).unwrap();
    let s = shape(&st).unwrap();
    assert_eq!(s[2], vec![row("p3", &["p3"], &["p1", "p2"])]);
    assert_eq!(s[1].len(), 2, "both parents keep their child");
}

#[test]
fn unmatched_policy_hangs_off_any_policy() {
    // RFC 9618 5.3 (d) (1) (ii), Figure 5: Gold and Silver (qualifier Q-Silver) under the anyPolicy root.
    let c1 = bare(vec![cpol_infos(
        &[pinfo("p3", &[]), pinfo("p6", &[cps("q-silver")])],
        false,
    )]);
    let mut inputs = PolicyInputs::new();
    inputs.collect_qualifiers = true;
    let mut st = new_state(1, &inputs);
    go(&mut st, c1, false).unwrap();
    assert_eq!(
        shape(&st).unwrap()[1],
        vec![row("p3", &["p3"], &["any"]), row("p6", &["p6"], &["any"])]
    );
    let snap = st.snapshot().unwrap();
    let q = |l: &str| {
        snap[1]
            .iter()
            .find(|n| label_of(&n.policy) == l)
            .unwrap()
            .qualifier_count
    };
    assert_eq!((q("p3"), q("p6")), (0, 1));
    // A policy matched by a non-any parent does not also hang off the anyPolicy node: the graph invariant.
    let c0 = bare(vec![cpol(&["any", "p3"])]);
    let c1 = bare(vec![cpol(&["p3"])]);
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, c0, false).unwrap();
    go(&mut st, c1, false).unwrap();
    assert_eq!(shape(&st).unwrap()[2], vec![row("p3", &["p3"], &["p3"])]);
}

/// Red p1 {Gold p3, Silver p6}, Blue p2 {Gold p3} at depth 1: Figure 6's starting point.
fn red_blue() -> &'static [u8] {
    bare(vec![
        cpol(&["p1", "p2"]),
        pmap(&[("p1", "p3"), ("p1", "p6"), ("p2", "p3")]),
    ])
}

#[test]
fn any_policy_expands_when_not_inhibited() {
    // RFC 9618 5.3 (d) (2), Figure 6: anyPolicy (with qualifier AP-Q) asserted, Gold and Silver not.
    let c1 = red_blue();
    let c2 = bare(vec![cpol_infos(&[pinfo("any", &[cps("ap-q")])], false)]);
    let mut inputs = PolicyInputs::new();
    inputs.collect_qualifiers = true;
    let mut st = new_state(2, &inputs);
    go(&mut st, c1, false).unwrap();
    go(&mut st, c2, false).unwrap();
    assert_eq!(
        shape(&st).unwrap()[2],
        vec![
            row("p3", &["p3"], &["p1", "p2"]),
            row("p6", &["p6"], &["p1"])
        ]
    );
    assert!(
        st.snapshot().unwrap()[2]
            .iter()
            .all(|n| n.qualifier_count == 1),
        "the children carry AP-Q"
    );
    // A policy asserted explicitly is not duplicated by the expansion: p3 is matched by (d) (1) with its own empty
    // qualifier set and the expansion adds only p6 (with AP-Q).
    let c2b = bare(vec![cpol_infos(
        &[pinfo("p3", &[]), pinfo("any", &[cps("ap-q")])],
        false,
    )]);
    let mut st = new_state(2, &inputs);
    go(&mut st, c1, false).unwrap();
    go(&mut st, c2b, false).unwrap();
    let snap = st.snapshot().unwrap();
    assert_eq!(snap[2].len(), 2);
    let qc = |l: &str| {
        snap[2]
            .iter()
            .find(|n| label_of(&n.policy) == l)
            .unwrap()
            .qualifier_count
    };
    assert_eq!((qc("p3"), qc("p6")), (0, 1));
    // (a) inhibit_anyPolicy is 0 (initial-any-policy-inhibit): no expansion, the graph is NULL.
    let mut inhibit = PolicyInputs::new();
    inhibit.initial_any_policy_inhibit = true;
    let mut st = new_state(2, &inhibit);
    go(&mut st, c1, false).unwrap();
    go(&mut st, c2, false).unwrap();
    assert!(st.graph_is_null());
    // (b) i < n and the certificate is self-issued: expansion happens although inhibit_anyPolicy is 0 ...
    let mut st = new_state(3, &inhibit);
    go(&mut st, c1, false).unwrap();
    go(&mut st, c2, true).unwrap();
    assert_eq!(shape(&st).unwrap()[2].len(), 2);
    // ... but not for the target (i = n), and not for a certificate that is not self-issued.
    let mut st = new_state(2, &inhibit);
    go(&mut st, c1, false).unwrap();
    go(&mut st, c2, true).unwrap();
    assert!(st.graph_is_null());
    let mut st = new_state(3, &inhibit);
    go(&mut st, c1, false).unwrap();
    go(&mut st, c2, false).unwrap();
    assert!(st.graph_is_null());
}

#[test]
fn childless_nodes_are_pruned_to_a_fixed_point() {
    // RFC 9618 5.3 (d) (3), Figure 7: B (p2) is asserted first so A (p1) sits at position 1 and moves to 0 when B is
    // deleted. B at depth 2 has no child at depth 3, then B at depth 1 has none either: two rounds.
    let c1 = bare(vec![cpol(&["p2", "p1"])]);
    let c2 = bare(vec![cpol(&["p2", "p1"])]);
    let c3 = bare(vec![cpol(&["p1"])]);
    let mut st = new_state(3, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    go(&mut st, c2, false).unwrap();
    assert_eq!(shape(&st).unwrap()[2].len(), 2);
    go(&mut st, c3, false).unwrap();
    let s = shape(&st).unwrap();
    assert_eq!(
        s,
        vec![
            vec![row("any", &["any"], &[])],
            vec![row("p1", &["p1"], &["any"])],
            vec![row("p1", &["p1"], &["p1"])],
            vec![row("p1", &["p1"], &["p1"])],
        ]
    );
    let snap = st.snapshot().unwrap();
    assert_eq!(
        snap[2][0].parents,
        vec![0],
        "parent indexes follow the compaction"
    );
    assert_eq!(snap[3][0].parents, vec![0]);
}

#[test]
fn step_d_is_skipped_for_a_null_graph() {
    // Once NULL, policy processing ceases: a later certificate with policies builds nothing.
    let c1 = bare(vec![]);
    let c2 = bare(vec![cpol(&["p1", "p2"])]);
    let mut st = new_state(3, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    assert!(st.graph_is_null());
    let before = st.stats().nodes;
    go(&mut st, c2, false).unwrap();
    assert!(st.graph_is_null());
    assert_eq!(st.stats().nodes, before);
}

#[test]
fn missing_extension_nulls_the_graph() {
    // 6.1.3 (e): no certificatePolicies extension, no graph.
    let c1 = bare(vec![cpol(&["p1"])]);
    let c2 = bare(vec![]);
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    assert!(!st.graph_is_null());
    go(&mut st, c2, false).unwrap();
    assert!(st.graph_is_null());
    // With nothing required the path still succeeds, with empty sets.
    let out = st.finish().unwrap();
    assert!(out.authority_constrained.is_empty() && out.user_constrained.is_empty());
    assert!(!out.explicit_policy_indicator);
}

#[test]
fn explicit_policy_requires_a_non_null_graph() {
    // 6.1.3 (f), by initial-explicit-policy ...
    let mut inputs = PolicyInputs::new();
    inputs.initial_explicit_policy = true;
    let mut st = new_state(2, &inputs);
    assert_eq!(
        failure(go(&mut st, bare(vec![]), false)),
        (Step::Policy, Reason::PolicyRequired)
    );
    // ... by a requireExplicitPolicy of 0 in the first certificate (the second has no policies) ...
    let c1 = bare(vec![cpol(&["p1"]), pcons(Some(0), None)]);
    let c2 = bare(vec![]);
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    assert_eq!(
        failure(go(&mut st, c2, false)),
        (Step::Policy, Reason::PolicyRequired)
    );
    // ... and with requireExplicitPolicy 1, the requirement bites one certificate later (the second certificate
    // passes with a NULL graph, the third fails).
    let c1 = bare(vec![cpol(&["p1"]), pcons(Some(1), None)]);
    let mut st = new_state(3, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    go(&mut st, bare(vec![]), false).unwrap();
    assert_eq!(
        failure(go(&mut st, bare(vec![]), false)),
        (Step::Policy, Reason::PolicyRequired)
    );
    // A non-null graph satisfies it.
    let mut st = new_state(2, &inputs);
    go(&mut st, bare(vec![cpol(&["p1"])]), false).unwrap();
    go(&mut st, bare(vec![cpol(&["p1"])]), false).unwrap();
}

#[test]
fn mapping_to_or_from_any_policy_fails() {
    // 6.1.4 (a), in both directions, whether or not the graph is NULL.
    for (a, b) in [("any", "p2"), ("p1", "any"), ("any", "any")] {
        let c = bare(vec![cpol(&["p1"]), pmap(&[("p3", "p4"), (a, b)])]);
        let mut st = new_state(2, &PolicyInputs::new());
        assert_eq!(
            failure(go(&mut st, c, false)),
            (Step::Policy, Reason::PolicyMappingAnyPolicy),
            "{a} to {b}"
        );
    }
    let nulled = bare(vec![pmap(&[("p1", "any")])]);
    let mut st = new_state(2, &PolicyInputs::new());
    assert_eq!(
        failure(go(&mut st, nulled, false)),
        (Step::Policy, Reason::PolicyMappingAnyPolicy)
    );
}

#[test]
fn mapping_replaces_the_expected_set() {
    // RFC 9618 5.4 (b) (1): p1 maps to p2 and p3 (and to p2 again: a set).
    let c1 = bare(vec![
        cpol(&["p1"]),
        pmap(&[("p1", "p2"), ("p1", "p3"), ("p1", "p2")]),
    ]);
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    assert_eq!(
        shape(&st).unwrap()[1],
        vec![row("p1", &["p2", "p3"], &["any"])]
    );
    go(&mut st, bare(vec![cpol(&["p2"])]), false).unwrap();
    assert_eq!(shape(&st).unwrap()[2], vec![row("p2", &["p2"], &["p1"])]);
    // The old expected value no longer matches: p1 itself is not acceptable below.
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    go(&mut st, bare(vec![cpol(&["p1"])]), false).unwrap();
    assert!(st.graph_is_null());
}

#[test]
fn mapping_creates_a_node_under_any_policy() {
    // RFC 9618 5.4 (b) (2): anyPolicy asserted with a qualifier, p1 mapped to p2 but not asserted.
    let c1 = bare(vec![
        cpol_infos(&[pinfo("any", &[cps("ap-q")])], false),
        pmap(&[("p1", "p2")]),
    ]);
    let mut inputs = PolicyInputs::new();
    inputs.collect_qualifiers = true;
    let mut st = new_state(2, &inputs);
    go(&mut st, c1, false).unwrap();
    assert_eq!(
        shape(&st).unwrap()[1],
        vec![row("any", &["any"], &["any"]), row("p1", &["p2"], &["any"])]
    );
    let snap = st.snapshot().unwrap();
    let p1 = snap[1]
        .iter()
        .find(|n| label_of(&n.policy) == "p1")
        .unwrap();
    assert_eq!(p1.qualifier_count, 1, "the qualifiers of anyPolicy");
    go(&mut st, bare(vec![cpol(&["p2"])]), false).unwrap();
    assert_eq!(shape(&st).unwrap()[2], vec![row("p2", &["p2"], &["p1"])]);
    // Without an anyPolicy node at depth i, nothing is created.
    let c1 = bare(vec![cpol(&["p3"]), pmap(&[("p1", "p2")])]);
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    assert_eq!(shape(&st).unwrap()[1], vec![row("p3", &["p3"], &["any"])]);
}

#[test]
fn inhibited_mapping_deletes_the_node_and_prunes() {
    // RFC 9618 5.4 (b) (3): policy_mapping is 0 when certificate 2 is processed (certificate 1 inhibits mapping
    // after itself). p2 -> p3 was mapped by certificate 1 and p3 asserted by certificate 2; certificate 2 maps p3.
    let c1 = bare(vec![
        cpol(&["p1", "p2"]),
        pmap(&[("p2", "p3")]),
        pcons(None, Some(0)),
    ]);
    let c2 = bare(vec![cpol(&["p1", "p3"]), pmap(&[("p3", "p4")])]);
    let mut st = new_state(3, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    assert_eq!(st.counters().policy_mapping, 0);
    go(&mut st, c2, false).unwrap();
    // The depth 2 node p3 is deleted (not mapped), and p2 at depth 1, left without a child, goes with it.
    assert_eq!(
        shape(&st).unwrap(),
        vec![
            vec![row("any", &["any"], &[])],
            vec![row("p1", &["p1"], &["any"])],
            vec![row("p1", &["p1"], &["p1"])],
        ]
    );
    // At policy_mapping 1 (certificate 1 inhibits mapping after one more certificate) the mapping still applies.
    let c1 = bare(vec![cpol(&["p1"]), pcons(None, Some(1))]);
    let c2 = bare(vec![cpol(&["p1"]), pmap(&[("p1", "p2")])]);
    let c3 = bare(vec![cpol(&["p2"])]);
    let mut st = new_state(3, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    assert_eq!(st.counters().policy_mapping, 1);
    go(&mut st, c2, false).unwrap();
    go(&mut st, c3, false).unwrap();
    assert!(!st.graph_is_null());
    // The node whose deletion empties the depth nulls the graph.
    let mut inputs = PolicyInputs::new();
    inputs.initial_policy_mapping_inhibit = true;
    let mut st = new_state(2, &inputs);
    go(
        &mut st,
        bare(vec![cpol(&["p1"]), pmap(&[("p1", "p2")])]),
        false,
    )
    .unwrap();
    assert!(st.graph_is_null());
}

#[test]
fn counters_decrement_for_non_self_issued_certificates() {
    // 6.1.4 (h): each counter is decremented unless it is already 0, and only for a non-self-issued certificate.
    let c = bare(vec![]);
    let mut st = new_state(4, &PolicyInputs::new());
    go(&mut st, c, false).unwrap();
    assert_eq!(st.counters(), counters(4, 4, 4));
    go(&mut st, c, true).unwrap();
    assert_eq!(st.counters(), counters(4, 4, 4), "self-issued: unchanged");
    go(&mut st, c, false).unwrap();
    assert_eq!(st.counters(), counters(3, 3, 3));
    // Not below zero.
    let mut inputs = PolicyInputs::new();
    inputs.initial_policy_mapping_inhibit = true;
    inputs.initial_any_policy_inhibit = true;
    let mut st = new_state(3, &inputs);
    go(&mut st, c, false).unwrap();
    assert_eq!(st.counters(), counters(3, 0, 0));
}

#[test]
fn policy_constraints_lower_the_counters() {
    // 6.1.4 (i): requireExplicitPolicy and inhibitPolicyMapping replace the counters only when lower.
    let mut st = new_state(4, &PolicyInputs::new());
    go(&mut st, bare(vec![pcons(Some(1), Some(2))]), false).unwrap();
    assert_eq!(st.counters(), counters(1, 2, 4));
    go(&mut st, bare(vec![pcons(Some(3), Some(3))]), false).unwrap();
    assert_eq!(st.counters(), counters(0, 1, 3), "never raised");
    // A value above the counter does not raise it.
    let mut st = new_state(4, &PolicyInputs::new());
    go(&mut st, bare(vec![pcons(Some(9), Some(9))]), false).unwrap();
    assert_eq!(st.counters(), counters(4, 4, 4));
    // Each field on its own, and for a self-issued certificate (no decrement, but the constraint applies).
    let mut st = new_state(4, &PolicyInputs::new());
    go(&mut st, bare(vec![pcons(Some(2), None)]), true).unwrap();
    assert_eq!(st.counters(), counters(2, 5, 5));
    let mut st = new_state(4, &PolicyInputs::new());
    go(&mut st, bare(vec![pcons(None, Some(2))]), true).unwrap();
    assert_eq!(st.counters(), counters(5, 2, 5));
}

#[test]
fn inhibit_any_policy_lowers_the_counter() {
    // 6.1.4 (j).
    let mut st = new_state(4, &PolicyInputs::new());
    go(&mut st, bare(vec![inhany(2)]), false).unwrap();
    assert_eq!(st.counters(), counters(4, 4, 2));
    go(&mut st, bare(vec![inhany(9)]), false).unwrap();
    assert_eq!(st.counters(), counters(3, 3, 1), "9 does not raise it");
    let mut st = new_state(4, &PolicyInputs::new());
    go(&mut st, bare(vec![inhany(0)]), true).unwrap();
    assert_eq!(st.counters(), counters(5, 5, 0));
}

#[test]
fn wrap_up_adjusts_explicit_policy() {
    // 6.1.5 (a): explicit_policy is decremented (after one certificate it is 1, so the target takes it to 0).
    let c1 = bare(vec![cpol(&["p1"]), pcons(Some(1), None)]);
    let c2 = bare(vec![cpol(&["p1"])]);
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, c1, false).unwrap();
    go(&mut st, c2, false).unwrap();
    assert_eq!(st.counters().explicit_policy, 1);
    assert!(st.finish().unwrap().explicit_policy_indicator);
    // Not decremented when 0 already (initial-explicit-policy), and the indicator says so.
    let mut inputs = PolicyInputs::new();
    inputs.initial_explicit_policy = true;
    let mut st = new_state(1, &inputs);
    go(&mut st, c2, false).unwrap();
    assert!(st.finish().unwrap().explicit_policy_indicator);
    // 6.1.5 (b): a requireExplicitPolicy of 0 in the target sets it to 0 ...
    let target = bare(vec![cpol(&["p1"]), pcons(Some(0), None)]);
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, bare(vec![cpol(&["p1"])]), false).unwrap();
    go(&mut st, target, false).unwrap();
    assert!(st.finish().unwrap().explicit_policy_indicator);
    // ... and a requireExplicitPolicy of 1 does not.
    let target = bare(vec![cpol(&["p1"]), pcons(Some(1), None)]);
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, bare(vec![cpol(&["p1"])]), false).unwrap();
    go(&mut st, target, false).unwrap();
    assert!(!st.finish().unwrap().explicit_policy_indicator);
    // The path has n certificates and no more.
    let mut st = new_state(1, &PolicyInputs::new());
    go(&mut st, c2, false).unwrap();
    assert_eq!(
        failure(go(&mut st, c2, false)),
        (Step::Policy, Reason::PolicyStepOrder)
    );
    // The wrap-up applies only after the target has been processed.
    let st = new_state(2, &PolicyInputs::new());
    let f = st.finish().unwrap_err();
    assert_eq!((f.step, f.reason), (Step::Policy, Reason::PolicyStepOrder));
}

#[test]
fn authority_constrained_set_is_computed_from_the_graph() {
    // RFC 9618 5.5 (g) (1) to (4).
    let finish2 = |c1: &'static [u8], c2: &'static [u8]| {
        let mut st = new_state(2, &PolicyInputs::new());
        go(&mut st, c1, false).unwrap();
        go(&mut st, c2, false).unwrap();
        st.finish().unwrap().authority_constrained
    };
    // Nodes whose sole parent is anyPolicy, at any depth: p1 and p2 at depth 1 (their children are not added).
    let (c1, c2) = (
        bare(vec![cpol(&["p1", "p2"])]),
        bare(vec![cpol(&["p1", "p2", "p3"])]),
    );
    assert_eq!(labels(&finish2(c1, c2)), ["p1", "p2"]);
    // A node reached through a mapping has a non-any parent and is not in the set; its parent is.
    let (c1, c2) = (
        bare(vec![cpol(&["p1"]), pmap(&[("p1", "p2")])]),
        bare(vec![cpol(&["p2"])]),
    );
    assert_eq!(labels(&finish2(c1, c2)), ["p1"]);
    // (3) the anyPolicy node of depth n joins the set.
    let (c1, c2) = (bare(vec![cpol(&["any"])]), bare(vec![cpol(&["any"])]));
    assert_eq!(labels(&finish2(c1, c2)), ["any"]);
    // A policy asserted only by the target under an anyPolicy chain: sole any parent at depth n.
    let (c1, c2) = (bare(vec![cpol(&["any"])]), bare(vec![cpol(&["p5"])]));
    assert_eq!(labels(&finish2(c1, c2)), ["p5"]);
    // (1) a NULL graph gives the empty set.
    let (c1, c2) = (bare(vec![]), bare(vec![cpol(&["p5"])]));
    assert_eq!(finish2(c1, c2), []);
}

#[test]
fn user_constrained_set_intersects_the_user_initial_set() {
    // RFC 9618 5.5 (g) (5), (6).
    let p = |l: &str| polcerts::arcs_of(l);
    let (p1, p2, p9) = (p("p1"), p("p2"), p("p9"));
    let set: [&[u64]; 2] = [&p2, &p9];
    let run = |c1: &'static [u8], c2: &'static [u8], user: UserPolicySet<'_>, collect: bool| {
        let mut inputs = PolicyInputs::new();
        inputs.user_initial_policy_set = user;
        inputs.collect_qualifiers = collect;
        let mut st = new_state(2, &inputs);
        go(&mut st, c1, false).unwrap();
        go(&mut st, c2, false).unwrap();
        st.finish().unwrap()
    };
    let (c1, c2) = (
        bare(vec![cpol(&["p1", "p2"])]),
        bare(vec![cpol(&["p1", "p2"])]),
    );
    // any-policy: the user set is the authority set.
    let out = run(c1, c2, UserPolicySet::Any, false);
    assert_eq!(labels(&out.user_constrained), ["p1", "p2"]);
    assert_eq!(out.user_constrained, out.authority_constrained);
    // A set: elements not in it are removed, user policies the authority lacks are NOT added (no anyPolicy).
    let out = run(c1, c2, UserPolicySet::Set(&set), false);
    assert_eq!(labels(&out.user_constrained), ["p2"]);
    assert_eq!(labels(&out.authority_constrained), ["p1", "p2"]);
    // With anyPolicy in the authority set (depth n), each user policy gets AP-Q.
    let c1 = bare(vec![cpol_infos(&[pinfo("any", &[cps("ap-q")])], false)]);
    let c2 = bare(vec![cpol_infos(&[pinfo("any", &[cps("ap-q")])], false)]);
    let out = run(c1, c2, UserPolicySet::Set(&set), true);
    assert_eq!(labels(&out.authority_constrained), ["any"]);
    assert_eq!(labels(&out.user_constrained), ["p2", "p9"]);
    assert!(out.user_constrained.iter().all(|e| e.qualifiers.len() == 1));
    // The anyPolicy entry itself is not in the user set.
    assert!(
        out.user_constrained
            .iter()
            .all(|e| !e.policy.is_any_policy())
    );
    // The empty set accepts nothing.
    let out = run(c1, c2, UserPolicySet::Set(&[]), false);
    assert_eq!(out.user_constrained, []);
    let single: [&[u64]; 1] = [&p1];
    let out = run(c1, c2, UserPolicySet::Set(&single), false);
    assert_eq!(labels(&out.user_constrained), ["p1"]);
    // anyPolicy in the user set, or something that is no identifier, is an input error.
    for bad in [&[2u64, 5, 29, 32, 0][..], &[7][..]] {
        let list = [bad];
        let mut inputs = PolicyInputs::new();
        inputs.user_initial_policy_set = UserPolicySet::Set(&list);
        let Err(f) = PolicyState::new(1, &inputs, Policy::STRICT) else {
            panic!("accepted {bad:?}")
        };
        assert_eq!(
            (f.step, f.reason),
            (Step::Inputs, Reason::InvalidPolicyInput)
        );
    }
}

#[test]
fn outcome_needs_explicit_policy_or_a_non_empty_set() {
    // RFC 9618 5.5 last paragraph: explicit_policy above zero, or a non-empty user_constrained_policy_set.
    let p9 = polcerts::arcs_of("p9");
    let nothing: [&[u64]; 1] = [&p9];
    let c1 = bare(vec![cpol(&["p1"])]);
    let c2 = bare(vec![cpol(&["p1"])]);
    let drive = |user: UserPolicySet<'_>, explicit: bool| {
        let mut inputs = PolicyInputs::new();
        inputs.user_initial_policy_set = user;
        inputs.initial_explicit_policy = explicit;
        let mut st = new_state(2, &inputs);
        go(&mut st, c1, false).unwrap();
        go(&mut st, c2, false).unwrap();
        st.finish()
    };
    // Empty user set, explicit_policy above zero: success with an empty set.
    let out = drive(UserPolicySet::Set(&nothing), false).unwrap();
    assert!(out.user_constrained.is_empty() && !out.explicit_policy_indicator);
    // Empty user set, explicit_policy zero: failure.
    let f = drive(UserPolicySet::Set(&nothing), true).unwrap_err();
    assert_eq!((f.step, f.reason), (Step::Policy, Reason::PolicyRequired));
    // Non-empty set, explicit_policy zero: success.
    let out = drive(UserPolicySet::Any, true).unwrap();
    assert!(out.explicit_policy_indicator);
    assert_eq!(labels(&out.user_constrained), ["p1"]);
}

#[test]
fn qualifiers_are_collected_only_on_request() {
    // RFC 9618 5.2 (2), 5.5 (g) (4) (ii): the node's, its ancestors' and its descendants' qualifiers, each once.
    let c1 = bare(vec![cpol_infos(
        &[pinfo("p1", &[cps("a"), unotice("n")])],
        false,
    )]);
    let c2 = bare(vec![cpol_infos(
        &[pinfo("p1", &[cps("b"), cps("a")])],
        false,
    )]);
    let finish = |collect: bool| {
        let mut inputs = PolicyInputs::new();
        inputs.collect_qualifiers = collect;
        let mut st = new_state(2, &inputs);
        go(&mut st, c1, false).unwrap();
        go(&mut st, c2, false).unwrap();
        st.finish().unwrap()
    };
    let off = finish(false);
    assert_eq!(labels(&off.authority_constrained), ["p1"]);
    assert_eq!(off.authority_constrained[0].qualifiers, []);
    assert_eq!(off.user_constrained[0].qualifiers, []);
    // An ancestor's qualifiers count too: p5 under the anyPolicy chain inherits the qualifier of anyPolicy at depth 1.
    let c1 = bare(vec![cpol_infos(&[pinfo("any", &[cps("up")])], false)]);
    let c2 = bare(vec![cpol_infos(&[pinfo("p5", &[cps("own")])], false)]);
    let mut inputs = PolicyInputs::new();
    inputs.collect_qualifiers = true;
    let mut st = new_state(2, &inputs);
    go(&mut st, c1, false).unwrap();
    go(&mut st, c2, false).unwrap();
    let out = st.finish().unwrap();
    assert_eq!(labels(&out.authority_constrained), ["p5"]);
    assert_eq!(out.authority_constrained[0].qualifiers.len(), 2);
    let on = finish(true);
    // p1 at depth 1 (cps a, unotice) and its descendant p1 at depth 2 (cps b, cps a again): three distinct.
    assert_eq!(on.authority_constrained[0].qualifiers.len(), 3);
    assert_eq!(on.user_constrained[0].qualifiers.len(), 3);
}

#[test]
fn duplicate_policy_in_one_extension_fails() {
    // RFC 5280 4.2.1.4 paragraph 1; checked even when the graph is NULL.
    let c = bare(vec![cpol(&["p1", "p2", "p1"])]);
    let mut st = new_state(2, &PolicyInputs::new());
    assert_eq!(
        failure(go(&mut st, c, false)),
        (Step::Policy, Reason::DuplicatePolicy)
    );
    let mut st = new_state(2, &PolicyInputs::new());
    go(&mut st, bare(vec![]), false).unwrap();
    assert_eq!(
        failure(go(&mut st, c, false)),
        (Step::Policy, Reason::DuplicatePolicy)
    );
}

/// A CPS qualifier whose value is not an `IA5String`.
fn bad_cps() -> Vec<u8> {
    common::seq(&[&common::oid(polcerts::QT_CPS), &common::integer(1)])
}

#[test]
fn critical_policies_must_be_interpretable() {
    // RFC 5280 4.2.1.4 paragraph 3: a critical extension is interpreted, qualifiers included, or rejected.
    let known = bare(vec![cpol_infos(
        &[pinfo("p1", &[cps("a"), unotice("n")])],
        true,
    )]);
    let mut st = new_state(1, &PolicyInputs::new());
    go(&mut st, known, false).unwrap();
    for q in [unknown_qualifier(), bad_cps()] {
        let c = bare(vec![cpol_infos(
            &[pinfo("p1", std::slice::from_ref(&q))],
            true,
        )]);
        let mut st = new_state(1, &PolicyInputs::new());
        assert_eq!(
            failure(go(&mut st, c, false)),
            (Step::Extensions, Reason::UnrecognisedCriticalExtension)
        );
        // Non-critical: the qualifier is not interpreted, so it does not matter.
        let c = bare(vec![cpol_infos(&[pinfo("p1", &[q])], false)]);
        let mut st = new_state(1, &PolicyInputs::new());
        go(&mut st, c, false).unwrap();
    }
}

// ---- through `validate` ----

struct Chain {
    anchor: Vec<u8>,
    certs: Vec<Vec<u8>>,
}

fn chain(exts: Vec<Vec<Vec<u8>>>) -> Chain {
    let n = exts.len();
    Chain {
        anchor: path_anchor(),
        certs: exts
            .into_iter()
            .enumerate()
            .map(|(i, e)| path_cert(i, n, e))
            .collect(),
    }
}

type Outcome = Result<(Vec<String>, Vec<String>, bool), (Step, usize, Reason)>;

fn check(c: &Chain, inputs: &Inputs<'_>) -> Outcome {
    let anchor = anchor_of(&c.anchor);
    let path: Vec<&[u8]> = c.certs.iter().map(Vec::as_slice).collect();
    validate(&path, &anchor, inputs, &AcceptAll, &AssumeNotRevoked)
        .map(|o| {
            (
                labels(&o.policy.authority_constrained),
                labels(&o.policy.user_constrained),
                o.policy.explicit_policy_indicator,
            )
        })
        .map_err(|e| (e.step, e.index, e.reason))
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn validate_runs_the_policy_steps() {
    let inputs = Inputs::new(common::T2027);
    let good = chain(vec![
        vec![cpol(&["p1", "p2"]), pmap(&[("p1", "p5")])],
        vec![cpol(&["p5", "p2"])],
    ]);
    assert_eq!(
        check(&good, &inputs),
        Ok((strs(&["p1", "p2"]), strs(&["p1", "p2"]), false))
    );
    // Step (f) at the failing certificate's position: the second has no policy and explicit policy is required.
    let c = chain(vec![vec![cpol(&["p1"])], vec![]]);
    let mut explicit = Inputs::new(common::T2027);
    explicit.policy.initial_explicit_policy = true;
    assert_eq!(
        check(&c, &explicit),
        Err((Step::Policy, 1, Reason::PolicyRequired))
    );
    // 6.1.4 (a) at the intermediate.
    let c = chain(vec![
        vec![cpol(&["p1"]), pmap(&[("p1", "any")])],
        vec![cpol(&["p1"])],
    ]);
    assert_eq!(
        check(&c, &inputs),
        Err((Step::Policy, 0, Reason::PolicyMappingAnyPolicy))
    );
    // The outcome paragraph is reported at the target.
    let c = chain(vec![vec![cpol(&["p1"])], vec![cpol(&["p1"])]]);
    let p9 = polcerts::arcs_of("p9");
    let list: [&[u64]; 1] = [&p9];
    let mut strict = Inputs::new(common::T2027);
    strict.policy.initial_explicit_policy = true;
    strict.policy.user_initial_policy_set = UserPolicySet::Set(&list);
    assert_eq!(
        check(&c, &strict),
        Err((Step::Policy, 1, Reason::PolicyRequired))
    );
    // An input error is reported before any certificate is read.
    let any_list: [&[u64]; 1] = [ANY];
    let mut bad = Inputs::new(common::T2027);
    bad.policy.user_initial_policy_set = UserPolicySet::Set(&any_list);
    assert_eq!(
        check(&c, &bad),
        Err((Step::Inputs, 0, Reason::InvalidPolicyInput))
    );
    // A policy graph over the limit fails closed with its own reason.
    let mut tiny = Inputs::new(common::T2027);
    tiny.policy.limits = PolicyLimits {
        max_nodes: 1,
        ..PolicyLimits::DEFAULT
    };
    let c = chain(vec![vec![cpol(&["p1", "p2"])], vec![cpol(&["p1", "p2"])]]);
    assert_eq!(
        check(&c, &tiny),
        Err((Step::Policy, 0, Reason::PolicyGraphTooLarge))
    );
}

// ---- NIST PKITS 1.0.1, sections 4.8 to 4.12 ----

#[allow(clippy::struct_excessive_bools)] // the three PKITS indicators and the expected result
struct PolicyCase {
    id: String,
    valid: bool,
    stems: Vec<String>,
    explicit: bool,
    mapping_inhibit: bool,
    inhibit_any: bool,
    policies: Option<Vec<Vec<u64>>>,
}

fn pkits_policy_cases() -> Vec<PolicyCase> {
    let tsv = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/pkits_policy_cases.tsv"
    );
    std::fs::read_to_string(tsv)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let flags: Vec<&str> = f[3].split(',').collect();
            PolicyCase {
                id: f[0].to_owned(),
                valid: f[1] == "V",
                stems: f[2].split(',').map(str::to_owned).collect(),
                explicit: flags.contains(&"explicit"),
                mapping_inhibit: flags.contains(&"mapping_inhibit"),
                inhibit_any: flags.contains(&"inhibit_any"),
                policies: (f[4] != "-").then(|| {
                    f[4].split(',')
                        .map(|o| o.split('.').map(|a| a.parse().unwrap()).collect())
                        .collect()
                }),
            }
        })
        .collect()
}

#[test]
fn pkits_policy_sections_4_8_to_4_12() {
    let Some(dir) = pkits::corpus() else { return };
    let read = |stem: &str| {
        let p = dir.join("certs").join(format!("{stem}.crt"));
        std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    };
    let root = read("TrustAnchorRootCertificate");
    let mut wrong: Vec<String> = Vec::new();
    let cases = pkits_policy_cases();
    for c in &cases {
        let certs: Vec<Vec<u8>> = c.stems.iter().map(|s| read(s)).collect();
        let path: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
        let view = CertView::read(&root, &Policy::STRICT).unwrap();
        let anchor = certpath::TrustAnchor::from_certificate(&view);
        let user: Option<Vec<&[u64]>> = c
            .policies
            .as_ref()
            .map(|p| p.iter().map(Vec::as_slice).collect());
        let mut inputs = Inputs::new(pkits::PKITS_TIME);
        inputs.policy.initial_explicit_policy = c.explicit;
        inputs.policy.initial_policy_mapping_inhibit = c.mapping_inhibit;
        inputs.policy.initial_any_policy_inhibit = c.inhibit_any;
        if let Some(u) = &user {
            inputs.policy.user_initial_policy_set = UserPolicySet::Set(u);
        }
        let got = validate(&path, &anchor, &inputs, &AcceptAll, &AssumeNotRevoked);
        if got.is_ok() != c.valid {
            wrong.push(format!(
                "{} expected {} got {:?}",
                c.id,
                if c.valid { "valid" } else { "invalid" },
                got.map(|_| ())
            ));
        }
    }
    assert!(cases.len() >= 80, "{} cases", cases.len());
    assert!(
        wrong.is_empty(),
        "{} unexpected:
{}",
        wrong.len(),
        wrong.join(
            "
"
        )
    );
}

// ---- OpenSSL as an oracle, outputs captured once (docs/notes/oracles.md) ----

const OPENSSL_POLICY: &str = include_str!("data/chains/oracle-policy.txt");

const OPENSSL_POLICY_ANY: &str = include_str!("data/chains/oracle-policy-any.txt");

/// The RFC 9618 5.5 answer for the user-initial-policy-set any-policy when an explicit policy is required: the path
/// is valid when the authority-constrained set is not empty. `openssl verify` does not give that answer when
/// `-policy` is left out (its absent user set is the empty set, not any-policy, `docs/notes/oracles.md`), but gives
/// it row by row once `-policy 2.5.29.32.0` names anyPolicy (`oracle-policy-any.txt`,
/// `openssl_names_any_policy_as_the_rfc_any_policy_set`). PKITS 4.8.1 test 1 is the document's own case.
fn explicit_with_any_user_set(chain: &str, inhibit_any: bool, inhibit_map: bool) -> bool {
    match chain {
        "same" | "requirea" => true,
        "map" => !inhibit_map,
        "any" => !inhibit_any,
        _ => false,
    }
}

/// One oracle row run through certpath: the chain of `name`, the options of an `openssl verify` line, and the
/// user-initial-policy-set `user` in place of what the options say.
fn run_policy_row(name: &str, opts: &str, user: UserPolicySet<'_>) -> bool {
    let root = fixture("pol-root");
    let anchor = anchor_of(&root);
    let stems: Vec<String> = if name.starts_with("inh") {
        vec![
            format!("pol-{name}-ca1"),
            format!("pol-{name}-ca2"),
            format!("pol-{name}-leaf"),
        ]
    } else {
        vec![format!("pol-{name}-ca"), format!("pol-{name}-leaf")]
    };
    let certs: Vec<Vec<u8>> = stems.iter().map(|s| fixture(s)).collect();
    let path: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let table = table_for(&root, &path);
    let tokens: Vec<&str> = opts.split(' ').collect();
    let mut inputs = Inputs::new(common::T2027);
    inputs.policy.initial_explicit_policy = tokens.contains(&"-explicit_policy");
    inputs.policy.initial_any_policy_inhibit = tokens.contains(&"-inhibit_any");
    inputs.policy.initial_policy_mapping_inhibit = tokens.contains(&"-inhibit_map");
    inputs.policy.user_initial_policy_set = user;
    validate(&path, &anchor, &inputs, &table, &AssumeNotRevoked).is_ok()
}

#[test]
fn openssl_policy_chains_agree_with_the_oracle() {
    let (mut compared, mut own, mut empty_set) = (0, 0, 0);
    for line in OPENSSL_POLICY.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let (name, opts, result) = (f[0], f[1], f[2]);
        let oracle_ok = !result.contains("error");
        let tokens: Vec<&str> = opts.split(' ').collect();
        let policy_arcs: Option<Vec<u64>> = tokens.iter().position(|t| *t == "-policy").map(|k| {
            tokens[k + 1]
                .split('.')
                .map(|a| a.parse().unwrap())
                .collect()
        });
        let list: Vec<&[u64]> = policy_arcs.iter().map(Vec::as_slice).collect();
        let user = if policy_arcs.is_some() {
            UserPolicySet::Set(&list)
        } else {
            UserPolicySet::Any
        };
        let got = run_policy_row(name, opts, user);
        // The intermediates of `require` and `requirea` demand an explicit policy themselves.
        let explicit = tokens.contains(&"-explicit_policy") || name.starts_with("require");
        if explicit && policy_arcs.is_none() {
            // `openssl verify` with no `-policy` answers as for an empty user-initial-policy-set: certpath's
            // `Set(&[])` gives the same answer on every one of these rows (the cause, oracles.md) ...
            let none: &[&[u64]] = &[];
            assert_eq!(
                run_policy_row(name, opts, UserPolicySet::Set(none)),
                oracle_ok,
                "{line}: empty set"
            );
            empty_set += 1;
            // ... and the RFC 9618 5.5 answer for any-policy is the one certpath gives for `Any`.
            let want = explicit_with_any_user_set(
                name,
                tokens.contains(&"-inhibit_any"),
                tokens.contains(&"-inhibit_map"),
            );
            assert_eq!(got, want, "{line}");
            own += 1;
        } else {
            assert_eq!(got, oracle_ok, "{line}");
            compared += 1;
        }
    }
    assert!(
        compared >= 20 && own >= 20 && empty_set == own,
        "{compared} {own} {empty_set}"
    );
}

/// With the user-initial-policy-set given to `openssl verify` as anyPolicy, OpenSSL's answer is the RFC 9618 5.5
/// answer certpath gives for `UserPolicySet::Any`, on every row including those with an explicit policy required.
#[test]
fn openssl_names_any_policy_as_the_rfc_any_policy_set() {
    let mut rows = 0;
    let mut rejected = 0;
    for line in OPENSSL_POLICY_ANY.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let (name, opts, result) = (f[0], f[1], f[2]);
        assert!(opts.contains("-policy 2.5.29.32.0"), "{line}");
        let oracle_ok = !result.contains("error");
        let got = run_policy_row(name, opts, UserPolicySet::Any);
        assert_eq!(got, oracle_ok, "{line}");
        rows += 1;
        rejected += usize::from(!oracle_ok);
    }
    assert!(rows >= 24 && rejected >= 8, "{rows} {rejected}");
}
