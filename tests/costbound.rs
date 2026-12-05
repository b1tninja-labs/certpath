//! The cost bound of name constraint processing: a counted budget, spent by every name tested against every subtree
//! and by every pair of subtrees compared while a constraint is folded in. Exhausting it refuses the path with
//! `Reason::NameConstraintLimit`; nothing runs away on thousands of names times hundreds of subtrees.
#![allow(clippy::too_many_lines)]
mod common;
#[path = "support/pathkit.rs"]
mod pathkit;

use certpath::name_constraints::{DEFAULT_WORK_LIMIT, NameConstraintState};
use certpath::{CertView, Inputs, PathState, Reason, Step};
use common::{CN, T2027, UTF8, anchor_of, attr, name, tlv};
use pathkit::{chain, check, dns, nc_dns, nc_value, san};
use x509kit::extvals::NameConstraints;
use x509kit::{Policy, oids};

fn hosts(prefix: &str, count: usize) -> Vec<String> {
    (0..count)
        .map(|i| format!("{prefix}{i}.example.com"))
        .collect()
}

fn leaf_with(names: &[Vec<u8>]) -> Vec<u8> {
    let mut b = common::Builder::new("Int", "Leaf", 3);
    if !names.is_empty() {
        b = b.with(san(names));
    }
    b.build()
}

fn folded<'a>(
    state: &mut NameConstraintState<'a>,
    extension_value: &'a [u8],
) -> Result<(), Reason> {
    let nc = NameConstraints::decode(extension_value, &Policy::STRICT).unwrap();
    state.apply_extension(&nc)
}

#[test]
fn the_budget_is_an_input_with_a_default() {
    assert_eq!(DEFAULT_WORK_LIMIT, 20_000_000);
    assert_eq!(Inputs::new(T2027).name_work_limit, DEFAULT_WORK_LIMIT);
    let c = chain(&[], &[], &[dns("a.example.com")]);
    let anchor = anchor_of(&c.root);
    let state = PathState::initialise(2, &anchor, &Inputs::new(T2027)).unwrap();
    assert_eq!(state.name_constraints.work_left(), DEFAULT_WORK_LIMIT);
    let mut small = Inputs::new(T2027);
    small.name_work_limit = 1234;
    let state = PathState::initialise(2, &anchor, &small).unwrap();
    assert_eq!(state.name_constraints.work_left(), 1234);
}

#[test]
fn work_is_counted_per_name_and_subtree() {
    // 10 permitted and 4 excluded subtrees; a leaf of 7 names and a subject DN of one RDN.
    let permitted = hosts("p", 10);
    let excluded = hosts("x", 4);
    let value = nc_value(
        &permitted.iter().map(|d| dns(d)).collect::<Vec<_>>(),
        &excluded.iter().map(|d| dns(d)).collect::<Vec<_>>(),
    );
    let mut state = NameConstraintState::new();
    folded(&mut state, &value).unwrap();
    // Folding the first constraint into an unrestricted state compares nothing.
    assert_eq!(state.work_left(), DEFAULT_WORK_LIMIT);
    let names: Vec<Vec<u8>> = (0..7).map(|i| dns(&format!("p{i}.example.com"))).collect();
    let leaf = leaf_with(&names);
    let view = CertView::read(&leaf, &Policy::STRICT).unwrap();
    state.check(&view).unwrap();
    // Permitted pass: 7 names x (1 + 10 subtrees). Excluded pass: 7 names x (1 + 4) and the subject DN once (1 + 0).
    let spent = DEFAULT_WORK_LIMIT - state.work_left();
    assert_eq!(spent, 7 * 11 + 7 * 5 + 1);
}

#[test]
fn an_unconstrained_state_spends_nothing() {
    let names: Vec<Vec<u8>> = (0..500)
        .map(|i| dns(&format!("h{i}.example.com")))
        .collect();
    let leaf = leaf_with(&names);
    let view = CertView::read(&leaf, &Policy::STRICT).unwrap();
    let state = NameConstraintState::new();
    state.check(&view).unwrap();
    assert_eq!(state.work_left(), DEFAULT_WORK_LIMIT);
}

#[test]
fn folding_is_charged_by_the_product_of_the_two_sets() {
    let first = nc_value(
        &hosts("a", 20).iter().map(|d| dns(d)).collect::<Vec<_>>(),
        &[],
    );
    let second = nc_value(
        &hosts("b", 30).iter().map(|d| dns(d)).collect::<Vec<_>>(),
        &[],
    );
    let mut state = NameConstraintState::new();
    state.set_work_limit(100_000);
    folded(&mut state, &first).unwrap();
    assert_eq!(state.work_left(), 100_000);
    folded(&mut state, &second).unwrap();
    // Intersecting 20 with 30 compares each pair in two directions at worst.
    assert_eq!(state.work_left(), 100_000 - 2 * 20 * 30);
    // The same fold with too little budget is refused, and what is left is nothing.
    let mut poor = NameConstraintState::new();
    poor.set_work_limit(1000);
    folded(&mut poor, &first).unwrap();
    assert_eq!(folded(&mut poor, &second), Err(Reason::NameConstraintLimit));
    assert_eq!(poor.work_left(), 0);
    // Exactly enough is enough.
    let mut exact = NameConstraintState::new();
    exact.set_work_limit(1200);
    folded(&mut exact, &first).unwrap();
    folded(&mut exact, &second).unwrap();
    assert_eq!(exact.work_left(), 0);
}

#[test]
fn a_spent_budget_stays_spent() {
    let value = nc_value(&[dns("example.com")], &[]);
    let mut state = NameConstraintState::new();
    folded(&mut state, &value).unwrap();
    state.set_work_limit(3);
    let leaf = leaf_with(&[dns("a.example.com"), dns("b.example.com")]);
    let view = CertView::read(&leaf, &Policy::STRICT).unwrap();
    // 2 names x (1 + 1) is 4 > 3.
    assert_eq!(state.check(&view), Err(Reason::NameConstraintLimit));
    assert_eq!(state.work_left(), 0);
    assert_eq!(state.check(&view), Err(Reason::NameConstraintLimit));
    // Zero is a budget too: nothing may be examined.
    state.set_work_limit(0);
    assert_eq!(state.check(&view), Err(Reason::NameConstraintLimit));
}

#[test]
fn a_long_subject_dn_is_charged_by_its_rdns() {
    // 50 permitted directoryName subtrees, none of them the subject; a subject of 200 RDNs.
    let bases: Vec<Vec<u8>> = (0..50)
        .map(|k| tlv(0xa4, &name(&[attr(common::ORG, UTF8, &format!("Org{k}"))])))
        .collect();
    let value = nc_value(&bases, &[]);
    let attrs: Vec<Vec<u8>> = (0..200)
        .map(|i| attr(CN, UTF8, &format!("part{i}")))
        .collect();
    let mut builder = common::Builder::new("Int", "Leaf", 3);
    builder.subject = name(&attrs);
    let leaf = builder.build();
    let view = CertView::read(&leaf, &Policy::STRICT).unwrap();
    let mut state = NameConstraintState::new();
    folded(&mut state, &value).unwrap();
    // The refusal is the set not holding the name (the subject is in none of the 50), once the budget allows it.
    assert_eq!(state.check(&view), Err(Reason::NameNotPermitted));
    let spent = DEFAULT_WORK_LIMIT - state.work_left();
    assert!(spent >= 200 * 50, "{spent}");
    // A budget below that is refused before a comparison.
    let mut poor = NameConstraintState::new();
    folded(&mut poor, &value).unwrap();
    poor.set_work_limit(200 * 50 - 1);
    assert_eq!(poor.check(&view), Err(Reason::NameConstraintLimit));
    let _ = (
        check,
        nc_dns,
        anchor_of,
        oids::SUBJECT_ALT_NAME,
        Step::Inputs,
    );
}
