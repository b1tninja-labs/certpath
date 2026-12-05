//! The inputs of RFC 5280 6.1.1 that are built: the path, and the time.
mod common;
#[path = "support/polcerts.rs"]
mod polcerts;

use certpath::policy::{PolicyLimits, UserPolicySet};
use certpath::{AssumeNotRevoked, Inputs, Reason, Step, validate};
use common::{AcceptAll, T2027, anchor_of, fixture, run, table_for};

#[test]
fn path_is_ordered_unique_and_bounded() {
    let root = fixture("root");
    let (int, leaf) = (fixture("int-ca"), fixture("leaf"));
    let anchor = anchor_of(&root);
    let ok = run(
        &[&int, &leaf],
        &anchor,
        T2027,
        &table_for(&root, &[&int, &leaf]),
    )
    .unwrap();
    assert_eq!(ok.path_len, 2);
    // n at least 1.
    let e = run(&[], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Inputs, 0, Reason::EmptyPath)
    );
    // The order is anchor-side first: the reverse chains to nothing and is refused at the first certificate.
    let e = run(&[&leaf, &int], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::IssuerName, 0, Reason::IssuerMismatch)
    );
    // The same certificate never twice.
    let e = run(&[&int, &int, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Inputs, 1, Reason::DuplicateCertificate)
    );
    // An explicit upper bound on n, checked before any certificate is read.
    let mut inputs = Inputs::new(T2027);
    inputs.max_path_len = 1;
    let e = validate(
        &[&int, &leaf],
        &anchor,
        &inputs,
        &AcceptAll,
        &AssumeNotRevoked,
    )
    .unwrap_err();
    assert_eq!((e.step, e.reason), (Step::Inputs, Reason::PathTooLong));
    inputs.max_path_len = 2;
    assert!(
        validate(
            &[&int, &leaf],
            &anchor,
            &inputs,
            &table_for(&root, &[&int, &leaf]),
            &AssumeNotRevoked
        )
        .is_ok()
    );
    // initial-explicit-policy is processed (M7): a path whose certificates carry no policy fails at the first one.
    let mut inputs = Inputs::new(T2027);
    inputs.policy.initial_explicit_policy = true;
    let e = validate(
        &[&int, &leaf],
        &anchor,
        &inputs,
        &AcceptAll,
        &AssumeNotRevoked,
    )
    .unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Policy, 0, Reason::PolicyRequired)
    );
}

/// Fails when a source file under `dir` names a time source.
fn scan_for_clock(dir: &std::path::Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            scan_for_clock(&path);
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for word in ["SystemTime", "Instant", "UNIX_EPOCH", "::now("] {
            assert!(!text.contains(word), "src names {word}");
        }
    }
}

#[test]
fn time_is_an_input_and_no_clock_is_read() {
    let root = fixture("root");
    let (int, leaf) = (fixture("int-ca"), fixture("leaf"));
    let anchor = anchor_of(&root);
    let table = table_for(&root, &[&int, &leaf]);
    // The same path at three times: before, inside, after the 2026 to 2036 validity. Only the input decides.
    let before = 1_700_000_000; // 2023-11
    let after = 2_100_000_000; // 2036-07
    assert!(run(&[&int, &leaf], &anchor, T2027, &table).is_ok());
    let e = run(&[&int, &leaf], &anchor, before, &table).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Validity, 0, Reason::NotYetValid)
    );
    let e = run(&[&int, &leaf], &anchor, after, &table).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Validity, 0, Reason::Expired)
    );
    // No clock: the library names no time source. (`no_std` already rules `std::time` out; this also rules out a
    // platform crate's clock by name.)
    scan_for_clock(std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src"
    )));
}

#[test]
fn initial_policy_inputs() {
    // RFC 5280 6.1.1 (c), (e), (f), (g): the defaults, and each input changes the outcome of a built path.
    let d = Inputs::new(T2027).policy;
    assert_eq!(d.user_initial_policy_set, UserPolicySet::Any);
    assert!(!d.initial_explicit_policy && !d.initial_policy_mapping_inhibit);
    assert!(!d.initial_any_policy_inhibit && !d.collect_qualifiers);
    assert_eq!(d.limits, PolicyLimits::DEFAULT);
    let anchor_der = polcerts::path_anchor();
    let anchor = anchor_of(&anchor_der);
    let run = |exts: [Vec<Vec<u8>>; 2], inputs: &Inputs<'_>| {
        let certs: Vec<Vec<u8>> = exts
            .into_iter()
            .enumerate()
            .map(|(i, e)| polcerts::path_cert(i, 2, e))
            .collect();
        let path: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
        validate(&path, &anchor, inputs, &AcceptAll, &AssumeNotRevoked)
            .map(|o| o.policy.user_constrained.len())
            .map_err(|e| (e.step, e.index, e.reason))
    };
    let mapped = || {
        [
            vec![polcerts::cpol(&["p1"]), polcerts::pmap(&[("p1", "p2")])],
            vec![polcerts::cpol(&["p2"])],
        ]
    };
    let with_any = || {
        [
            vec![polcerts::cpol(&["any"])],
            vec![polcerts::cpol(&["p1"])],
        ]
    };
    let plain = Inputs::new(T2027);
    assert_eq!(run(mapped(), &plain), Ok(1));
    assert_eq!(run(with_any(), &plain), Ok(1));
    // (c) user-initial-policy-set: a set that does not meet the authority set leaves nothing.
    let p9 = polcerts::arcs_of("p9");
    let list: [&[u64]; 1] = [&p9];
    let mut user = Inputs::new(T2027);
    user.policy.user_initial_policy_set = UserPolicySet::Set(&list);
    assert_eq!(run(mapped(), &user), Ok(0));
    // (f) initial-explicit-policy turns that into a failure at the target.
    user.policy.initial_explicit_policy = true;
    assert_eq!(
        run(mapped(), &user),
        Err((Step::Policy, 1, Reason::PolicyRequired))
    );
    // (e) initial-policy-mapping-inhibit: the mapping is not applied, so the graph is NULL, which an explicit policy
    // then refuses at the next certificate (6.1.3 (f) runs before the mapping step of the certificate that maps).
    let mut inhibit_map = Inputs::new(T2027);
    inhibit_map.policy.initial_policy_mapping_inhibit = true;
    assert_eq!(run(mapped(), &inhibit_map), Ok(0));
    inhibit_map.policy.initial_explicit_policy = true;
    assert_eq!(
        run(mapped(), &inhibit_map),
        Err((Step::Policy, 1, Reason::PolicyRequired))
    );
    // (g) initial-any-policy-inhibit: anyPolicy in the first certificate is ignored.
    let mut inhibit_any = Inputs::new(T2027);
    inhibit_any.policy.initial_any_policy_inhibit = true;
    assert_eq!(run(with_any(), &inhibit_any), Ok(0));
    inhibit_any.policy.initial_explicit_policy = true;
    assert_eq!(
        run(with_any(), &inhibit_any),
        Err((Step::Policy, 0, Reason::PolicyRequired))
    );
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: initial subtree inputs"]
fn initial_subtree_inputs() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: state variables are initialised from the inputs"]
fn state_variables_are_initialised_from_the_inputs() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}
