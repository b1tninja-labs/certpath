//! The inputs of RFC 5280 6.1.1 that are built: the path, and the time.
mod common;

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
    // Policy processing is not built: asking for it is refused, never ignored.
    let mut inputs = Inputs::new(T2027);
    inputs.initial_explicit_policy = true;
    let e = validate(
        &[&int, &leaf],
        &anchor,
        &inputs,
        &AcceptAll,
        &AssumeNotRevoked,
    )
    .unwrap_err();
    assert_eq!(e.reason, Reason::PolicyProcessingNotBuilt);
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
    for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        for word in ["SystemTime", "Instant", "UNIX_EPOCH", "::now("] {
            assert!(!text.contains(word), "src names {word}");
        }
    }
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: initial policy inputs"]
fn initial_policy_inputs() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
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
