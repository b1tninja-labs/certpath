//! Hostile input: truncated and corrupted certificates in a path fail closed.
mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use certpath::{AssumeNotRevoked, Inputs, validate};
use common::{T2027, anchor_of, fixture, table_for};

/// Every single-octet corruption (four different XOR masks), every truncation and one trailing octet of each
/// certificate of a built path: the result is a typed error, never a panic and never an acceptance. The verifier
/// is a table of the original signatures, so an acceptance could only come from a corruption the checks missed.
fn sweep(root_name: &str, names: &[&str]) -> usize {
    let root = fixture(root_name);
    let certs: Vec<Vec<u8>> = names.iter().map(|n| fixture(n)).collect();
    let anchor = anchor_of(&root);
    let originals: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let table = table_for(&root, &originals);
    let inputs = Inputs::new(T2027);
    let go = |path: &[&[u8]]| {
        catch_unwind(AssertUnwindSafe(|| {
            validate(path, &anchor, &inputs, &table, &AssumeNotRevoked).is_ok()
        }))
    };
    assert!(
        go(&originals).is_ok_and(|v| v),
        "the unmodified path validates"
    );
    let mut cases = 0;
    for which in 0..certs.len() {
        let original = &certs[which];
        let mut run = |mutated: &[u8], what: &str| {
            let mut path = originals.clone();
            path[which] = mutated;
            cases += 1;
            let result = go(&path);
            assert!(
                result.is_ok(),
                "{root_name}: certificate {which} panicked after {what}"
            );
            assert!(
                result.is_ok_and(|accepted| !accepted),
                "{root_name}: certificate {which} accepted after {what}"
            );
        };
        for p in 0..original.len() {
            for mask in [0x01u8, 0x80, 0xff, 0x55] {
                let mut m = original.clone();
                m[p] ^= mask;
                run(&m, &format!("xor {mask:#04x} at {p}"));
            }
        }
        for len in 0..original.len() {
            run(&original[..len], &format!("truncation to {len}"));
        }
        let mut longer = original.clone();
        longer.push(0);
        run(&longer, "a trailing octet");
    }
    cases
}

#[test]
fn built_path_mutations_fail_closed() {
    let ec = sweep("root", &["int-ca", "leaf"]);
    let rsa = sweep("rroot", &["rleaf"]);
    // About 1 100 octets of EC certificates and 840 of RSA, four masks each, plus the truncations.
    assert!(ec > 4000 && rsa > 3000, "{ec} {rsa}");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: mutation sweep fails closed"]
fn mutation_sweep_fails_closed() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: policy graph size is polynomial"]
fn policy_graph_size_is_polynomial() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: name constraint work is bounded"]
fn name_constraint_work_is_bounded() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: hostile names never panic or match"]
fn hostile_names_never_panic_or_match() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}
