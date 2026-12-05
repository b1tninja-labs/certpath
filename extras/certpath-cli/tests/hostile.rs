//! Hostile input: truncations and bit flips of the fixture chains, CRLs and OCSP responses, run in process under
//! `catch_unwind` (a panic is a failure, and so is an exit code outside 0 to 3), and the real binary on files that are
//! not certificates at all. Whatever the input, the report holds no control character. Rows
//! `certpath-cli/hostile::*` in `ROADMAP.md`.

#![allow(clippy::too_many_lines, clippy::many_single_char_names)]

mod common;
use std::panic::{AssertUnwindSafe, catch_unwind};

use common::{Scratch, T_OCSP, T2027, data, run, run_bin};

fn checked(args: &[&str], what: &str) -> u8 {
    let r = catch_unwind(AssertUnwindSafe(|| run(args)));
    let o = r.unwrap_or_else(|_| panic!("panic on {what}"));
    assert!(o.code <= 3, "exit {} on {what}", o.code);
    for text in [&o.out, &o.err] {
        assert!(
            text.chars().all(|c| c == '\n' || !c.is_control()),
            "control character in the output on {what}: {text:?}"
        );
    }
    o.code
}

/// Truncate at every length and flip every byte three ways.
fn variants(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    for n in 0..bytes.len() {
        v.push((format!("truncated to {n}"), bytes[..n].to_vec()));
    }
    for i in 0..bytes.len() {
        for m in [0x01u8, 0x80, 0xff] {
            let mut b = bytes.to_vec();
            b[i] ^= m;
            v.push((format!("byte {i} xor {m:#x}"), b));
        }
    }
    v
}

#[test]
fn mutated_target_certificates_never_panic() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let int = s.certs("int.pem", &["chains/int-ca.der"]);
    let leaf = data("chains/leaf.der");
    let target = s.0.join("target").to_string_lossy().into_owned();
    let mut codes = [0usize; 4];
    for (what, bytes) in variants(&leaf) {
        std::fs::write(&target, &bytes).unwrap();
        let c = checked(
            &[
                "validate",
                "--anchor",
                &anchor,
                "--intermediate",
                &int,
                "--time",
                T2027,
                "--hostname",
                "leaf.example.com",
                &target,
            ],
            &what,
        );
        codes[usize::from(c)] += 1;
    }
    // The sweep reaches both outcomes: mutations that break the certificate and ones that happen to leave it valid
    // (a flipped bit in an unused byte of a BIT STRING, say) are not required, but invalid ones are.
    assert!(codes[1] + codes[2] > 1000, "{codes:?}");
}

#[test]
fn mutated_pem_text_never_panics() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let chain =
        std::fs::read(s.certs("chain.pem", &["chains/leaf.der", "chains/int-ca.der"])).unwrap();
    let target = s.0.join("chain-mut.pem").to_string_lossy().into_owned();
    for n in 0..chain.len() {
        std::fs::write(&target, &chain[..n]).unwrap();
        checked(
            &["validate", "--anchor", &anchor, "--time", T2027, &target],
            &format!("pem truncated to {n}"),
        );
    }
    for i in (0..chain.len()).step_by(3) {
        let mut b = chain.clone();
        b[i] ^= 0xff;
        std::fs::write(&target, &b).unwrap();
        checked(
            &["validate", "--anchor", &anchor, "--time", T2027, &target],
            &format!("pem byte {i}"),
        );
    }
}

#[test]
fn mutated_anchors_and_intermediates_never_panic() {
    let s = Scratch::new();
    let chain = s.certs("chain.pem", &["chains/leaf.der", "chains/int-ca.der"]);
    let root = data("chains/root.der");
    let int = data("chains/int-ca.der");
    let slot = s.0.join("mut.der").to_string_lossy().into_owned();
    let anchor_pem = s.certs("root.pem", &["chains/root.der"]);
    for (what, bytes) in variants(&root) {
        std::fs::write(&slot, &bytes).unwrap();
        checked(
            &["validate", "--anchor", &slot, "--time", T2027, &chain],
            &format!("anchor {what}"),
        );
    }
    let chain_leaf_only = s.certs("leaf.pem", &["chains/leaf.der"]);
    for (what, bytes) in variants(&int) {
        std::fs::write(&slot, &bytes).unwrap();
        checked(
            &[
                "validate",
                "--anchor",
                &anchor_pem,
                "--intermediate",
                &slot,
                "--time",
                T2027,
                &chain_leaf_only,
            ],
            &format!("intermediate {what}"),
        );
    }
}

#[test]
fn mutated_crls_never_panic_and_never_turn_revoked_into_valid_silently() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/crl/root.der"]);
    let revoked = s.certs(
        "revoked.pem",
        &["chains/crl/leaf-revoked.der", "chains/crl/int.der"],
    );
    let root_crl = s.write("root.crl", &data("chains/crl/root.crl.der"));
    let crl = data("chains/crl/int.crl.der");
    let slot = s.0.join("mut.crl").to_string_lossy().into_owned();
    for (what, bytes) in variants(&crl) {
        std::fs::write(&slot, &bytes).unwrap();
        let c = checked(
            &[
                "validate", "--anchor", &anchor, "--time", T2027, "--crl", &slot, "--crl",
                &root_crl, &revoked,
            ],
            &what,
        );
        // A mutated CRL may be unusable (hard fail) or still say revoked; the revoked leaf is never accepted unless the
        // mutation only touched bytes the signature does not cover and the entry is intact, which cannot unrevoke it.
        assert_ne!(
            c, 0,
            "a revoked certificate was accepted with a CRL mutated as: {what}"
        );
    }
}

#[test]
fn mutated_ocsp_responses_never_panic_and_never_unrevoke() {
    let s = Scratch::new();
    let anchor = s.certs("ca.pem", &["ocsp/ca.der"]);
    let revoked = s.certs("revoked.pem", &["ocsp/leaf-revoked.der"]);
    let resp = data("ocsp/r-del-revoked.der");
    let slot = s.0.join("mut.ocsp").to_string_lossy().into_owned();
    for (what, bytes) in variants(&resp) {
        std::fs::write(&slot, &bytes).unwrap();
        let c = checked(
            &[
                "validate", "--anchor", &anchor, "--time", T_OCSP, "--ocsp", &slot, &revoked,
            ],
            &what,
        );
        assert_ne!(
            c, 0,
            "a revoked certificate was accepted with a response mutated as: {what}"
        );
    }
    // Soft mode softens only what is missing, never a revocation, and a response that does not verify is missing.
    let good = s.certs("good.pem", &["ocsp/leaf-good.der"]);
    let g = data("ocsp/r-del-good.der");
    for (what, bytes) in variants(&g).into_iter().step_by(7) {
        std::fs::write(&slot, &bytes).unwrap();
        checked(
            &[
                "validate",
                "--anchor",
                &anchor,
                "--time",
                T_OCSP,
                "--ocsp",
                &slot,
                "--revocation",
                "soft",
                &good,
            ],
            &what,
        );
    }
}

#[test]
fn the_binary_survives_files_that_are_not_certificates() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let line = format!("{}\n", "A".repeat(64));
    let big_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}-----END CERTIFICATE-----\n",
        line.repeat(60_000)
    );
    let many_blocks = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n".repeat(6000);
    let deep = {
        // 100 000 nested SEQUENCE headers with indefinite lengths.
        let mut v = Vec::new();
        for _ in 0..100_000 {
            v.extend([0x30, 0x80]);
        }
        v
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("one byte", vec![0x30]),
        ("zeros", vec![0; 5000]),
        ("ff", vec![0xff; 5000]),
        ("big pem", big_pem.into_bytes()),
        ("many blocks", many_blocks.into_bytes()),
        ("deep der", deep),
        ("text", b"hello\x1b[31m\x00world".to_vec()),
        ("begin only", b"-----BEGIN CERTIFICATE-----".to_vec()),
    ];
    for (name, bytes) in cases {
        let f = s.write("hostile", &bytes);
        for args in [
            vec!["validate", "--anchor", &anchor, "--time", T2027, &f],
            vec!["validate", "--anchor", &f, "--time", T2027, &f],
            vec!["hostname", "--cert", &f, "x.example"],
            vec!["anchors", &f],
        ] {
            let (code, out, err) = run_bin(&args, None);
            assert!(matches!(code, Some(0..=3)), "{name}: exit {code:?} {err}");
            assert!(!err.contains("panicked"), "{name}: {err}");
            assert!(out.chars().all(|c| c == '\n' || !c.is_control()), "{name}");
        }
        let (code, _, err) = run_bin(
            &["validate", "--anchor", &anchor, "--time", T2027, "-"],
            Some(&bytes),
        );
        assert!(
            matches!(code, Some(0..=3)),
            "{name} stdin: exit {code:?} {err}"
        );
    }
}

#[test]
fn hostile_time_hostname_and_oid_arguments_never_panic() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let chain = s.certs("chain.pem", &["chains/leaf.der", "chains/int-ca.der"]);
    let long = "a".repeat(100_000);
    let weird = [
        "",
        " ",
        "\u{0}",
        "\u{1b}[2J",
        "é",
        "xn--",
        "*.*",
        "a..b",
        &long,
        "1.2.3.4.5.6",
        "::",
        "-",
    ];
    for w in weird {
        checked(
            &["validate", "--anchor", &anchor, "--time", w, &chain],
            "time",
        );
        checked(
            &[
                "validate",
                "--anchor",
                &anchor,
                "--time",
                T2027,
                "--hostname",
                w,
                &chain,
            ],
            "hostname",
        );
        checked(
            &[
                "validate", "--anchor", &anchor, "--time", T2027, "--ip", w, &chain,
            ],
            "ip",
        );
        checked(
            &[
                "validate", "--anchor", &anchor, "--time", T2027, "--policy", w, &chain,
            ],
            "policy",
        );
        checked(
            &[
                "validate",
                "--anchor",
                &anchor,
                "--time",
                T2027,
                "--ocsp-max-age",
                w,
                &chain,
            ],
            "max-age",
        );
        checked(&["hostname", "--cert", &chain, w], "hostname command");
    }
}

#[test]
fn a_hostname_with_control_characters_is_printed_escaped() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let chain = s.certs("chain.pem", &["chains/leaf.der", "chains/int-ca.der"]);
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--hostname",
        "evil\u{1b}[2Jname",
        &chain,
    ]);
    assert_eq!(o.code, 1);
    assert!(!o.out.contains('\u{1b}'), "{:?}", o.out);
}
