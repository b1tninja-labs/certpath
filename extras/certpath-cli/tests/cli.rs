//! The command line's contract: every exit code, the usage errors, the hostname and anchors commands, standard input,
//! and the refusal of private keys. Rows `certpath-cli/cli::*` in `ROADMAP.md`.

#![allow(clippy::too_many_lines, clippy::many_single_char_names)]

mod common;
use common::{Scratch, T2005, T2027, data, run, run_bin};

fn good_setup(s: &Scratch) -> (String, String) {
    (
        s.certs("root.pem", &["chains/root.der"]),
        s.certs("chain.pem", &["chains/leaf.der", "chains/int-ca.der"]),
    )
}

#[test]
fn the_four_exit_codes_through_the_real_binary() {
    let s = Scratch::new();
    let (anchor, chain) = good_setup(&s);
    let c1 = s.certs("c1.pem", &["rfc5280/c1.der"]);
    let c2 = s.certs("c2.pem", &["rfc5280/c2.der"]);
    let code = |args: &[&str]| run_bin(args, None).0;
    assert_eq!(
        code(&["validate", "--anchor", &anchor, "--time", T2027, &chain]),
        Some(0)
    );
    assert_eq!(
        code(&[
            "validate",
            "--anchor",
            &anchor,
            "--time",
            "2040-01-01T00:00:00Z",
            &chain
        ]),
        Some(1)
    );
    assert_eq!(
        code(&[
            "validate",
            "--anchor",
            &anchor,
            "--time",
            "yesterday",
            &chain
        ]),
        Some(2)
    );
    assert_eq!(
        code(&["validate", "--anchor", &c1, "--time", T2005, &c2]),
        Some(3)
    );
    assert_eq!(code(&[]), Some(0));
    assert_eq!(code(&["--version"]), Some(0));
    assert_eq!(code(&["frobnicate"]), Some(2));
}

#[test]
fn usage_errors_go_to_standard_error_with_code_2() {
    let o = run(&["validate", "--anchor", "a.pem"]);
    assert_eq!(o.code, 2);
    assert_eq!(o.out, "");
    assert!(o.err.contains("needs a CHAIN"), "{}", o.err);
    let o = run(&["validate", "--time", "now", "chain.pem"]);
    assert_eq!(o.code, 2);
    let o = run(&["validate", "--anchor", "/no/such/file", "chain.pem"]);
    assert_eq!(o.code, 2);
    assert!(o.err.contains("cannot be read"), "{}", o.err);
    let o = run(&["help"]);
    assert_eq!(o.code, 0);
    assert!(o.out.contains("Exit codes"));
}

#[test]
fn bad_option_values_are_usage_errors() {
    let s = Scratch::new();
    let (anchor, chain) = good_setup(&s);
    for extra in [
        &["--policy", "1"][..],
        &["--policy", "1.2.x"],
        &["--policy", "3.1"],
        &["--ip", "999.1.1.1", "--time", T2027],
        &["--ocsp-max-age", "-5"],
        &["--ocsp-max-age", "soon"],
        &["--time", "2027-01-01"],
    ] {
        let mut a = vec!["validate", "--anchor", &anchor];
        a.extend(extra);
        a.push(&chain);
        let o = run(&a);
        assert_eq!(o.code, 2, "{extra:?}: {}{}", o.out, o.err);
    }
}

#[test]
fn time_now_is_accepted_and_the_test_chains_are_valid_then() {
    // The generated chains run 2026-01-01 to 2036-01-01 and this is written in 2026-12: `now` is inside.
    let s = Scratch::new();
    let (anchor, chain) = good_setup(&s);
    let o = run(&["validate", "--anchor", &anchor, "--time", "now", &chain]);
    assert_eq!(o.code, 0, "{}", o.out);
    let o = run(&["validate", "--anchor", &anchor, &chain]);
    assert_eq!(o.code, 0, "{}", o.out);
}

#[test]
fn the_chain_can_come_from_standard_input_and_may_be_der() {
    let s = Scratch::new();
    let anchor = s.write("root.der", &data("chains/root.der"));
    let mut pem = String::new();
    for f in ["chains/leaf.der", "chains/int-ca.der"] {
        pem.push_str(&pemkit::pem::encode("CERTIFICATE", &data(f)).unwrap());
    }
    let (code, out, _) = run_bin(
        &["validate", "--anchor", &anchor, "--time", T2027, "-"],
        Some(pem.as_bytes()),
    );
    assert_eq!(code, Some(0), "{out}");
    // A lone DER target, with the intermediate named separately.
    let int = s.write("int.der", &data("chains/int-ca.der"));
    let leaf = s.write("leaf.der", &data("chains/leaf.der"));
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--intermediate",
        &int,
        "--time",
        T2027,
        &leaf,
    ]);
    assert_eq!(o.code, 0, "{}", o.out);
}

#[test]
fn a_corrupted_signature_is_rejected_not_unsupported() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let mut leaf = data("chains/leaf.der");
    let n = leaf.len();
    leaf[n - 3] ^= 0x01; // inside the signature value
    let chain = s.pem(
        "chain.pem",
        "CERTIFICATE",
        &[leaf, data("chains/int-ca.der")],
    );
    let o = run(&["validate", "--anchor", &anchor, "--time", T2027, &chain]);
    assert_eq!(o.code, 1);
    assert!(o.out.contains("reason=SignatureRejected"), "{}", o.out);
}

#[test]
fn an_unreadable_target_is_invalid_and_an_empty_file_is_input_error() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let junk = s.write("junk.der", &[0x30, 0x03, 0x01, 0x01]);
    let o = run(&["validate", "--anchor", &anchor, "--time", T2027, &junk]);
    assert_eq!(o.code, 1);
    assert!(o.out.contains("reason=Unreadable"), "{}", o.out);
    let empty = s.write("empty", b"");
    let o = run(&["validate", "--anchor", &anchor, "--time", T2027, &empty]);
    assert_eq!(o.code, 2);
}

#[test]
fn private_keys_are_refused_unparsed_and_unprinted() {
    let s = Scratch::new();
    let (anchor, chain) = good_setup(&s);
    let secret = "U0VDUkVUS0VZQk9EWVNFQ1JFVEtFWUJPRFk=";
    for label in [
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
    ] {
        let key = format!("-----BEGIN {label}-----\n{secret}\n-----END {label}-----\n");
        let with_cert = format!("{}{key}", std::fs::read_to_string(&chain).unwrap());
        let a = s.write("a.pem", with_cert.as_bytes());
        let k = s.write("k.pem", key.as_bytes());
        let runs = [
            run(&["validate", "--anchor", &anchor, "--time", T2027, &a]),
            run(&["validate", "--anchor", &a, "--time", T2027, &chain]),
            run(&[
                "validate",
                "--anchor",
                &anchor,
                "--intermediate",
                &a,
                "--time",
                T2027,
                &chain,
            ]),
            run(&[
                "validate", "--anchor", &anchor, "--crl", &k, "--time", T2027, &chain,
            ]),
            run(&[
                "validate", "--anchor", &anchor, "--ocsp", &k, "--time", T2027, &chain,
            ]),
            run(&["hostname", "--cert", &a, "x.example"]),
            run(&["anchors", &k]),
        ];
        for o in runs {
            assert_eq!(o.code, 2, "{label}: {}{}", o.out, o.err);
            assert!(
                o.out.is_empty(),
                "nothing is reported for a refused file: {}",
                o.out
            );
            assert!(o.err.contains("private key"), "{}", o.err);
            assert!(!o.err.contains(secret) && !o.out.contains(secret));
            assert!(!o.err.contains("SECRETKEY"));
        }
    }
}

#[test]
fn hostname_command_follows_rfc_9525() {
    let s = Scratch::new();
    let wild = s.certs("wild.pem", &["chains/hostname/hostname-wild.der"]);
    let ip = s.certs("ip.pem", &["chains/hostname/hostname-ip.der"]);
    let cnonly = s.certs("cn.pem", &["chains/hostname/hostname-cnonly.der"]);
    // The oracle (tests/data/chains/hostname/oracle.txt): OpenSSL agrees on each of these.
    assert_eq!(
        run(&["hostname", "--cert", &wild, "www.example.com"]).code,
        0
    );
    assert_eq!(run(&["hostname", "--cert", &wild, "example.com"]).code, 1);
    assert_eq!(
        run(&["hostname", "--cert", &wild, "a.b.example.com"]).code,
        1
    );
    let o = run(&[
        "hostname",
        "--cert",
        &wild,
        "--no-wildcards",
        "www.example.com",
    ]);
    assert_eq!(o.code, 1, "{}", o.out);
    assert_eq!(
        run(&["hostname", "--cert", &ip, "--ip", "192.0.2.1"]).code,
        0
    );
    assert_eq!(
        run(&["hostname", "--cert", &ip, "--ip", "192.0.2.2"]).code,
        1
    );
    assert_eq!(
        run(&["hostname", "--cert", &ip, "--ip", "2001:db8::1"]).code,
        0
    );
    assert_eq!(
        run(&["hostname", "--cert", &ip, "--ip", "2001:0db8:0:0:0:0:0:1"]).code,
        0
    );
    assert_eq!(
        run(&["hostname", "--cert", &ip, "--ip", "::ffff:192.0.2.1"]).code,
        1
    );
    // A certificate with no subjectAltName presents no identifier: the subject common name is never used.
    let o = run(&["hostname", "--cert", &cnonly, "www.cn-only.example"]);
    assert_eq!(o.code, 1);
    assert!(o.out.contains("NoSubjectAltName"), "{}", o.out);
    assert_eq!(
        run(&["hostname", "--cert", &ip, "--ip", "not-an-ip"]).code,
        2
    );
    assert_eq!(
        run(&["hostname", "--cert", "/no/such", "x.example"]).code,
        2
    );
}

#[test]
fn validate_checks_the_ip_address_too() {
    let s = Scratch::new();
    let (anchor, chain) = good_setup(&s);
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--ip",
        "192.0.2.1",
        &chain,
    ]);
    assert_eq!(o.code, 1);
    assert!(o.out.contains("hostname:"), "{}", o.out);
}

#[test]
fn anchors_reports_unreadable_certificates_with_code_1() {
    let s = Scratch::new();
    let f = s.pem(
        "mixed.pem",
        "CERTIFICATE",
        &[data("chains/root.der"), vec![0x30, 0x01, 0x00]],
    );
    let o = run(&["anchors", &f]);
    assert_eq!(o.code, 1);
    assert!(o.out.contains("unreadable certificate"), "{}", o.out);
    assert!(o.out.contains("2 certificate(s)"));
}

#[test]
fn input_bounds_are_enforced() {
    let s = Scratch::new();
    let (anchor, _) = good_setup(&s);
    let big = s.write("big.der", &vec![0x30u8; (4 << 20) + 1]);
    let o = run(&["validate", "--anchor", &anchor, "--time", T2027, &big]);
    assert_eq!(o.code, 2);
    assert!(o.err.contains("4 MiB"), "{}", o.err);
    // 129 certificates in one file: too many.
    let many = s.pem(
        "many.pem",
        "CERTIFICATE",
        &vec![data("chains/root.der"); 129],
    );
    assert_eq!(run(&["anchors", &many]).code, 2);
    // A directory is not a file.
    let dir = s.0.to_string_lossy().into_owned();
    assert_eq!(run(&["anchors", &dir]).code, 2);
    // More than 64 files.
    let mut a = vec!["validate".to_string(), "--time".into(), T2027.into()];
    for _ in 0..70 {
        a.push("--anchor".into());
        a.push(anchor.clone());
    }
    a.push(anchor.clone());
    let refs: Vec<&str> = a.iter().map(String::as_str).collect();
    assert_eq!(run(&refs).code, 2);
}

#[test]
fn fetch_flags_need_the_feature() {
    let s = Scratch::new();
    let (anchor, chain) = good_setup(&s);
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--fetch-crl",
        &chain,
    ]);
    if cfg!(feature = "fetch") {
        // With the feature the fetch is attempted (no network is reached by this test: the chain names no URL).
        assert!(o.code <= 1, "{}{}", o.out, o.err);
    } else {
        assert_eq!(o.code, 2);
        assert!(o.err.contains("`fetch` feature"), "{}", o.err);
    }
}

#[test]
fn cannot_decide_yields_to_a_hostname_that_does_not_verify() {
    // Appendix C needs SHA-1 (exit 3); the end entity has no subjectAltName, so a hostname cannot verify: the definite
    // answer wins.
    let s = Scratch::new();
    let c1 = s.certs("c1.pem", &["rfc5280/c1.der"]);
    let c2 = s.certs("c2.pem", &["rfc5280/c2.der"]);
    let o = run(&[
        "validate",
        "--anchor",
        &c1,
        "--time",
        T2005,
        "--hostname",
        "x.example",
        &c2,
    ]);
    assert_eq!(o.code, 1, "{}", o.out);
    assert!(o.out.contains("verdict: INVALID"), "{}", o.out);
}

#[test]
fn wildcards_are_on_by_default_and_no_wildcards_turns_them_off_in_validate() {
    // A self-signed wildcard certificate has no path to the anchor, but the hostname line is still reported.
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let wild = s.certs("wild.pem", &["chains/hostname/hostname-wild.der"]);
    let on = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--hostname",
        "www.example.com",
        &wild,
    ]);
    assert!(
        on.out.contains("matches a subjectAltName identifier"),
        "{}",
        on.out
    );
    let off = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--no-wildcards",
        "--hostname",
        "www.example.com",
        &wild,
    ]);
    assert!(off.out.contains("does not verify"), "{}", off.out);
}

#[test]
fn a_certificate_of_the_issuers_name_that_leads_nowhere_is_backed_out_of() {
    // The pool lists a decoy with the intermediate's name first. A builder that takes the first certificate of the
    // right name builds leaf, decoy, intermediate, root and fails at the decoy's signature; with backtracking
    // (certpath::path_build) the path through the real intermediate is found and the verdict is VALID.
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let decoy = s.certs("decoy.pem", &["caissuers/decoy-int-ca.der"]);
    let chain = s.certs("chain.pem", &["chains/leaf.der", "chains/int-ca.der"]);
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--intermediate",
        &decoy,
        "--time",
        T2027,
        &chain,
    ]);
    assert_eq!(o.code, 0, "{}{}", o.out, o.err);
    assert!(o.out.contains("verdict: VALID"), "{}", o.out);
    // With the decoy alone as the only intermediate there is no path to the anchor: the deepest failure is shown.
    let alone = s.certs("alone.pem", &["chains/leaf.der"]);
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--intermediate",
        &decoy,
        "--time",
        T2027,
        &alone,
    ]);
    assert_eq!(o.code, 1, "{}{}", o.out, o.err);
    assert!(o.out.contains("INVALID"), "{}", o.out);
}

#[test]
fn fetch_issuers_needs_the_feature_and_adds_only_candidates() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let alone = s.certs("alone.pem", &["chains/leaf.der"]);
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--fetch-issuers",
        &alone,
    ]);
    if cfg!(feature = "fetch") {
        // The fixture leaf names no caIssuers location: nothing is fetched, there is no path, and nothing was trusted.
        assert_eq!(o.code, 1, "{}{}", o.out, o.err);
        assert!(
            o.out.contains("fetched 0 issuer certificate(s)"),
            "{}",
            o.out
        );
        assert!(o.out.contains("verdict: INVALID (no path)"), "{}", o.out);
    } else {
        assert_eq!(o.code, 2);
        assert!(o.err.contains("`fetch` feature"), "{}", o.err);
        assert!(o.err.contains("--fetch-issuers"), "{}", o.err);
    }
}
