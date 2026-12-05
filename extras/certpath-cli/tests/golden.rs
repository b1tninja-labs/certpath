//! Golden outputs on the repository's chains: the report text and the exit code of real validations with the real
//! signature verifier. `CERTPATH_CLI_BLESS=1 cargo test` rewrites `tests/golden/*.txt`; read the diff before committing.
//! Row `certpath-cli/golden::*` in `ROADMAP.md`.

#![allow(clippy::too_many_lines, clippy::many_single_char_names)]

mod common;
use common::{Scratch, T_OCSP, T2005, T2027, data, golden, run};

#[test]
fn good_chain_with_hostname_and_the_ordered_report() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    // The chain file holds the target first, then the intermediate.
    let chain = s.certs("chain.pem", &["chains/leaf.der", "chains/int-ca.der"]);
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--hostname",
        "leaf.example.com",
        &chain,
    ]);
    assert_eq!(o.code, 0, "{}", o.out);
    golden("good_chain_hostname", &o);
}

#[test]
fn the_chain_order_does_not_matter_after_the_target() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let a = s.certs("a.pem", &["chains/leaf.der", "chains/int-ca.der"]);
    let b = s.certs(
        "b.pem",
        &[
            "chains/leaf.der",
            "chains/sub.der",
            "chains/int-ca.der",
            "chains/root.der",
        ],
    );
    let oa = run(&["validate", "--anchor", &anchor, "--time", T2027, &a]);
    let ob = run(&["validate", "--anchor", &anchor, "--time", T2027, &b]);
    assert_eq!((oa.code, ob.code), (0, 0));
    let body = |t: &str| {
        t.lines()
            .filter(|l| !l.starts_with("inputs:"))
            .collect::<Vec<_>>()
            .join(
                "
",
            )
    };
    assert_eq!(
        body(&oa.out),
        body(&ob.out),
        "unused certificates change nothing in the report"
    );
}

#[test]
fn a_hostname_that_is_not_in_the_certificate_is_invalid() {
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
        "other.example.com",
        &chain,
    ]);
    assert_eq!(o.code, 1);
    golden("hostname_mismatch", &o);
}

#[test]
fn expired_and_not_yet_valid_name_the_validity_step() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let chain = s.certs("chain.pem", &["chains/leaf.der", "chains/int-ca.der"]);
    let late = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        "2040-01-01T00:00:00Z",
        &chain,
    ]);
    assert_eq!(late.code, 1);
    assert!(
        late.out
            .contains("verdict: INVALID step=Validity index=0 reason=Expired"),
        "{}",
        late.out
    );
    let early = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        "2020-01-01T00:00:00Z",
        &chain,
    ]);
    assert_eq!(early.code, 1);
    golden("not_yet_valid", &early);
}

#[test]
fn path_length_constraint_is_reported_at_the_certificate_that_breaks_it() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let chain = s.certs(
        "chain.pem",
        &[
            "chains/leaf-sub.der",
            "chains/sub.der",
            "chains/int-ca0.der",
        ],
    );
    let o = run(&["validate", "--anchor", &anchor, "--time", T2027, &chain]);
    assert_eq!(o.code, 1);
    golden("path_length_exceeded", &o);
}

#[test]
fn an_untrusted_root_and_a_missing_issuer_are_no_path() {
    let s = Scratch::new();
    let other = s.certs("root2.pem", &["chains/root2.der"]);
    let chain = s.certs(
        "chain.pem",
        &["chains/leaf.der", "chains/int-ca.der", "chains/root.der"],
    );
    let o = run(&["validate", "--anchor", &other, "--time", T2027, &chain]);
    // root2 has the same subject as root: the path builds and the signature does not verify.
    assert_eq!(o.code, 1, "{}", o.out);
    assert!(o.out.contains("reason=SignatureRejected"), "{}", o.out);
    let lone = s.certs("lone.pem", &["chains/leaf.der"]);
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let o = run(&["validate", "--anchor", &anchor, "--time", T2027, &lone]);
    assert_eq!(o.code, 1);
    golden("no_issuer", &o);
    let chain2 = s.certs(
        "c2.pem",
        &["chains/leaf.der", "chains/int-ca.der", "chains/root.der"],
    );
    let nothing = s.certs("nothing.pem", &["chains/int-nc.der"]);
    let o = run(&["validate", "--anchor", &nothing, "--time", T2027, &chain2]);
    assert_eq!(o.code, 1);
    assert!(
        o.out.contains("self-signed and is not a trust anchor"),
        "{}",
        o.out
    );
}

#[test]
fn the_target_that_is_an_anchor_is_refused() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/root.der"]);
    let o = run(&["validate", "--anchor", &anchor, "--time", T2027, &anchor]);
    assert_eq!(o.code, 1);
    assert!(
        o.out.contains("the target is itself a trust anchor"),
        "{}",
        o.out
    );
}

#[test]
fn a_policy_chain_with_the_user_policy_set() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/pol-root.der"]);
    let chain = s.certs(
        "chain.pem",
        &["chains/pol-same-leaf.der", "chains/pol-same-ca.der"],
    );
    let good = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--explicit-policy",
        "--policy",
        "1.3.6.1.4.1.99999.2.1",
        &chain,
    ]);
    assert_eq!(good.code, 0, "{}", good.out);
    golden("policy_accepted", &good);
    let bad = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--explicit-policy",
        "--policy",
        "1.3.6.1.4.1.99999.2.2",
        &chain,
    ]);
    assert_eq!(bad.code, 1);
    golden("policy_required", &bad);
}

#[test]
fn name_constraints_permit_and_exclude() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/nc-root.der"]);
    let ok = s.certs("ok.pem", &["chains/nc-leaf-dns-ok.der", "chains/nc-ca.der"]);
    let out = run(&["validate", "--anchor", &anchor, "--time", T2027, &ok]);
    assert_eq!(out.code, 0, "{}", out.out);
    let bad = s.certs(
        "bad.pem",
        &["chains/nc-leaf-dns-other.der", "chains/nc-ca.der"],
    );
    let out = run(&["validate", "--anchor", &anchor, "--time", T2027, &bad]);
    assert_eq!(out.code, 1);
    golden("name_constraint_not_permitted", &out);
}

#[test]
fn crls_decide_good_revoked_and_missing() {
    let s = Scratch::new();
    let anchor = s.certs("root.pem", &["chains/crl/root.der"]);
    let good = s.certs(
        "good.pem",
        &["chains/crl/leaf-good.der", "chains/crl/int.der"],
    );
    let revoked = s.certs(
        "revoked.pem",
        &["chains/crl/leaf-revoked.der", "chains/crl/int.der"],
    );
    let hold = s.certs(
        "hold.pem",
        &["chains/crl/leaf-hold.der", "chains/crl/int.der"],
    );
    let int_crl = s.pem("int.crl.pem", "X509 CRL", &[data("chains/crl/int.crl.der")]);
    let root_crl = s.write("root.crl.der", &data("chains/crl/root.crl.der"));
    let both = ["--crl", &int_crl, "--crl", &root_crl];
    let mut a = vec!["validate", "--anchor", &anchor, "--time", T2027];
    a.extend(both);
    let mut g = a.clone();
    g.push(&good);
    let o = run(&g);
    assert_eq!(o.code, 0, "{}", o.out);
    golden("crl_good", &o);
    let mut r = a.clone();
    r.push(&revoked);
    let o = run(&r);
    assert_eq!(o.code, 1);
    assert!(o.out.contains("reason=Revoked"), "{}", o.out);
    golden("crl_revoked", &o);
    let mut h = a.clone();
    h.push(&hold);
    let o = run(&h);
    assert_eq!(o.code, 1);
    assert!(o.out.contains("revoked, CertificateHold"), "{}", o.out);
    // Only the intermediate's CRL: the intermediate itself has no CRL from the root, so the hard default fails.
    let o = run(&[
        "validate", "--anchor", &anchor, "--time", T2027, "--crl", &int_crl, &good,
    ]);
    assert_eq!(o.code, 1);
    assert!(o.out.contains("reason=RevocationUnknown"), "{}", o.out);
    // `--revocation soft` accepts the missing information, never a revocation.
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--crl",
        &int_crl,
        "--revocation",
        "soft",
        &good,
    ]);
    assert_eq!(o.code, 0, "{}", o.out);
    assert!(o.out.contains("accepted by --revocation soft"), "{}", o.out);
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--crl",
        &int_crl,
        "--crl",
        &root_crl,
        "--revocation",
        "soft",
        &revoked,
    ]);
    assert_eq!(o.code, 1);
    // Asked for hard checking and nothing supplied: fails.
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--revocation",
        "hard",
        &good,
    ]);
    assert_eq!(o.code, 1);
    assert!(o.out.contains("hard mode fails the path"), "{}", o.out);
    // Off: not checked, data ignored with a note.
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--revocation",
        "off",
        "--crl",
        &int_crl,
        &revoked,
    ]);
    assert_eq!(o.code, 0);
    assert!(o.out.contains("--revocation off ignores it"), "{}", o.out);
    // After the CRL's nextUpdate (2027-11-01): stale, so hard fail.
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        "2028-01-01T00:00:00Z",
        "--crl",
        &int_crl,
        "--crl",
        &root_crl,
        &good,
    ]);
    assert_eq!(o.code, 1);
}

#[test]
fn ocsp_responses_decide_good_revoked_and_unusable() {
    let s = Scratch::new();
    let anchor = s.certs("ca.pem", &["ocsp/ca.der"]);
    let good = s.certs("good.pem", &["ocsp/leaf-good.der"]);
    let revoked = s.certs("revoked.pem", &["ocsp/leaf-revoked.der"]);
    let r_good = s.write("r-good.der", &data("ocsp/r-del-good.der"));
    let r_rev = s.write("r-rev.der", &data("ocsp/r-del-revoked.der"));
    let r_stale = s.write("r-expired.der", &data("ocsp/r-del-expired.der"));
    let o = run(&[
        "validate", "--anchor", &anchor, "--time", T_OCSP, "--ocsp", &r_good, &good,
    ]);
    assert_eq!(o.code, 0, "{}", o.out);
    golden("ocsp_good", &o);
    let o = run(&[
        "validate", "--anchor", &anchor, "--time", T_OCSP, "--ocsp", &r_rev, &revoked,
    ]);
    assert_eq!(o.code, 1);
    assert!(o.out.contains("reason=Revoked"), "{}", o.out);
    golden("ocsp_revoked", &o);
    // A response about another certificate matches nothing: the hard default fails and the note says why.
    let o = run(&[
        "validate", "--anchor", &anchor, "--time", T_OCSP, "--ocsp", &r_rev, &good,
    ]);
    assert_eq!(o.code, 1);
    assert!(
        o.out.contains("no certificate of the path accepted it"),
        "{}",
        o.out
    );
    // A delegated responder whose certificate has expired is not accepted either.
    let o = run(&[
        "validate", "--anchor", &anchor, "--time", T_OCSP, "--ocsp", &r_stale, &good,
    ]);
    assert_eq!(o.code, 1);
    // Soft: the missing answer is accepted.
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T_OCSP,
        "--ocsp",
        &r_stale,
        "--revocation",
        "soft",
        &good,
    ]);
    assert_eq!(o.code, 0, "{}", o.out);
}

#[test]
fn appendix_c_needs_sha1_and_is_cannot_decide_without_it() {
    let s = Scratch::new();
    let anchor = s.certs("c1.pem", &["rfc5280/c1.der"]);
    let chain = s.certs("c2.pem", &["rfc5280/c2.der"]);
    let strict = run(&["validate", "--anchor", &anchor, "--time", T2005, &chain]);
    assert_eq!(strict.code, 3, "{}", strict.out);
    golden("appendix_c_strict", &strict);
    let legacy = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2005,
        "--allow-sha1",
        &chain,
    ]);
    assert_eq!(legacy.code, 0, "{}", legacy.out);
    golden("appendix_c_sha1", &legacy);
}

#[test]
fn a_real_rsa_chain_validates() {
    let s = Scratch::new();
    let anchor = s.certs("rroot.pem", &["chains/rroot.der"]);
    let chain = s.certs("rleaf.pem", &["chains/rleaf.der"]);
    let o = run(&[
        "validate",
        "--anchor",
        &anchor,
        "--time",
        T2027,
        "--hostname",
        "leaf.example.com",
        &chain,
    ]);
    assert_eq!(o.code, 0, "{}", o.out);
}

#[test]
fn anchors_lists_what_parses() {
    let s = Scratch::new();
    let a = s.certs(
        "anchors.pem",
        &["chains/root.der", "chains/rroot.der", "chains/int-ca.der"],
    );
    let o = run(&["anchors", &a]);
    assert_eq!(o.code, 0);
    // The file name is the temporary one; the lines after it are the golden part.
    let body: String = o
        .out
        .lines()
        .map(|l| l.split_once("]: ").map_or(l, |(_, r)| r))
        .collect::<Vec<_>>()
        .join("\n");
    golden(
        "anchors",
        &common::Out {
            code: o.code,
            out: format!("{body}\n"),
            err: o.err,
        },
    );
}
