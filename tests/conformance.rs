//! Conformance corpora. PKITS needs its extracted corpus (see `tests/support/pkits.rs`).
#[path = "support/pkits.rs"]
mod pkits;

use pkits::{CRL_DRIVEN, DSA, PATH_UNVERIFIED, SIGNATURE_DEPENDENT};

/// A verifier that accepts every signature: with it the PKITS cases that do not depend on a signature check run
/// without any cryptography in the core crate; `extras/certpath-tlskit` runs the rest with real signatures.
struct AcceptAll;

impl certpath::SignatureVerifier for AcceptAll {
    fn verify(&self, _: &certpath::SignatureRequest<'_>) -> certpath::Verdict {
        certpath::Verdict::Accepted
    }
}

#[test]
fn pkits_non_revocation_cases() {
    let Some(dir) = pkits::corpus() else { return };
    let tsv = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/pkits_cases.tsv");
    let skip = |id: &str| {
        SIGNATURE_DEPENDENT.contains(&id) || DSA.contains(&id) || PATH_UNVERIFIED.contains(&id)
    };
    let results = pkits::run_all(&dir, std::path::Path::new(tsv), &AcceptAll, skip);
    let mut wrong = Vec::new();
    for (case, got) in &results {
        let crl_driven = CRL_DRIVEN.contains(&case.id.as_str());
        let expect_ok = case.expect_valid || crl_driven;
        if got.is_ok() != expect_ok {
            wrong.push(format!(
                "{} {}: expected {} got {:?}",
                case.id, case.title, expect_ok, got
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} PKITS cases differ:\n{}",
        wrong.len(),
        results.len(),
        wrong.join("\n")
    );
    assert_eq!(results.len(), EXPECTED_CASES);
}

const EXPECTED_CASES: usize = 47;

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: rfc5280 appendix c minimal path validates"]
fn rfc5280_appendix_c_minimal_path_validates() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Revocation cases of sections 4.4, 4.14 and 4.15 (66 of them) through `CrlChecker`, with an accept-everything
/// verifier; `extras/certpath-tlskit` runs the same 66 with real signatures.
#[test]
fn pkits_revocation_cases_via_caller_status() {
    let Some(dir) = pkits::corpus() else { return };
    let tsv = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/pkits_crl_cases.tsv"
    );
    let cases = pkits::crl_cases(std::path::Path::new(tsv));
    assert_eq!(cases.len(), 66);
    let mut wrong = Vec::new();
    for case in &cases {
        let got = pkits::run_crl_case(&dir, case, &AcceptAll);
        eprintln!("{} {} -> {:?}", case.id, case.title, got);
        if got.is_ok() != case.expect_valid {
            wrong.push(format!(
                "{} {}: expected valid={} got {:?}",
                case.id, case.title, case.expect_valid, got
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} PKITS revocation cases differ:
{}",
        wrong.len(),
        wrong.join(
            "
"
        )
    );
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: limbo cases in scope"]
fn limbo_cases_in_scope() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: wycheproof signature files via the adapter"]
fn wycheproof_signature_files_via_the_adapter() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: second reader review of section 6 1"]
fn second_reader_review_of_section_6_1() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}
