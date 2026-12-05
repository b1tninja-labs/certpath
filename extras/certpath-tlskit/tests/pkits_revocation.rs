//! The NIST PKITS revocation cases (sections 4.4, 4.14 and 4.15) with real signatures: the certificate signatures
//! and the CRL signatures go through `tlskit` (RSA with SHA-1 or SHA-256, so the adapter's legacy switch is on).
//! The case table is pkix's record of PKITS.pdf (second-hand, `tests/data/pkits_crl_cases.tsv` of the core crate).
//! Shared harness: `tests/support/pkits.rs` of the core crate. Needs `CERTPATH_PKITS_DIR`.
#[path = "../../../tests/support/pkits.rs"]
mod pkits;

use certpath_tlskit::TlskitVerifier;

#[test]
fn pkits_revocation_cases_with_real_signatures() {
    let Some(dir) = pkits::corpus() else { return };
    let tsv = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/data/pkits_crl_cases.tsv"
    );
    let verifier = TlskitVerifier { allow_legacy: true };
    let cases = pkits::crl_cases(std::path::Path::new(tsv));
    assert_eq!(cases.len(), 66);
    let mut wrong = Vec::new();
    for case in &cases {
        let got = pkits::run_crl_case(&dir, case, &verifier);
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
        "{} PKITS revocation cases differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
