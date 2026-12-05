//! The NIST PKITS cases that need no revocation data, with real signatures (RSA 1024 with SHA-1, so the adapter's
//! legacy switch is on). Shared harness: `tests/support/pkits.rs` of the core crate. Needs `CERTPATH_PKITS_DIR`.
#[path = "../../../tests/support/pkits.rs"]
mod pkits;

use certpath_tlskit::TlskitVerifier;
use pkits::{CRL_DRIVEN, DSA, PATH_UNVERIFIED};

#[test]
fn pkits_non_revocation_cases_with_real_signatures() {
    let Some(dir) = pkits::corpus() else { return };
    let tsv = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/data/pkits_cases.tsv"
    );
    let verifier = TlskitVerifier { allow_legacy: true };
    let skip = |id: &str| DSA.contains(&id) || PATH_UNVERIFIED.contains(&id);
    let results = pkits::run_all(&dir, std::path::Path::new(tsv), &verifier, skip);
    let mut wrong = Vec::new();
    for (case, got) in &results {
        let expect_ok = case.expect_valid || CRL_DRIVEN.contains(&case.id.as_str());
        if got.is_ok() != expect_ok {
            wrong.push(format!(
                "{} {}: expected {expect_ok} got {got:?}",
                case.id, case.title
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} differ:\n{}",
        wrong.len(),
        results.len(),
        wrong.join("\n")
    );
    assert_eq!(results.len(), 49);
    // The two invalid-signature cases are refused at the signature step (a signature that does not verify, or one
    // that is not a whole number of octets), not for some other reason.
    for id in ["4.1.2", "4.1.3"] {
        let (_, got) = results.iter().find(|(c, _)| c.id == id).unwrap();
        let e = got.unwrap_err();
        assert_eq!(e.step, certpath::Step::Signature, "{id}");
        assert!(
            matches!(
                e.reason,
                certpath::Reason::SignatureRejected | certpath::Reason::MalformedSignature
            ),
            "{id}: {e}"
        );
    }
}
