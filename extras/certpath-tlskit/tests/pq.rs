//! ML-DSA signatures through the adapter (open): `tlskit` has no ML-DSA verification yet (another agent writes it), so the
//! adapter answers `Verdict::Unsupported` for the post-quantum algorithms. The core's CNSA 2.0 algorithm profile
//! (`tests/algorithm_profile.rs`) is independent of this and uses a verifier that accepts everything.

#[test]
#[ignore = "not implemented: tlskit::sigverify has no ML-DSA verification; fill this in with the real ML-DSA-87 certificates of tests/data/pq of the core crate when it has"]
fn ml_dsa_signatures_verify_through_the_adapter() {
    // When built: validate the ML-DSA-87 path `mldsa87_root` -> `mldsa87_leaf` of the core crate's `tests/data/pq` with
    // `TlskitVerifier` and `AlgorithmProfile::Cnsa2`, and a path whose leaf signature is changed must be `Rejected`.
    unimplemented!("depends on ML-DSA verification in tlskit");
}
