//! The opt-in algorithm profile (`Inputs::algorithm_profile`): CNSA 2.0 (ML-DSA-87 signatures, ML-DSA-87 and ML-KEM-1024
//! keys, the certificate profile of the Internet-Draft `draft-jenkins-cnsa2-pkix-profile-08`, work in progress), its
//! firmware signing allowance (HSS, XMSS, XMSS^MT) and CNSA 1.0 (ECDSA P-384 with SHA-384, RSA of 3072 bits or more with
//! SHA-384 or SHA-512). The certificates and CRLs are OpenSSL 3.5.6 oracle fixtures (`tests/data/pq`, provenance in
//! `docs/notes/oracles.md`); the signature verifier accepts everything, because the subject is which algorithms a path
//! may use, not whether a signature is good.
#![allow(clippy::too_many_lines, clippy::items_after_statements)]
mod common;

use certpath::{
    AlgorithmProfile, CertView, CrlChecker, CrlInput, CrlSet, Error, Inputs, Reason, Step,
    TrustAnchor, validate,
};
use common::{AcceptAll, anchor_of};
use x509kit::cnsa2::Cnsa2Finding;

/// 2027-01-01T00:00:00Z: inside the fixtures' validity (2026-12-06 to 2126).
const T: i64 = 1_798_761_600;

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/data/pq/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn leak(v: Vec<u8>) -> &'static [u8] {
    Box::leak(v.into_boxed_slice())
}

fn run(
    root: &str,
    path: &[&str],
    profile: AlgorithmProfile,
) -> Result<certpath::Output<'static>, Error> {
    let root = leak(data(root));
    let ders: Vec<&'static [u8]> = path.iter().map(|n| leak(data(n))).collect();
    let anchor: TrustAnchor<'static> = anchor_of(root);
    let mut inputs = Inputs::new(T);
    inputs.algorithm_profile = profile;
    validate(
        &ders,
        &anchor,
        &inputs,
        &AcceptAll,
        &certpath::AssumeNotRevoked,
    )
}

fn refusal(r: Result<certpath::Output<'static>, Error>) -> (Step, usize, Reason) {
    let e = r.expect_err("refused");
    (e.step, e.index, e.reason)
}

const ALL: [AlgorithmProfile; 4] = [
    AlgorithmProfile::Any,
    AlgorithmProfile::Cnsa2,
    AlgorithmProfile::Cnsa2FirmwareSigning,
    AlgorithmProfile::Cnsa1,
];

#[test]
fn the_default_profile_is_any_and_asks_nothing() {
    assert_eq!(AlgorithmProfile::default(), AlgorithmProfile::Any);
    assert_eq!(Inputs::new(0).algorithm_profile, AlgorithmProfile::Any);
    assert!(!AlgorithmProfile::Any.is_restricted());
    assert!(ALL[1..].iter().all(|p| p.is_restricted()));
    // Every fixture path validates under the default (the verifier accepts every signature).
    for (root, leaf) in [
        ("mldsa87_root", "mldsa87_leaf"),
        ("mldsa87_root", "mlkem1024_leaf"),
        ("mldsa65_root", "mldsa65_leaf"),
        ("p384_root", "p384_leaf"),
        ("p384_root", "p384_leaf_sha256"),
        ("p384_root", "p384_leaf_sha512"),
        ("p256_root", "p256_leaf"),
        ("rsa3072_root", "rsa3072_leaf"),
        ("rsa3072_root", "rsa3072_leaf_sha256"),
        ("rsa3072_root", "rsa2048_leaf"),
        ("mldsa87_root", "mldsa87_leaf_noeku"),
    ] {
        run(root, &[leaf], AlgorithmProfile::Any).unwrap_or_else(|e| panic!("{leaf}: {e}"));
    }
}

#[test]
fn cnsa2_accepts_an_ml_dsa_87_path_and_an_ml_kem_1024_target() {
    for p in [
        AlgorithmProfile::Cnsa2,
        AlgorithmProfile::Cnsa2FirmwareSigning,
    ] {
        // The signature certificate: ML-DSA-87 key, ML-DSA-87 signature, the extensions of draft §7.3.
        run("mldsa87_root", &["mldsa87_leaf"], p).unwrap_or_else(|e| panic!("{p:?}: {e}"));
    }
    // The key establishment certificate: an ML-KEM-1024 key is allowed in the target.
    run("mldsa87_root", &["mlkem1024_leaf"], AlgorithmProfile::Cnsa2)
        .unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn cnsa2_refuses_every_other_algorithm_with_a_typed_reason() {
    let c2 = AlgorithmProfile::Cnsa2;
    // The anchor's key is judged first: an ML-DSA-65 anchor, a P-384 anchor, an RSA anchor.
    for (root, leaf) in [
        ("mldsa65_root", "mldsa65_leaf"),
        ("p384_root", "p384_leaf"),
        ("p256_root", "p256_leaf"),
        ("rsa3072_root", "rsa3072_leaf"),
    ] {
        assert_eq!(
            refusal(run(root, &[leaf], c2)),
            (Step::Algorithm, 0, Reason::KeyNotAllowed),
            "{root}"
        );
    }
    // An ML-DSA-65 leaf under an ML-DSA-87 anchor: the anchor is fine, the signature algorithm is not.
    assert_eq!(
        refusal(run("mldsa87_root", &["mldsa65_leaf"], c2)),
        (Step::Algorithm, 0, Reason::AlgorithmNotAllowed)
    );
    // An ML-KEM-1024 key is no issuer: in a path of two it is refused at the first certificate.
    assert_eq!(
        refusal(run("mldsa87_root", &["mlkem1024_leaf", "mldsa87_leaf"], c2)),
        (Step::Algorithm, 0, Reason::KeyNotAllowed)
    );
    // SLH-DSA is not in the profile (draft §4): refused as the anchor's key.
    assert_eq!(
        refusal(run("slhdsa_sha2-128s", &["mldsa87_leaf"], c2)),
        (Step::Algorithm, 0, Reason::KeyNotAllowed)
    );
}

#[test]
fn cnsa2_applies_the_certificate_profile_of_the_draft() {
    // ML-DSA-87 everywhere, but the end entity has no extendedKeyUsage (draft §7.3).
    assert_eq!(
        refusal(run(
            "mldsa87_root",
            &["mldsa87_leaf_noeku"],
            AlgorithmProfile::Cnsa2
        )),
        (
            Step::Algorithm,
            0,
            Reason::Cnsa2Profile(Cnsa2Finding::EndEntityWithoutExtendedKeyUsage)
        )
    );
    // A SHOULD of the draft (an end entity key identifier) does not refuse the path.
    run(
        "mldsa87_root",
        &["mldsa87_leaf_noski"],
        AlgorithmProfile::Cnsa2,
    )
    .expect("accepted");
    // The firmware allowance does not apply the draft's certificate rules.
    run(
        "mldsa87_root",
        &["mldsa87_leaf_noeku"],
        AlgorithmProfile::Cnsa2FirmwareSigning,
    )
    .expect("accepted");
}

#[test]
fn stateful_hash_based_signatures_are_only_in_the_firmware_signing_allowance() {
    // The certificate of RFC 9802 Appendix A: a self-signed HSS CA.
    let hss = "rfc9802_appendix_a_hss";
    let der = leak(data(hss));
    let view = CertView::read(der, &x509kit::Policy::STRICT).unwrap();
    let anchor = TrustAnchor::from_certificate(&view);
    let run_with = |p| {
        let mut inputs = Inputs::new(1_800_000_000);
        inputs.algorithm_profile = p;
        validate(
            &[der],
            &anchor,
            &inputs,
            &AcceptAll,
            &certpath::AssumeNotRevoked,
        )
    };
    run_with(AlgorithmProfile::Any).expect("accepted without a profile");
    run_with(AlgorithmProfile::Cnsa2FirmwareSigning).expect("firmware signing allows HSS");
    for p in [AlgorithmProfile::Cnsa2, AlgorithmProfile::Cnsa1] {
        let e = run_with(p).unwrap_err();
        assert_eq!(
            (e.step, e.index, e.reason),
            (Step::Algorithm, 0, Reason::KeyNotAllowed),
            "{p:?}"
        );
    }
}

#[test]
fn cnsa1_accepts_p384_with_sha384_and_rsa_3072_or_more_with_sha384() {
    let c1 = AlgorithmProfile::Cnsa1;
    run("p384_root", &["p384_leaf"], c1).unwrap_or_else(|e| panic!("{e}"));
    run("rsa3072_root", &["rsa3072_leaf"], c1).unwrap_or_else(|e| panic!("{e}"));
    // SHA-256 is not SHA-384.
    assert_eq!(
        refusal(run("p384_root", &["p384_leaf_sha256"], c1)),
        (Step::Algorithm, 0, Reason::AlgorithmNotAllowed)
    );
    assert_eq!(
        refusal(run("p384_root", &["p384_leaf_sha512"], c1)),
        (Step::Algorithm, 0, Reason::AlgorithmNotAllowed)
    );
    assert_eq!(
        refusal(run("rsa3072_root", &["rsa3072_leaf_sha256"], c1)),
        (Step::Algorithm, 0, Reason::AlgorithmNotAllowed)
    );
    // A 2048 bit RSA key signed by the 3072 bit root: the signature algorithm is fine, the key is too short.
    assert_eq!(
        refusal(run("rsa3072_root", &["rsa2048_leaf"], c1)),
        (Step::Algorithm, 0, Reason::KeyNotAllowed)
    );
    // P-256 and the post-quantum keys are not CNSA 1.0.
    assert_eq!(
        refusal(run("p256_root", &["p256_leaf"], c1)),
        (Step::Algorithm, 0, Reason::KeyNotAllowed)
    );
    assert_eq!(
        refusal(run("mldsa87_root", &["mldsa87_leaf"], c1)),
        (Step::Algorithm, 0, Reason::KeyNotAllowed)
    );
}

#[test]
fn the_profile_judges_the_signature_algorithm_and_key_directly() {
    use x509kit::{AlgorithmIdentifier, SubjectPublicKeyInfo};
    let cert = |n: &str| leak(data(n));
    let get = |n: &str| {
        let der = cert(n);
        let c = x509kit::read(der).unwrap();
        (c.signature_algorithm, c.tbs.spki)
    };
    let (alg87, key87) = get("mldsa87_leaf");
    let (alg65, key65) = get("mldsa65_leaf");
    let (algp384, keyp384) = get("p384_leaf");
    let (_, keykem) = get("mlkem1024_leaf");
    let _: (&AlgorithmIdentifier<'_>, &SubjectPublicKeyInfo<'_>) = (&alg87, &key87);
    use certpath::algorithm_profile::Refusal;
    let c2 = AlgorithmProfile::Cnsa2;
    // HSS is a signature algorithm of the firmware signing allowance only.
    let hss_der = leak(data("rfc9802_appendix_a_hss"));
    let hss = x509kit::read(hss_der).unwrap();
    assert_eq!(
        c2.check_signature(&hss.signature_algorithm),
        Err(Refusal::SignatureAlgorithm)
    );
    assert_eq!(
        AlgorithmProfile::Cnsa2FirmwareSigning.check_signature(&hss.signature_algorithm),
        Ok(())
    );
    assert_eq!(c2.check_signature(&alg87), Ok(()));
    assert_eq!(c2.check_signature(&alg65), Err(Refusal::SignatureAlgorithm));
    assert_eq!(
        c2.check_signature(&algp384),
        Err(Refusal::SignatureAlgorithm)
    );
    assert_eq!(c2.check_key(&key87, false), Ok(()));
    assert_eq!(c2.check_key(&key65, true), Err(Refusal::PublicKey));
    assert_eq!(c2.check_key(&keykem, true), Ok(()));
    assert_eq!(c2.check_key(&keykem, false), Err(Refusal::PublicKey));
    assert_eq!(c2.check_key(&keyp384, true), Err(Refusal::PublicKey));
    let c1 = AlgorithmProfile::Cnsa1;
    assert_eq!(c1.check_signature(&algp384), Ok(()));
    assert_eq!(c1.check_key(&keyp384, false), Ok(()));
    assert_eq!(AlgorithmProfile::Any.check_key(&key65, false), Ok(()));
    // An id-ml-dsa-87 identifier with a NULL parameter, which RFC 9881 §2 forbids: refused by every restricted profile.
    let with_params = [
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x05, 0x00,
    ];
    let id = AlgorithmIdentifier::decode(&with_params[..]).unwrap();
    assert_eq!(c2.check_signature(&id), Err(Refusal::SignatureAlgorithm));
}

#[test]
fn crl_signatures_meet_the_profile_too() {
    // CNSA 1.0 path under a P-384 root: a CRL signed with ECDSA and SHA-384 is used, one signed with SHA-256 is not.
    for (root, leaf, good, bad) in [
        (
            "p384_root",
            "p384_leaf",
            "p384_crl_sha384",
            "p384_crl_sha256",
        ),
        (
            "rsa3072_root",
            "rsa3072_leaf",
            "rsa3072_crl_sha384",
            "rsa3072_crl_sha256",
        ),
    ] {
        let root_der = leak(data(root));
        let leaf_der = leak(data(leaf));
        let anchor = anchor_of(root_der);
        for (crl, profile, ok) in [
            (good, AlgorithmProfile::Cnsa1, true),
            (bad, AlgorithmProfile::Cnsa1, false),
            (bad, AlgorithmProfile::Any, true),
            (good, AlgorithmProfile::Any, true),
        ] {
            let crl_der = leak(data(crl));
            let crls = [CrlInput::by_ca(crl_der)];
            let path = [leaf_der];
            let mut inputs = Inputs::new(T);
            inputs.algorithm_profile = profile;
            let checker = CrlChecker::new(&path, anchor, &inputs, &AcceptAll, CrlSet::new(&crls))
                .with_anchor_certificate(root_der);
            let r = validate(&path, &anchor, &inputs, &AcceptAll, &checker);
            if ok {
                r.unwrap_or_else(|e| panic!("{leaf} {crl} {profile:?}: {e}"));
            } else {
                let e = r.unwrap_err();
                assert_eq!(
                    (e.step, e.index, e.reason),
                    (Step::Revocation, 0, Reason::RevocationUnknown),
                    "{leaf} {crl}"
                );
            }
        }
    }
    // CNSA 2.0: the ML-DSA-87 CRL of the ML-DSA-87 root is used.
    let root_der = leak(data("mldsa87_root"));
    let leaf_der = leak(data("mldsa87_leaf"));
    let anchor = anchor_of(root_der);
    let crl = leak(data("mldsa87_crl"));
    let crls = [CrlInput::by_ca(crl)];
    let path = [leaf_der];
    let mut inputs = Inputs::new(T);
    inputs.algorithm_profile = AlgorithmProfile::Cnsa2;
    let checker = CrlChecker::new(&path, anchor, &inputs, &AcceptAll, CrlSet::new(&crls))
        .with_anchor_certificate(root_der);
    validate(&path, &anchor, &inputs, &AcceptAll, &checker).expect("accepted");
    // The same CRL under CNSA 1.0 is refused as the key is not allowed (the path itself already is).
    inputs.algorithm_profile = AlgorithmProfile::Cnsa1;
    assert!(validate(&path, &anchor, &inputs, &AcceptAll, &checker).is_err());
}
