//! ML-DSA signatures through the adapter. `tlskit::sigverify` verifies the schemes `mldsa44`, `mldsa65` and `mldsa87`
//! (FIPS 204, pure ML-DSA with the empty context, `draft-ietf-tls-mldsa-06`, work in progress), and the adapter maps
//! the X.509 identifiers `id-ml-dsa-44`, `-65` and `-87` of RFC 9881 section 2 onto them and takes the key from
//! x509kit's `pq_public_key`. The certificates and the CRL are the OpenSSL 3.5.6 fixtures of the core crate's
//! `tests/data/pq` (provenance in `docs/notes/oracles.md`): an ML-DSA-87 root and leaf, an ML-DSA-65 root and leaf, and
//! the ML-DSA-87 CRL. Row `certpath-tlskit/pq::ml_dsa_signatures_verify_through_the_adapter` in `ROADMAP.md`.

use certpath::{
    AlgorithmProfile, AssumeNotRevoked, CertView, CrlChecker, CrlInput, CrlSet, Inputs, Reason,
    SignatureRequest, SignatureVerifier, Step, TrustAnchor, Verdict, WorkingKey, validate,
};
use certpath_tlskit::{TlskitVerifier, scheme_of};
use tlskit::auth::SignatureScheme;
use x509kit::{AlgorithmIdentifier, Policy, SubjectPublicKeyInfo};

/// 2027-01-01T00:00:00Z: inside the fixtures' validity.
const T: i64 = 1_798_761_600;

fn data(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../tests/data/pq/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn view(der: &[u8]) -> CertView<'_> {
    CertView::read(der, &Policy::STRICT).unwrap()
}

fn anchor(der: &[u8]) -> TrustAnchor<'_> {
    TrustAnchor::from_certificate(&view(der))
}

fn run(root: &[u8], path: &[&[u8]], profile: AlgorithmProfile) -> Result<(), certpath::Error> {
    let mut inputs = Inputs::new(T);
    inputs.algorithm_profile = profile;
    validate(
        path,
        &anchor(root),
        &inputs,
        &TlskitVerifier::default(),
        &AssumeNotRevoked,
    )
    .map(|_| ())
}

/// The adapter's verdict on the signature of `cert` under the key of `issuer`.
fn verdict_of(cert: &CertView<'_>, issuer: &CertView<'_>, signature: &[u8]) -> Verdict {
    let key = WorkingKey::from_spki(issuer.spki());
    TlskitVerifier::default().verify(&SignatureRequest {
        key: &key,
        signature_algorithm: cert.signature_algorithm(),
        signed: cert.tbs_der(),
        signature,
    })
}

#[test]
fn ml_dsa_signatures_verify_through_the_adapter() {
    let (root87, leaf87) = (data("mldsa87_root"), data("mldsa87_leaf"));
    let (root65, leaf65) = (data("mldsa65_root"), data("mldsa65_leaf"));

    // The identifiers in the fixtures map to the schemes of the IANA registry (0x0904 to 0x0906).
    for (der, want) in [
        (&root87, SignatureScheme::MLDSA87),
        (&leaf87, SignatureScheme::MLDSA87),
        (&root65, SignatureScheme::MLDSA65),
        (&leaf65, SignatureScheme::MLDSA65),
    ] {
        let oid = view(der).signature_algorithm().oid;
        assert_eq!(scheme_of(&oid, false), Some(want));
        assert_eq!(
            scheme_of(&oid, true),
            Some(want),
            "the legacy switch does not matter"
        );
    }
    assert_eq!(SignatureScheme::MLDSA44, SignatureScheme(0x0904));
    assert_eq!(SignatureScheme::MLDSA65, SignatureScheme(0x0905));
    assert_eq!(SignatureScheme::MLDSA87, SignatureScheme(0x0906));

    // The ML-DSA-87 path validates, with and without the CNSA 2.0 algorithm profile; so does the ML-DSA-65 one (the
    // profile refuses it, which is the profile's rule and not the signature's). The ML-DSA-65 leaf under the ML-DSA-87
    // root is not a path (the leaf names `id-ml-dsa-65`, the key is an ML-DSA-87 key): `SignatureUnsupported`.
    for profile in [AlgorithmProfile::Any, AlgorithmProfile::Cnsa2] {
        assert_eq!(run(&root87, &[&leaf87], profile), Ok(()), "{profile:?}");
    }
    assert_eq!(run(&root65, &[&leaf65], AlgorithmProfile::Any), Ok(()));
    let e = run(&root87, &[&leaf65], AlgorithmProfile::Any).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Signature, 0, Reason::SignatureUnsupported)
    );
    let e = run(&root65, &[&leaf65], AlgorithmProfile::Cnsa2).unwrap_err();
    assert_ne!(
        e.step,
        Step::Signature,
        "the profile, not the signature: {e:?}"
    );

    // A changed octet of the leaf's signature (the end of the certificate is the end of the signature) is rejected as a
    // signature, never accepted and never "unsupported".
    for at in [3usize, 100, 2000] {
        let mut bad = leaf87.clone();
        let n = bad.len();
        bad[n - at] ^= 0x01;
        let e = run(&root87, &[&bad], AlgorithmProfile::Any).unwrap_err();
        assert_eq!(
            (e.step, e.index, e.reason),
            (Step::Signature, 0, Reason::SignatureRejected),
            "octet {at} from the end"
        );
    }
    // A changed octet in the signed part (the start of the TBSCertificate) breaks the signature, or the structure; it is
    // never accepted, and most of them reach the signature check.
    let mut reached = 0;
    for at in 20..200 {
        let mut bad = leaf87.clone();
        bad[at] ^= 0x01;
        match run(&root87, &[&bad], AlgorithmProfile::Any) {
            Ok(()) => panic!("a changed octet {at} was accepted"),
            Err(e) if e.step == Step::Signature => {
                assert_eq!(e.reason, Reason::SignatureRejected, "octet {at}");
                reached += 1;
            }
            Err(_) => {}
        }
    }
    assert!(
        reached >= 20,
        "only {reached} changes reached the signature check"
    );

    // The adapter itself. The right key accepts the signature of the leaf over its TBSCertificate.
    let (leaf, root_v) = (view(&leaf87), view(&root87));
    let sig = leaf.signature().unwrap();
    assert_eq!(verdict_of(&leaf, &root_v, sig), Verdict::Accepted);
    // A key of another parameter set than the identifier names is not a verdict on the signature.
    assert_eq!(verdict_of(&leaf, &view(&root65), sig), Verdict::Unsupported);
    // A signature of the wrong length, an empty one and a changed one are rejected, not unsupported.
    let mut flipped = sig.to_vec();
    flipped[500] ^= 1;
    for bad in [&sig[1..], &[][..], &flipped[..]] {
        assert_eq!(verdict_of(&leaf, &root_v, bad), Verdict::Rejected);
    }
}

#[test]
fn the_ml_dsa_87_crl_signature_verifies_through_the_adapter() {
    let (root, leaf, crl) = (
        data("mldsa87_root"),
        data("mldsa87_leaf"),
        data("mldsa87_crl"),
    );
    let v = TlskitVerifier::default();
    let check = |crl: &[u8]| {
        let crls = [CrlInput::by_ca(crl)];
        let path: [&[u8]; 1] = [&leaf];
        let a = anchor(&root);
        let mut inputs = Inputs::new(T);
        inputs.algorithm_profile = AlgorithmProfile::Cnsa2;
        let checker = CrlChecker::new(&path, a, &inputs, &v, CrlSet::new(&crls))
            .with_anchor_certificate(&root);
        validate(&path, &a, &inputs, &v, &checker).map(|_| ())
    };
    assert_eq!(check(&crl), Ok(()));
    // One octet of the CRL's signature changed: the CRL cannot be used, so revocation is unknown (the CRL's own
    // signature is checked by the adapter, not assumed).
    let mut bad = crl.clone();
    let n = bad.len();
    bad[n - 10] ^= 0x01;
    let e = check(&bad).unwrap_err();
    assert_eq!(
        (e.step, e.reason),
        (Step::Revocation, Reason::RevocationUnknown)
    );
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(u8::try_from(n).unwrap()),
        n if n < 0x100 => out.extend([0x81, u8::try_from(n).unwrap()]),
        n => out.extend([
            0x82,
            u8::try_from(n >> 8).unwrap(),
            u8::try_from(n & 0xff).unwrap(),
        ]),
    }
    out.extend(content);
    out
}

/// A `SubjectPublicKeyInfo` for the identifier `2.16.840.1.101.3.4.<arc>.<last>` (`arc` 3 is `sigAlgs`, 4 is `kems`) with
/// a key of `len` octets.
fn nist_spki(arc: u8, last: u8, len: usize) -> Vec<u8> {
    let oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, arc, last];
    let mut bits = vec![0u8];
    bits.extend(vec![0x42; len]);
    tlv(
        0x30,
        &[tlv(0x30, &tlv(0x06, &oid)), tlv(0x03, &bits)].concat(),
    )
}

#[test]
fn ml_dsa_keys_that_cannot_be_used_are_refused_and_other_post_quantum_keys_are_unsupported() {
    let v = TlskitVerifier::default();
    let alg87 = tlv(
        0x30,
        &tlv(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 19]),
    );
    let verdict = |spki: &[u8]| {
        let key = WorkingKey::from_spki(SubjectPublicKeyInfo::decode(spki).unwrap());
        v.verify(&SignatureRequest {
            key: &key,
            signature_algorithm: AlgorithmIdentifier::decode(&alg87).unwrap(),
            signed: b"signed octets",
            signature: &[0u8; 4627],
        })
    };
    // An ML-DSA-87 key of 2592 octets (any octets: "every byte string of the right length is a valid public key"): the
    // signature does not verify. One octet short: the key cannot be used.
    assert_eq!(verdict(&nist_spki(3, 19, 2592)), Verdict::Rejected);
    assert_eq!(verdict(&nist_spki(3, 19, 2591)), Verdict::Rejected);
    // An ML-DSA-65 key with an ML-DSA-87 signature identifier: the identifier and the key disagree, which is not a verdict
    // on the signature.
    assert_eq!(verdict(&nist_spki(3, 18, 1952)), Verdict::Unsupported);
    // An ML-KEM-1024 key (RFC 9935: `id-alg-ml-kem-1024`, a key encapsulation key) never verifies a signature.
    assert_eq!(verdict(&nist_spki(4, 3, 1568)), Verdict::Unsupported);
}
