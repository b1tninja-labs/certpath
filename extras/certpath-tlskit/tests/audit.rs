//! Tests added by the mutation audit of 2026-12-04 (`docs/notes/audit.md` of the certpath repository): each kills a
//! mutant of `src/lib.rs` that survived the earlier suites.

use certpath::{AssumeNotRevoked, Inputs};
use certpath::{CertView, Reason, Step, TrustAnchor, validate};
use certpath_tlskit::{TlskitVerifier, scheme_of};
use x509kit::{Policy, SubjectPublicKeyInfo};

const T2027: i64 = 1_798_761_600;

/// A `SubjectPublicKeyInfo` with the given algorithm OID content octets and `subjectPublicKey` octets.
fn spki_of(oid_content: &[u8], key: &[u8]) -> Vec<u8> {
    let mut oid = vec![0x06, u8::try_from(oid_content.len()).unwrap()];
    oid.extend_from_slice(oid_content);
    let mut alg = vec![0x30, u8::try_from(oid.len()).unwrap()];
    alg.extend_from_slice(&oid);
    let mut bits = vec![0x03, u8::try_from(key.len() + 1).unwrap(), 0x00];
    bits.extend_from_slice(key);
    let mut body = alg;
    body.extend_from_slice(&bits);
    let mut out = vec![0x30, u8::try_from(body.len()).unwrap()];
    out.extend_from_slice(&body);
    out
}

const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const ECDSA_WITH_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];

fn scheme_for(oid_content: &[u8], legacy: bool) -> bool {
    let der = spki_of(oid_content, &[0; 4]);
    let spki = SubjectPublicKeyInfo::decode(&der).unwrap();
    scheme_of(&spki.algorithm.oid, legacy).is_some()
}

#[test]
fn sha1_is_mapped_only_with_the_legacy_switch_and_nothing_unknown_ever_is() {
    // Mutants at the SHA-1 branch: `allow_legacy && sha1` as `sha1` alone, and as `allow_legacy || sha1`. The verdict
    // of a path hides both (sigverify refuses a SHA-1 scheme without its own switch, and an unknown algorithm fails
    // later), so the mapping is asserted directly.
    assert!(!scheme_for(SHA1_WITH_RSA, false));
    assert!(scheme_for(SHA1_WITH_RSA, true));
    for legacy in [false, true] {
        assert!(!scheme_for(ED25519, legacy));
        // ecdsa-with-SHA512 is mapped (to ecdsa_secp521r1_sha512) since tlskit builds P-521, with or without the switch.
        assert!(scheme_for(ECDSA_WITH_SHA512, legacy));
        assert!(!scheme_for(RSA_ENCRYPTION, legacy));
    }
}

#[test]
fn an_rsa_key_that_does_not_decode_rejects_and_is_not_unsupported() {
    // Mutant: `Err(_) => return Verdict::Rejected` for the RSA key as `Unsupported`. An RSA key whose bits are not an
    // RSAPublicKey is a key that cannot be used: `SignatureRejected`.
    let path = format!(
        "{}/../../tests/data/chains/rleaf.der",
        env!("CARGO_MANIFEST_DIR")
    );
    let leaf = std::fs::read(path).unwrap();
    let view = CertView::read(&leaf, &Policy::STRICT).unwrap();
    let bad = spki_of(RSA_ENCRYPTION, &[1, 2, 3, 4]);
    let anchor = TrustAnchor::new(view.issuer(), SubjectPublicKeyInfo::decode(&bad).unwrap());
    let e = validate(
        &[&leaf],
        &anchor,
        &Inputs::new(T2027),
        &TlskitVerifier::default(),
        &AssumeNotRevoked,
    )
    .unwrap_err();
    assert_eq!(
        (e.step, e.reason),
        (Step::Signature, Reason::SignatureRejected)
    );
}

#[test]
fn a_key_that_sigverify_cannot_use_rejects_and_is_not_unsupported() {
    // Mutant: the `BadCertificate` alert (a key the caller handed over that cannot be parsed) dropped from the
    // `Rejected` arm, so it became `Unsupported`. An uncompressed P-256 point that is not on the curve is read by
    // x509kit (it only checks the form) and refused by sigverify.
    let path = format!(
        "{}/../../tests/data/chains/leaf.der",
        env!("CARGO_MANIFEST_DIR")
    );
    let leaf = std::fs::read(path).unwrap();
    let view = CertView::read(&leaf, &Policy::STRICT).unwrap();
    let mut point = vec![0x04];
    point.extend([0u8; 31]);
    point.push(1);
    point.extend([0u8; 31]);
    point.push(1);
    let der = [
        &[0x30, 0x59, 0x30, 0x13][..],
        &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        &[0x03, 0x42, 0x00],
        &point,
    ]
    .concat();
    let anchor = TrustAnchor::new(view.issuer(), SubjectPublicKeyInfo::decode(&der).unwrap());
    let e = validate(
        &[&leaf],
        &anchor,
        &Inputs::new(T2027),
        &TlskitVerifier::default(),
        &AssumeNotRevoked,
    )
    .unwrap_err();
    assert_eq!(
        (e.step, e.reason),
        (Step::Signature, Reason::SignatureRejected)
    );
}
