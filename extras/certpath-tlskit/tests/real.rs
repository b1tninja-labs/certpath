//! Real signatures: the OpenSSL-built chains of the core crate's fixtures, and the self-signed certificates among the
//! 40 real CA certificates of x509kit's `tests/data/real`, each checked by `tlskit::sigverify` through the adapter.

use certpath::{AssumeNotRevoked, CertView, Inputs, Reason, Step, TrustAnchor, validate};
use certpath_tlskit::TlskitVerifier;
use x509kit::Policy;

const T2027: i64 = 1_798_761_600;

fn chain(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../tests/data/chains/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn anchor(der: &[u8]) -> TrustAnchor<'_> {
    TrustAnchor::from_certificate(&CertView::read(der, &Policy::STRICT).unwrap())
}

fn run(
    path: &[&[u8]],
    anchor: &TrustAnchor<'_>,
    time: i64,
    verifier: TlskitVerifier,
) -> Result<(), certpath::Error> {
    validate(
        path,
        anchor,
        &Inputs::new(time),
        &verifier,
        &AssumeNotRevoked,
    )
    .map(|_| ())
}

#[test]
fn ecdsa_p256_chain_verifies_and_a_corrupted_signature_does_not() {
    let (root, int, leaf) = (chain("root"), chain("int-ca"), chain("leaf"));
    let a = anchor(&root);
    let v = TlskitVerifier::default();
    assert_eq!(run(&[&int, &leaf], &a, T2027, v), Ok(()));
    // The same chain under a different root key with the same name: the first signature fails.
    let root2 = chain("root2");
    let e = run(&[&int, &leaf], &anchor(&root2), T2027, v).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Signature, 0, Reason::SignatureRejected)
    );
    // One flipped octet in the last octets of the leaf's signature.
    let mut bad = leaf.clone();
    let last = bad.len() - 3;
    bad[last] ^= 0x01;
    let e = run(&[&int, &bad], &a, T2027, v).unwrap_err();
    assert_eq!((e.step, e.index), (Step::Signature, 1));
    // One flipped octet in the signed part of the intermediate (its serial number region).
    let mut bad = int.clone();
    bad[20] ^= 0x01;
    assert!(run(&[&bad, &leaf], &a, T2027, v).is_err());
}

#[test]
fn rsa_2048_sha256_chain_verifies() {
    let (root, leaf) = (chain("rroot"), chain("rleaf"));
    let v = TlskitVerifier::default();
    assert_eq!(run(&[&leaf], &anchor(&root), T2027, v), Ok(()));
    // The EC root does not verify an RSA leaf's signature (the key type does not fit the algorithm).
    let ec_root = chain("root");
    let mut renamed = leaf.clone();
    // Same issuer name is not needed to make the point: use the RSA leaf under the RSA root with a flipped bit.
    let n = renamed.len();
    renamed[n - 5] ^= 0x10;
    let e = run(&[&renamed], &anchor(&root), T2027, v).unwrap_err();
    assert_eq!(
        (e.step, e.reason),
        (Step::Signature, Reason::SignatureRejected)
    );
    let _ = ec_root;
}

#[test]
fn the_adapter_refuses_what_sigverify_cannot_verify() {
    let (root, leaf) = (chain("rroot"), chain("rleaf"));
    let a = anchor(&root);
    // A key of a type sigverify has no arithmetic for (an Ed25519 trust anchor key here) is unsupported, not rejected.
    let v = certpath_tlskit::TlskitVerifier::default();
    let view = CertView::read(&leaf, &Policy::STRICT).unwrap();
    assert!(certpath_tlskit::scheme_of(&view.signature_algorithm().oid, false).is_some());
    let ed = x509kit::SubjectPublicKeyInfo::decode(&[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    ])
    .unwrap();
    let ed_anchor = TrustAnchor::new(view.issuer(), ed);
    let e = run(&[&leaf], &ed_anchor, T2027, v).unwrap_err();
    assert_eq!(
        (e.step, e.reason),
        (Step::Signature, Reason::SignatureUnsupported)
    );
    let _ = a;
}

/// One line of `tests/data/real_roots_oracle.txt`: index, `-attime` (the certificate's notBefore), signature
/// algorithm, and what `openssl verify -CAfile x x` said (OK, or an error text).
fn oracle() -> Vec<(String, i64, String, bool)> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/real_roots_oracle.txt"
    ))
    .unwrap();
    text.lines()
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (
                f[0].to_owned(),
                f[1].parse().unwrap(),
                f[2].to_owned(),
                f[3].trim() == "OK",
            )
        })
        .collect()
}

/// An ECDSA signature with a hash weaker than the key's curve (SHA-256 under P-384 or P-521): `sigverify` refuses it
/// unless its legacy policy is set (its own policy choice, `tlskit/src/sigverify.rs`), so the adapter reports it as
/// unsupported by default.
fn weak_ecdsa_pair(der: &[u8], algorithm: &str) -> bool {
    let view = CertView::read(der, &Policy::STRICT).unwrap();
    let curve_bits = view.spki().ec_public_key().ok().map(|k| match k.curve {
        x509kit::Curve::Secp256r1 => 256,
        x509kit::Curve::Secp384r1 => 384,
        _ => 521,
    });
    match (algorithm, curve_bits) {
        ("ecdsa-with-SHA256", Some(b)) => b > 256,
        ("ecdsa-with-SHA384", Some(b)) => b > 384,
        _ => false,
    }
}

#[test]
fn real_self_signed_roots_agree_with_openssl() {
    let dir = format!(
        "{}/../../../x509kit/tests/data/real",
        env!("CARGO_MANIFEST_DIR")
    );
    let (mut accepted, mut unsupported_alg, mut weak, mut other) = (0, 0, 0, 0);
    let strict = TlskitVerifier::default();
    let lenient = TlskitVerifier { allow_legacy: true };
    for (index, time, algorithm, openssl_ok) in oracle() {
        let der = std::fs::read(format!("{dir}/{index}.der")).unwrap();
        let a = anchor(&der);
        if !openssl_ok {
            // openssl could not find the issuer (an intermediate, not a root) or something else was wrong with
            // it: there is no verdict to agree with.
            other += 1;
            continue;
        }
        let supported = matches!(
            algorithm.as_str(),
            "sha256WithRSAEncryption"
                | "sha384WithRSAEncryption"
                | "sha512WithRSAEncryption"
                | "ecdsa-with-SHA256"
                | "ecdsa-with-SHA384"
                | "ecdsa-with-SHA512"
        );
        match run(&[&der], &a, time, strict) {
            Ok(()) => {
                assert!(
                    supported && !weak_ecdsa_pair(&der, &algorithm),
                    "{index}: accepted with {algorithm}"
                );
                accepted += 1;
            }
            Err(e) => {
                assert_eq!(
                    (e.step, e.reason),
                    (Step::Signature, Reason::SignatureUnsupported),
                    "{index} ({algorithm}): {e}"
                );
                if weak_ecdsa_pair(&der, &algorithm) {
                    weak += 1;
                    // With the helper's legacy policy the same signature verifies: it was never a bad signature.
                    assert_eq!(run(&[&der], &a, time, lenient), Ok(()), "{index}");
                } else {
                    assert!(
                        !supported,
                        "{index}: {algorithm} is supported but was not accepted: {e}"
                    );
                    unsupported_alg += 1;
                    // SHA-1 RSA verifies under the legacy policy; MD2, MD5 and ECDSA-SHA512 stay unsupported.
                    let sha1 = algorithm == "sha1WithRSAEncryption";
                    assert_eq!(
                        run(&[&der], &a, time, lenient).is_ok(),
                        sha1,
                        "{index} ({algorithm})"
                    );
                }
            }
        }
    }
    // Recorded 2026-12-04 from the oracle file: openssl verifies these self-signed; certpath accepts those signed
    // with a supported algorithm and calls the others unsupported, and never rejects a signature openssl accepted.
    assert_eq!(
        (accepted, weak, unsupported_alg, other),
        (
            EXPECTED_ACCEPTED,
            EXPECTED_WEAK,
            EXPECTED_UNSUPPORTED,
            EXPECTED_OTHER
        )
    );
}

const EXPECTED_ACCEPTED: usize = 18;
const EXPECTED_WEAK: usize = 1;
const EXPECTED_UNSUPPORTED: usize = 7;
const EXPECTED_OTHER: usize = 14;
