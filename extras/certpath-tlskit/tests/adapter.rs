//! The adapter's mapping from X.509 signature algorithm identifiers and keys to `tlskit::sigverify`, as a table, and
//! what it refuses. Row `certpath-tlskit/adapter::tlskit_adapter_maps_x509_algorithms` in `ROADMAP.md`.
//!
//! Two layers are asserted. `scheme_of` is the table: which identifier names which TLS `SignatureScheme`, with and
//! without the legacy switch. `TlskitVerifier::verify` is the behaviour: an identifier or key the adapter cannot
//! express is `Verdict::Unsupported` (never `Accepted`), strict SHA-1 is `Unsupported` while the legacy switch lets the
//! RFC 5280 appendix C.1 signature verify, and a key that cannot be read is `Rejected`. The vectors that show the
//! mapped schemes verify real signatures are `wycheproof.rs`, `real.rs` and `appendix_c.rs`.

use certpath::{CertView, SignatureRequest, SignatureVerifier, Verdict, WorkingKey};
use certpath_tlskit::{TlskitVerifier, scheme_of};
use tlskit::auth::SignatureScheme;
use tlskit::sigverify;
use x509kit::{AlgorithmIdentifier, Policy, SubjectPublicKeyInfo, oids};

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

fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = vec![u8::try_from(arcs[0] * 40 + arcs[1]).unwrap()];
    for &a in &arcs[2..] {
        let mut chunk = vec![u8::try_from(a & 0x7f).unwrap()];
        let mut v = a >> 7;
        while v > 0 {
            chunk.push(0x80 | u8::try_from(v & 0x7f).unwrap());
            v >>= 7;
        }
        chunk.reverse();
        body.extend(chunk);
    }
    tlv(0x06, &body)
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn bit_string(octets: &[u8]) -> Vec<u8> {
    let mut bits = vec![0u8];
    bits.extend(octets);
    tlv(0x03, &bits)
}

/// An RSA key of 2048 bits that is not a real key (the modulus is odd and arbitrary): enough for the adapter to read
/// and to hand to `sigverify`, which then rejects the signature.
fn rsa_spki() -> Vec<u8> {
    let mut n = vec![0x00, 0xC5];
    n.extend([0x5A; 255]);
    let key = seq(&[&tlv(0x02, &n), &tlv(0x02, &[0x01, 0x00, 0x01])]);
    seq(&[
        &seq(&[&oid(oids::RSA_ENCRYPTION), &[0x05, 0x00]]),
        &bit_string(&key),
    ])
}

fn ec_spki(curve: &[u64], len: usize) -> Vec<u8> {
    let mut point = vec![0x04];
    point.extend(vec![0x11; len]);
    point.extend(vec![0x22; len]);
    seq(&[
        &seq(&[&oid(oids::ID_EC_PUBLIC_KEY), &oid(curve)]),
        &bit_string(&point),
    ])
}

fn okp_spki(arcs: &[u64], len: usize) -> Vec<u8> {
    seq(&[&seq(&[&oid(arcs)]), &bit_string(&vec![0x33; len])])
}

fn alg(arcs: &[u64], params: Option<&[u8]>) -> Vec<u8> {
    match params {
        Some(p) => seq(&[&oid(arcs), p]),
        None => seq(&[&oid(arcs)]),
    }
}

fn verdict(
    v: TlskitVerifier,
    spki_der: &[u8],
    alg_der: &[u8],
    signed: &[u8],
    sig: &[u8],
) -> Verdict {
    let key = WorkingKey::from_spki(SubjectPublicKeyInfo::decode(spki_der).unwrap());
    v.verify(&SignatureRequest {
        key: &key,
        signature_algorithm: AlgorithmIdentifier::decode(alg_der).unwrap(),
        signed,
        signature: sig,
    })
}

fn scheme(arcs: &[u64], legacy: bool) -> Option<SignatureScheme> {
    let der = alg(arcs, None);
    scheme_of(&AlgorithmIdentifier::decode(&der).unwrap().oid, legacy)
}

const STRICT: TlskitVerifier = TlskitVerifier {
    allow_legacy: false,
};
const LEGACY: TlskitVerifier = TlskitVerifier { allow_legacy: true };

// One table of the whole mapping and its refusals, read top to bottom.
#[allow(clippy::too_many_lines)]
#[test]
fn tlskit_adapter_maps_x509_algorithms() {
    // The table: each X.509 identifier the adapter maps, to the scheme it must name, strict and legacy alike.
    for (arcs, want) in [
        (
            oids::SHA256_WITH_RSA_ENCRYPTION,
            SignatureScheme::RSA_PKCS1_SHA256,
        ),
        (
            oids::SHA384_WITH_RSA_ENCRYPTION,
            SignatureScheme::RSA_PKCS1_SHA384,
        ),
        (
            oids::SHA512_WITH_RSA_ENCRYPTION,
            SignatureScheme::RSA_PKCS1_SHA512,
        ),
        (
            oids::ECDSA_WITH_SHA256,
            SignatureScheme::ECDSA_SECP256R1_SHA256,
        ),
        (
            oids::ECDSA_WITH_SHA384,
            SignatureScheme::ECDSA_SECP384R1_SHA384,
        ),
    ] {
        assert_eq!(scheme(arcs, false), Some(want), "{arcs:?} strict");
        assert_eq!(scheme(arcs, true), Some(want), "{arcs:?} legacy");
    }
    // SHA-1 is named only under the explicit caller policy, and then as the SHA-1 PKCS#1 scheme.
    assert_eq!(scheme(oids::SHA1_WITH_RSA_ENCRYPTION, false), None);
    assert_eq!(
        scheme(oids::SHA1_WITH_RSA_ENCRYPTION, true),
        Some(sigverify::RSA_PKCS1_SHA1)
    );
    // Identifiers the adapter must not map, with or without the switch: weak or unlisted hashes, RSASSA-PSS (its
    // parameters are not read), P-521's pairing, EdDSA, and OIDs that are not signature algorithms at all.
    for arcs in [
        oids::MD2_WITH_RSA_ENCRYPTION,
        oids::MD5_WITH_RSA_ENCRYPTION,
        oids::SHA224_WITH_RSA_ENCRYPTION,
        oids::SHA512_224_WITH_RSA_ENCRYPTION,
        oids::SHA512_256_WITH_RSA_ENCRYPTION,
        oids::ID_RSASSA_PSS,
        oids::ECDSA_WITH_SHA224,
        oids::ID_ED25519,
        oids::ID_ED448,
        oids::RSA_ENCRYPTION,
        oids::ID_EC_PUBLIC_KEY,
        oids::SECP256R1,
        &[1, 2, 3, 4],
    ] {
        assert_eq!(scheme(arcs, false), None, "{arcs:?} strict");
        assert_eq!(scheme(arcs, true), None, "{arcs:?} legacy");
    }
    // The schemes themselves are the TLS code points (RFC 9846 4.2.3 via tlskit): a swap of two is a different wire value.
    let wire = [
        SignatureScheme::RSA_PKCS1_SHA256.0,
        SignatureScheme::RSA_PKCS1_SHA384.0,
        SignatureScheme::RSA_PKCS1_SHA512.0,
        SignatureScheme::ECDSA_SECP256R1_SHA256.0,
        SignatureScheme::ECDSA_SECP384R1_SHA384.0,
        sigverify::RSA_PKCS1_SHA1.0,
    ];
    for (i, a) in wire.iter().enumerate() {
        assert!(wire[i + 1..].iter().all(|b| a != b));
    }

    let (rsa, p256, p384, p521) = (
        rsa_spki(),
        ec_spki(oids::SECP256R1, 32),
        ec_spki(oids::SECP384R1, 48),
        ec_spki(oids::SECP521R1, 66),
    );
    let (msg, sig) = (b"signed octets".as_slice(), [0x30, 0x03, 0x02, 0x01, 0x01]);

    // RSASSA-PSS: unsupported with every parameter shape (absent, NULL, an empty SEQUENCE, the usual SHA-256 shape),
    // whichever key, and never accepted.
    let pss_sha256_params = seq(&[
        &tlv(0xA0, &seq(&[&oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1])])),
        &tlv(0xA2, &tlv(0x02, &[0x20])),
    ]);
    for params in [
        None,
        Some([0x05, 0x00].as_slice()),
        Some([0x30, 0x00].as_slice()),
        Some(pss_sha256_params.as_slice()),
    ] {
        let a = alg(oids::ID_RSASSA_PSS, params);
        for spki in [&rsa, &p256] {
            for v in [STRICT, LEGACY] {
                assert_eq!(
                    verdict(v, spki, &a, msg, &sig),
                    Verdict::Unsupported,
                    "PSS {params:?}"
                );
            }
        }
    }

    // P-521: its own pair, ecdsa-with-SHA512, is mapped (tlskit builds secp521r1 since 2026-12-05); the stand-in
    // key of this test is on no curve, so it is rejected, and `wycheproof.rs` shows the 191 valid vectors accepted.
    // The other mapped ECDSA identifiers over a P-521 key reach sigverify, which cannot use the key for a P-256 or
    // P-384 scheme; in no case is anything accepted.
    for v in [STRICT, LEGACY] {
        assert_eq!(
            verdict(v, &p521, &alg(oids::ECDSA_WITH_SHA512, None), msg, &sig),
            Verdict::Rejected
        );
        // SHA-256 and SHA-384 on a P-521 key are hashes weaker than the curve: strict policy refuses them as
        // unsupported; the legacy policy lets them reach the key, which those schemes cannot use: rejected. Never accepted.
        for arcs in [oids::ECDSA_WITH_SHA256, oids::ECDSA_WITH_SHA384] {
            let want = if v.allow_legacy {
                Verdict::Rejected
            } else {
                Verdict::Unsupported
            };
            assert_eq!(verdict(v, &p521, &alg(arcs, None), msg, &sig), want);
        }
    }
    // A mapped algorithm on a key of another curve than its scheme names is not accepted: SHA-256 on a P-384 key is
    // refused by sigverify as a hash weaker than the curve (unsupported, as the 190 vectors of `wycheproof.rs`);
    // SHA-384 on a P-256 key reaches the key, whose stand-in point is on no curve (rejected).
    assert_eq!(
        verdict(
            STRICT,
            &p384,
            &alg(oids::ECDSA_WITH_SHA256, None),
            msg,
            &sig
        ),
        Verdict::Unsupported
    );
    assert_eq!(
        verdict(
            STRICT,
            &p256,
            &alg(oids::ECDSA_WITH_SHA384, None),
            msg,
            &sig
        ),
        Verdict::Rejected
    );

    // EdDSA: unsupported as the signature algorithm and as the key, with any identifier.
    let ed25519 = okp_spki(oids::ID_ED25519, 32);
    let ed448 = okp_spki(oids::ID_ED448, 57);
    for (spki, arcs) in [
        (&ed25519, oids::ID_ED25519),
        (&ed448, oids::ID_ED448),
        (&ed25519, oids::ECDSA_WITH_SHA256),
        (&ed448, oids::SHA256_WITH_RSA_ENCRYPTION),
    ] {
        for v in [STRICT, LEGACY] {
            assert_eq!(
                verdict(v, spki, &alg(arcs, None), msg, &[0u8; 64]),
                Verdict::Unsupported
            );
        }
    }

    // Weak hashes stay unsupported even under the legacy switch.
    for arcs in [oids::MD2_WITH_RSA_ENCRYPTION, oids::MD5_WITH_RSA_ENCRYPTION] {
        assert_eq!(
            verdict(LEGACY, &rsa, &alg(arcs, Some(&[0x05, 0x00])), msg, &sig),
            Verdict::Unsupported
        );
    }

    // A mapped algorithm over a key of a family it does not belong to: unsupported (no scheme can carry the pair).
    assert_eq!(
        verdict(
            STRICT,
            &p256,
            &alg(oids::SHA256_WITH_RSA_ENCRYPTION, Some(&[0x05, 0x00])),
            msg,
            &sig
        ),
        Verdict::Unsupported
    );
    assert_eq!(
        verdict(STRICT, &rsa, &alg(oids::ECDSA_WITH_SHA256, None), msg, &sig),
        Verdict::Unsupported
    );

    // A mapped pair with a key that is well formed and a signature that does not verify: rejected, not unsupported.
    assert_eq!(
        verdict(
            STRICT,
            &rsa,
            &alg(oids::SHA256_WITH_RSA_ENCRYPTION, Some(&[0x05, 0x00])),
            msg,
            &[0u8; 256]
        ),
        Verdict::Rejected
    );
    // An RSAPublicKey that does not decode is rejected, not unsupported.
    let broken = seq(&[
        &seq(&[&oid(oids::RSA_ENCRYPTION), &[0x05, 0x00]]),
        &bit_string(&[0x30, 0x02, 0x05, 0x00]),
    ]);
    assert_eq!(
        verdict(
            STRICT,
            &broken,
            &alg(oids::SHA256_WITH_RSA_ENCRYPTION, Some(&[0x05, 0x00])),
            msg,
            &sig
        ),
        Verdict::Rejected
    );

    // SHA-1 under the strict policy: unsupported even when the signature is a genuine one (RFC 5280 C.1's own).
    let c1 = std::fs::read(format!(
        "{}/../../tests/data/rfc5280/c1.der",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let cert = CertView::read(&c1, &Policy::STRICT).unwrap();
    let key = WorkingKey::from_spki(cert.spki());
    let request = SignatureRequest {
        key: &key,
        signature_algorithm: cert.signature_algorithm(),
        signed: cert.tbs_der(),
        signature: cert.signature().unwrap(),
    };
    assert_eq!(STRICT.verify(&request), Verdict::Unsupported);
    assert_eq!(LEGACY.verify(&request), Verdict::Accepted);
    // And a corrupted one under the legacy switch is rejected, not unsupported.
    let mut flipped = request.signature.to_vec();
    flipped[0] ^= 0x01;
    assert_eq!(
        LEGACY.verify(&SignatureRequest {
            signature: &flipped,
            ..request
        }),
        Verdict::Rejected
    );
}
