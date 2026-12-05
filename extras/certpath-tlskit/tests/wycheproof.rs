//! Project Wycheproof signature vectors through the verifier adapter, and only through it: Wycheproof carries no X.509
//! path vectors, so `certpath::validate` has nothing to run them against.
//!
//! The data is `tlskit`'s transcription (tab-separated text, Apache-2.0, provenance and the conversion in its
//! `tests/data/wycheproof/README.md`), read in place from the sibling checkout and copied nowhere. Each vector becomes
//! the `SignatureRequest` a path validation would hand the verifier: a `SubjectPublicKeyInfo` built from the group's
//! key, the `AlgorithmIdentifier` of the matching X.509 signature algorithm, the message as the signed octets and the
//! signature value. The adapter supports `sha{256,384,512}WithRSAEncryption`, `ecdsa-with-SHA256` on P-256 and
//! `ecdsa-with-SHA384` on P-384 (`certpath_tlskit::scheme_of`); the other Wycheproof files that belong to X.509
//! algorithm identifiers are run to show they are refused and never accepted. `docs/notes/conformance.md` lists them.
//!
//! `acceptable` cases carry no required answer (they are legacy encodings the specification neither requires nor
//! forbids): they are counted and the answer recorded, not asserted.

use std::collections::HashMap;
use std::path::PathBuf;

use certpath::{SignatureRequest, SignatureVerifier, Verdict, WorkingKey};
use certpath_tlskit::TlskitVerifier;
use x509kit::oids;
use x509kit::{AlgorithmIdentifier, SubjectPublicKeyInfo};

fn read(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tlskit/tests/data/wycheproof")
        .join(format!("{name}.txt"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex {s:?}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// A minimal DER writer for the key and algorithm structures of the test (the library has no encoder).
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

fn der_uint(magnitude: &[u8]) -> Vec<u8> {
    let start = magnitude
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(magnitude.len() - 1);
    let m = &magnitude[start..];
    let mut c = Vec::new();
    if m[0] & 0x80 != 0 {
        c.push(0);
    }
    c.extend(m);
    tlv(0x02, &c)
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn rsa_spki(n: &[u8], e: &[u8]) -> Vec<u8> {
    let key = seq(&[&der_uint(n), &der_uint(e)]);
    let mut bits = vec![0u8];
    bits.extend(key);
    seq(&[
        &seq(&[&oid(oids::RSA_ENCRYPTION), &[0x05, 0x00]]),
        &tlv(0x03, &bits),
    ])
}

fn ec_spki(curve: &[u64], wx: &[u8], wy: &[u8], len: usize) -> Vec<u8> {
    let pad = |v: &[u8]| {
        let mut o = vec![0u8; len - v.len()];
        o.extend(v);
        o
    };
    let mut point = vec![0x00, 0x04];
    point.extend(pad(wx));
    point.extend(pad(wy));
    seq(&[
        &seq(&[&oid(oids::ID_EC_PUBLIC_KEY), &oid(curve)]),
        &tlv(0x03, &point),
    ])
}

fn alg(arcs: &[u64], null_params: bool) -> Vec<u8> {
    if null_params {
        seq(&[&oid(arcs), &[0x05, 0x00]])
    } else {
        seq(&[&oid(arcs)])
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
struct Tally {
    valid: usize,
    invalid: usize,
    acceptable: usize,
    /// Accepted by the adapter, of the valid ones.
    valid_accepted: usize,
    /// Of the invalid ones: refused as `Rejected`, and as `Unsupported`.
    invalid_rejected: usize,
    invalid_unsupported: usize,
    acceptable_accepted: usize,
}

/// How one file maps to X.509: the key from a group, and the signature algorithm identifier.
struct Mapping {
    key: fn(&HashMap<&str, &str>) -> Vec<u8>,
    algorithm: Vec<u8>,
}

fn run_file(name: &str, hash: &str, map: &Mapping) -> Tally {
    let text = read(name);
    let verifier = TlskitVerifier::default();
    let alg_der = map.algorithm.clone();
    let alg = AlgorithmIdentifier::decode(&alg_der).unwrap();
    let mut spki_der: Option<Vec<u8>> = None;
    let mut tally = Tally::default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("@group ") {
            let group: HashMap<&str, &str> = rest
                .split(' ')
                .filter_map(|kv| kv.split_once('='))
                .collect();
            assert_eq!(group["sha"], hash, "{name}: unexpected hash in a group");
            spki_der = Some((map.key)(&group));
            continue;
        }
        if line.starts_with('@') || line.is_empty() {
            continue;
        }
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 6, "{name}: {line}");
        let (tc, result, flags, msg, sig) = (c[0], c[1], c[2], unhex(c[3]), unhex(c[4]));
        let spki =
            SubjectPublicKeyInfo::decode(spki_der.as_deref().expect("a group precedes its cases"))
                .unwrap_or_else(|e| panic!("{name}: key: {e:?}"));
        let key = WorkingKey::from_spki(spki);
        let request = SignatureRequest {
            key: &key,
            signature_algorithm: alg,
            signed: &msg,
            signature: &sig,
        };
        let got = verifier.verify(&request);
        let id = format!("{name} tcId {tc} [{flags}] ({result})");
        match result {
            "valid" => {
                tally.valid += 1;
                assert_eq!(got, Verdict::Accepted, "{id}");
                tally.valid_accepted += 1;
            }
            "invalid" => {
                tally.invalid += 1;
                match got {
                    Verdict::Accepted => panic!("{id}: an invalid signature was accepted"),
                    Verdict::Rejected => tally.invalid_rejected += 1,
                    _ => tally.invalid_unsupported += 1,
                }
            }
            "acceptable" => {
                tally.acceptable += 1;
                tally.acceptable_accepted += usize::from(got == Verdict::Accepted);
            }
            other => panic!("{id}: result {other}"),
        }
    }
    tally
}

fn rsa_key(g: &HashMap<&str, &str>) -> Vec<u8> {
    rsa_spki(&unhex(g["n"]), &unhex(g["e"]))
}

fn ec_key(curve: &'static [u64], len: usize) -> impl Fn(&HashMap<&str, &str>) -> Vec<u8> {
    move |g| ec_spki(curve, &unhex(g["wx"]), &unhex(g["wy"]), len)
}

/// The expected tally of a file the adapter supports: every valid vector accepted, every invalid one rejected.
fn supported(valid: usize, invalid: usize, acceptable: usize) -> Tally {
    Tally {
        valid,
        invalid,
        acceptable,
        valid_accepted: valid,
        invalid_rejected: invalid,
        invalid_unsupported: 0,
        acceptable_accepted: 0,
    }
}

#[test]
fn rsa_pkcs1_signatures_through_the_adapter() {
    for (file, hash, algorithm, want) in [
        (
            "rsa_signature_2048_sha256_test",
            "SHA-256",
            oids::SHA256_WITH_RSA_ENCRYPTION,
            supported(9, 249, 1),
        ),
        (
            "rsa_signature_3072_sha384_test",
            "SHA-384",
            oids::SHA384_WITH_RSA_ENCRYPTION,
            supported(7, 135, 1),
        ),
        (
            "rsa_signature_4096_sha512_test",
            "SHA-512",
            oids::SHA512_WITH_RSA_ENCRYPTION,
            supported(7, 96, 1),
        ),
    ] {
        let map = Mapping {
            key: rsa_key,
            algorithm: alg(algorithm, true),
        };
        assert_eq!(run_file(file, hash, &map), want, "{file}");
    }
}

#[test]
fn ecdsa_signatures_through_the_adapter() {
    let p256 = Mapping {
        key: |g| ec_key(oids::SECP256R1, 32)(g),
        algorithm: alg(oids::ECDSA_WITH_SHA256, false),
    };
    assert_eq!(
        run_file("ecdsa_secp256r1_sha256_test", "SHA-256", &p256),
        supported(132, 176, 0)
    );
    // ecdsa-with-SHA512 on a P-256 key is a valid X.509 pairing now that `ecdsa-with-SHA512` maps to
    // `ecdsa_secp521r1_sha512` (the key's curve decides, as for the other ECDSA identifiers).
    let p256_sha512 = Mapping {
        key: |g| ec_key(oids::SECP256R1, 32)(g),
        algorithm: alg(oids::ECDSA_WITH_SHA512, false),
    };
    assert_eq!(
        run_file("ecdsa_secp256r1_sha512_test", "SHA-512", &p256_sha512),
        supported(188, 80, 0)
    );
    let p521 = Mapping {
        key: |g| ec_key(oids::SECP521R1, 66)(g),
        algorithm: alg(oids::ECDSA_WITH_SHA512, false),
    };
    assert_eq!(
        run_file("ecdsa_secp521r1_sha512_test", "SHA-512", &p521),
        supported(191, 175, 0)
    );
    let p384 = Mapping {
        key: |g| ec_key(oids::SECP384R1, 48)(g),
        algorithm: alg(oids::ECDSA_WITH_SHA384, false),
    };
    assert_eq!(
        run_file("ecdsa_secp384r1_sha384_test", "SHA-384", &p384),
        supported(155, 176, 0)
    );
}

/// The files whose X.509 algorithm the adapter cannot express: the adapter answers `Unsupported` where it can name no
/// scheme, and never accepts. (`valid_accepted` is asserted separately below because `run_file` insists that a valid
/// vector is accepted.)
fn run_unsupported(name: &str, hash: &str, map: &Mapping) -> (usize, usize) {
    let text = read(name);
    let verifier = TlskitVerifier::default();
    let alg_der = map.algorithm.clone();
    let alg = AlgorithmIdentifier::decode(&alg_der).unwrap();
    let (mut cases, mut unsupported) = (0, 0);
    let mut spki_der: Option<Vec<u8>> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("@group ") {
            let group: HashMap<&str, &str> = rest
                .split(' ')
                .filter_map(|kv| kv.split_once('='))
                .collect();
            assert_eq!(group["sha"], hash);
            spki_der = Some((map.key)(&group));
            continue;
        }
        if line.starts_with('@') || line.is_empty() {
            continue;
        }
        let c: Vec<&str> = line.split('\t').collect();
        let (msg, sig) = (unhex(c[3]), unhex(c[4]));
        let key = WorkingKey::from_spki(
            SubjectPublicKeyInfo::decode(spki_der.as_deref().expect("a group precedes its cases"))
                .unwrap(),
        );
        let request = SignatureRequest {
            key: &key,
            signature_algorithm: alg,
            signed: &msg,
            signature: &sig,
        };
        let got = verifier.verify(&request);
        assert_ne!(got, Verdict::Accepted, "{name} tcId {}: accepted", c[0]);
        cases += 1;
        unsupported += usize::from(got == Verdict::Unsupported);
    }
    (cases, unsupported)
}

#[test]
fn files_the_adapter_cannot_express_are_never_accepted() {
    // A SHA-256 signature on a P-384 key: no scheme of `sigverify` carries it (a hash weaker than the curve).
    let p384_sha256 = Mapping {
        key: |g| ec_key(oids::SECP384R1, 48)(g),
        algorithm: alg(oids::ECDSA_WITH_SHA256, false),
    };
    let got2 = run_unsupported("ecdsa_secp384r1_sha256_test", "SHA-256", &p384_sha256);
    assert_eq!(got2, (190, 190));
    // RSASSA-PSS (its parameters are not read by the adapter): every vector, valid ones included, is `Unsupported`.
    let pss = Mapping {
        key: rsa_key,
        algorithm: alg(oids::ID_RSASSA_PSS, false),
    };
    let got3 = run_unsupported("rsa_pss_2048_sha256_mgf1_32_test", "SHA-256", &pss);
    assert_eq!(got3, (81, 81));
}
