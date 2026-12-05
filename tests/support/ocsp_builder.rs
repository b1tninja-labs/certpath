//! A small DER writer for OCSP responses (RFC 6960 4.2.1, B.2), built on the writer in `tests/common/mod.rs`. Dummy
//! signatures: the verifier in the test decides by table. Not the library's encoder (it has none).
#![allow(dead_code, clippy::must_use_candidate, clippy::missing_panics_doc)]

use super::common::{cat, generalized, octets, oid, seq, tlv};

pub const ID_BASIC: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 1];
pub const ID_NONCE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 2];
pub const ID_CRL: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 3];
pub const ID_NOCHECK: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 5];
pub const ID_EXTENDED_REVOKE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 9];
pub const ID_KP_OCSP_SIGNING: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 9];
pub const ID_KP_SERVER_AUTH: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
pub const ID_ANY_EKU: &[u64] = &[2, 5, 29, 37, 0];
pub const SHA1: &[u64] = &[1, 3, 14, 3, 2, 26];
pub const SHA256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
pub const MD5: &[u64] = &[1, 2, 840, 113_549, 2, 5];
pub const ID_ALG_UNSIGNED: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 6, 36];

/// `AlgorithmIdentifier` with absent parameters.
pub fn alg(arcs: &[u64]) -> Vec<u8> {
    seq(&[&oid(arcs)])
}

/// `AlgorithmIdentifier` with `NULL` parameters.
pub fn alg_null(arcs: &[u64]) -> Vec<u8> {
    seq(&[&oid(arcs), &[5, 0]])
}

/// A `CertID` from its parts; `hash` is the whole `AlgorithmIdentifier`, `serial` the INTEGER contents.
pub fn cert_id(hash: &[u8], name_hash: &[u8], key_hash: &[u8], serial: &[u8]) -> Vec<u8> {
    seq(&[
        hash,
        &octets(name_hash),
        &octets(key_hash),
        &tlv(0x02, serial),
    ])
}

pub fn good() -> Vec<u8> {
    vec![0x80, 0x00]
}

pub fn unknown() -> Vec<u8> {
    vec![0x82, 0x00]
}

/// `revoked [1] IMPLICIT RevokedInfo`, with an optional `CRLReason` value.
pub fn revoked(time: &str, reason: Option<u8>) -> Vec<u8> {
    let when = generalized(time);
    match reason {
        Some(r) => tlv(0xa1, &cat(&[&when, &tlv(0xa0, &tlv(0x0a, &[r]))])),
        None => tlv(0xa1, &when),
    }
}

/// A `SingleResponse`. `next` and `extensions` are included when given.
pub fn single(
    id: &[u8],
    status: &[u8],
    this: &[u8],
    next: Option<&[u8]>,
    extensions: Option<&[u8]>,
) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = vec![id.to_vec(), status.to_vec(), this.to_vec()];
    if let Some(n) = next {
        parts.push(tlv(0xa0, n));
    }
    if let Some(e) = extensions {
        parts.push(tlv(0xa1, e));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

/// `Extensions`: a sequence of the given extensions.
pub fn extensions(list: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = list.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

/// The nonce extension, `extnValue` the DER `OCTET STRING` of the nonce (RFC 9654 2.1 example).
pub fn nonce_ext(nonce: &[u8], critical: bool) -> Vec<u8> {
    super::common::ext(ID_NONCE, critical, &octets(nonce))
}

/// `ResponderID byName [1]`.
pub fn by_name(name: &[u8]) -> Vec<u8> {
    tlv(0xa1, name)
}

/// `ResponderID byKey [2]`.
pub fn by_key(hash: &[u8]) -> Vec<u8> {
    tlv(0xa2, &octets(hash))
}

/// A `ResponseData`; `version` is the whole `[0] EXPLICIT` element when given.
pub fn response_data(
    version: Option<&[u8]>,
    responder: &[u8],
    produced: &[u8],
    singles: &[Vec<u8>],
    extensions: Option<&[u8]>,
) -> Vec<u8> {
    let refs: Vec<&[u8]> = singles.iter().map(Vec::as_slice).collect();
    let list = seq(&refs);
    let mut parts: Vec<&[u8]> = Vec::new();
    if let Some(v) = version {
        parts.push(v);
    }
    parts.extend([responder, produced, list.as_slice()]);
    let ext;
    if let Some(e) = extensions {
        ext = tlv(0xa1, e);
        parts.push(&ext);
    }
    seq(&parts)
}

/// A `BasicOCSPResponse`; `signature` is the BIT STRING contents (the unused-bits octet first).
pub fn basic(tbs: &[u8], sig_alg: &[u8], signature: &[u8], certs: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let list = tlv(0xa0, &seq(&refs));
    let sig = tlv(0x03, signature);
    if certs.is_empty() {
        seq(&[tbs, sig_alg, &sig])
    } else {
        seq(&[tbs, sig_alg, &sig, &list])
    }
}

/// An `OCSPResponse` with a response of `kind` holding `basic`.
pub fn ocsp_response(status: u8, bytes: Option<(&[u64], &[u8])>) -> Vec<u8> {
    let st = tlv(0x0a, &[status]);
    match bytes {
        None => seq(&[&st]),
        Some((kind, body)) => {
            let rb = seq(&[&oid(kind), &octets(body)]);
            seq(&[&st, &tlv(0xa0, &rb)])
        }
    }
}
