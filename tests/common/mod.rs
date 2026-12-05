//! Shared test support: a small DER writer that builds certificates with exactly the fields and extensions a test
//! needs (dummy signatures: the verifiers below stand in for cryptography), the OpenSSL-generated fixtures under
//! `tests/data/chains`, and verifiers that record or decide by table. Not the library's encoder (it has none).
#![allow(dead_code, clippy::missing_panics_doc, clippy::must_use_candidate)]

use std::cell::RefCell;
use std::collections::HashMap;

use certpath::{
    AssumeNotRevoked, Error, Inputs, Output, SignatureRequest, SignatureVerifier, TrustAnchor,
    Verdict, validate,
};
use x509kit::SubjectPublicKeyInfo;

/// 2027-01-01T00:00:00Z, inside every fixture's 2026 to 2036 validity.
pub const T2027: i64 = 1_798_761_600;

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 128 {
        out.push(u8::try_from(n).unwrap());
    } else if n < 256 {
        out.extend([0x81, u8::try_from(n).unwrap()]);
    } else {
        out.extend([
            0x82,
            u8::try_from(n >> 8).unwrap(),
            u8::try_from(n & 0xff).unwrap(),
        ]);
    }
    out.extend_from_slice(content);
    out
}

pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &cat(parts))
}

pub fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &cat(parts))
}

pub fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = vec![u8::try_from(arcs[0] * 40 + arcs[1]).unwrap()];
    for &a in &arcs[2..] {
        let mut groups = vec![u8::try_from(a & 0x7f).unwrap()];
        let mut v = a >> 7;
        while v > 0 {
            groups.push(u8::try_from(v & 0x7f).unwrap() | 0x80);
            v >>= 7;
        }
        groups.reverse();
        body.extend(groups);
    }
    tlv(0x06, &body)
}

pub fn octets(bytes: &[u8]) -> Vec<u8> {
    tlv(0x04, bytes)
}

pub fn integer(v: u8) -> Vec<u8> {
    tlv(0x02, &[v])
}

pub const CN: &[u64] = &[2, 5, 4, 3];
pub const ORG: &[u64] = &[2, 5, 4, 10];
pub const DC: &[u64] = &[0, 9, 2342, 19_200_300, 100, 1, 25];
pub const PRINTABLE: u8 = 0x13;
pub const UTF8: u8 = 0x0c;
pub const IA5: u8 = 0x16;

/// One attribute `SEQUENCE { type, value }`.
pub fn attr(arcs: &[u64], tag: u8, text: &str) -> Vec<u8> {
    seq(&[&oid(arcs), &tlv(tag, text.as_bytes())])
}

/// A name of single-attribute RDNs, in order.
pub fn name(attrs: &[Vec<u8>]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = attrs.iter().map(|a| set(&[a])).collect();
    let refs: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

/// `CN=text` as a printable string.
pub fn cn(text: &str) -> Vec<u8> {
    name(&[attr(CN, PRINTABLE, text)])
}

pub fn utc(s: &str) -> Vec<u8> {
    tlv(0x17, s.as_bytes())
}

pub fn generalized(s: &str) -> Vec<u8> {
    tlv(0x18, s.as_bytes())
}

/// An Ed25519 `SubjectPublicKeyInfo` whose 32 key octets are all `fill`: structure only, never verified.
pub fn spki(fill: u8) -> Vec<u8> {
    let mut bits = vec![0u8];
    bits.extend([fill; 32]);
    seq(&[&seq(&[&oid(&[1, 3, 101, 112])]), &tlv(0x03, &bits)])
}

/// An extension `SEQUENCE { extnID, critical?, extnValue }`.
pub fn ext(arcs: &[u64], critical: bool, value: &[u8]) -> Vec<u8> {
    if critical {
        seq(&[&oid(arcs), &tlv(0x01, &[0xff]), &octets(value)])
    } else {
        seq(&[&oid(arcs), &octets(value)])
    }
}

pub const ID_BASIC_CONSTRAINTS: &[u64] = &[2, 5, 29, 19];
pub const ID_KEY_USAGE: &[u64] = &[2, 5, 29, 15];
pub const ID_EXT_KEY_USAGE: &[u64] = &[2, 5, 29, 37];
pub const ID_NAME_CONSTRAINTS: &[u64] = &[2, 5, 29, 30];

pub fn basic_constraints(ca: bool, path_len: Option<u8>) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if ca {
        parts.push(tlv(0x01, &[0xff]));
    }
    if let Some(p) = path_len {
        parts.push(integer(p));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

/// `keyUsage` with the listed bit numbers set (0 to 7 only).
pub fn key_usage(bits: &[u8]) -> Vec<u8> {
    let mut byte = 0u8;
    for b in bits {
        byte |= 0x80 >> b;
    }
    let unused = byte.trailing_zeros().min(7);
    tlv(0x03, &[u8::try_from(unused).unwrap(), byte])
}

/// A certificate under construction. Every field has a plain default.
#[derive(Clone)]
pub struct Builder {
    pub version3: bool,
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    pub not_before: Vec<u8>,
    pub not_after: Vec<u8>,
    pub spki: Vec<u8>,
    pub exts: Vec<Vec<u8>>,
    pub inner_alg: Vec<u8>,
    pub outer_alg: Vec<u8>,
    pub signature: Vec<u8>,
    pub serial: u8,
}

pub fn ed25519_alg() -> Vec<u8> {
    seq(&[&oid(&[1, 3, 101, 112])])
}

impl Builder {
    pub fn new(issuer: &str, subject: &str, key_fill: u8) -> Self {
        Self {
            version3: true,
            issuer: cn(issuer),
            subject: cn(subject),
            not_before: utc("260101000000Z"),
            not_after: utc("360101000000Z"),
            spki: spki(key_fill),
            exts: Vec::new(),
            inner_alg: ed25519_alg(),
            outer_alg: ed25519_alg(),
            signature: vec![0xAA; 64],
            serial: 1,
        }
    }

    pub fn ca(mut self, path_len: Option<u8>) -> Self {
        self.exts.push(ext(
            ID_BASIC_CONSTRAINTS,
            true,
            &basic_constraints(true, path_len),
        ));
        self.exts.push(ext(ID_KEY_USAGE, true, &key_usage(&[5])));
        self
    }

    pub fn with(mut self, extension: Vec<u8>) -> Self {
        self.exts.push(extension);
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let version = tlv(0xa0, &integer(2));
        let serial = integer(self.serial);
        let validity = seq(&[&self.not_before, &self.not_after]);
        let ext_list;
        let mut parts: Vec<&[u8]> = Vec::new();
        if self.version3 {
            parts.push(&version);
        }
        parts.extend([
            serial.as_slice(),
            &self.inner_alg,
            &self.issuer,
            &validity,
            &self.subject,
            &self.spki,
        ]);
        if self.version3 && !self.exts.is_empty() {
            let refs: Vec<&[u8]> = self.exts.iter().map(Vec::as_slice).collect();
            ext_list = tlv(0xa3, &seq(&refs));
            parts.push(&ext_list);
        }
        let tbs = seq(&parts);
        let mut sig = vec![0u8];
        sig.extend(&self.signature);
        seq(&[&tbs, &self.outer_alg, &tlv(0x03, &sig)])
    }
}

/// An OpenSSL-generated fixture from `tests/data/chains`.
pub fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/data/chains/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn anchor_of(cert_der: &[u8]) -> TrustAnchor<'_> {
    let view = certpath::CertView::read(cert_der, &x509kit::Policy::STRICT)
        .expect("anchor certificate reads");
    TrustAnchor::from_certificate(&view)
}

/// Accepts everything.
pub struct AcceptAll;

impl SignatureVerifier for AcceptAll {
    fn verify(&self, _: &SignatureRequest<'_>) -> Verdict {
        Verdict::Accepted
    }
}

/// What a verifier was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub key_spki: Vec<u8>,
    pub signed: Vec<u8>,
    pub signature: Vec<u8>,
    pub algorithm: Vec<u8>,
}

/// Accepts everything and records each request.
#[derive(Default)]
pub struct Recording {
    pub seen: RefCell<Vec<Seen>>,
}

impl SignatureVerifier for Recording {
    fn verify(&self, r: &SignatureRequest<'_>) -> Verdict {
        self.seen.borrow_mut().push(Seen {
            key_spki: r.key.spki.encoding.to_vec(),
            signed: r.signed.to_vec(),
            signature: r.signature.to_vec(),
            algorithm: r.signature_algorithm.encoding.to_vec(),
        });
        Verdict::Accepted
    }
}

/// Stands in for cryptography on a known set of certificates: a signature is accepted exactly when the request is
/// the recorded one (same signed octets, same signature, same signer key). Anything else is rejected.
#[derive(Default)]
pub struct Table {
    /// signed octets -> (signature, signer SPKI encoding)
    pub entries: HashMap<Vec<u8>, (Vec<u8>, Vec<u8>)>,
}

impl Table {
    /// Record that `cert_der` is signed by the key of `signer_der`.
    pub fn add(&mut self, cert_der: &[u8], signer_der: &[u8]) {
        let policy = x509kit::Policy::STRICT;
        let cert = certpath::CertView::read(cert_der, &policy).unwrap();
        let signer = certpath::CertView::read(signer_der, &policy).unwrap();
        self.entries.insert(
            cert.tbs_der().to_vec(),
            (
                cert.signature().unwrap().to_vec(),
                signer.spki().encoding.to_vec(),
            ),
        );
    }
}

impl SignatureVerifier for Table {
    fn verify(&self, r: &SignatureRequest<'_>) -> Verdict {
        match self.entries.get(r.signed) {
            Some((sig, key)) if sig == r.signature && key == r.key.spki.encoding => {
                Verdict::Accepted
            }
            _ => Verdict::Rejected,
        }
    }
}

/// The table for a chain `anchor, c0, c1, ...` where each certificate is signed by the one before it.
pub fn table_for(anchor_der: &[u8], path: &[&[u8]]) -> Table {
    let mut t = Table::default();
    let mut signer = anchor_der;
    for c in path {
        t.add(c, signer);
        signer = c;
    }
    t
}

/// Validate with `AssumeNotRevoked` at `time`.
pub fn run<'a>(
    path: &[&'a [u8]],
    anchor: &TrustAnchor<'a>,
    time: i64,
    verifier: &dyn SignatureVerifier,
) -> Result<Output<'a>, Error> {
    validate(
        path,
        anchor,
        &Inputs::new(time),
        verifier,
        &AssumeNotRevoked,
    )
}

/// The anchor made from a bare name and key, as a caller holding only those would.
pub fn anchor_from_parts<'a>(name_der: &'a [u8], spki_der: &'a [u8]) -> TrustAnchor<'a> {
    let n = x509kit::Name::decode(name_der, &x509kit::Policy::STRICT).unwrap();
    TrustAnchor::new(n, SubjectPublicKeyInfo::decode(spki_der).unwrap())
}
