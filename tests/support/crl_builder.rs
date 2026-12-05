//! A small DER writer for CRLs and the certificate extensions that point at them, built on the writer in
//! `tests/common/mod.rs`. Dummy signatures: the verifier in the test decides by table. Not the library's encoder.
#![allow(dead_code, clippy::must_use_candidate, clippy::missing_panics_doc)]

use super::common::{cat, generalized, integer, octets, oid, seq, tlv, utc};

pub const ID_CE_CRL_NUMBER: &[u64] = &[2, 5, 29, 20];
pub const ID_CE_DELTA_CRL_INDICATOR: &[u64] = &[2, 5, 29, 27];
pub const ID_CE_IDP: &[u64] = &[2, 5, 29, 28];
pub const ID_CE_FRESHEST_CRL: &[u64] = &[2, 5, 29, 46];
pub const ID_CE_CRL_DISTRIBUTION_POINTS: &[u64] = &[2, 5, 29, 31];
pub const ID_CE_AKI: &[u64] = &[2, 5, 29, 35];
pub const ID_CE_REASON: &[u64] = &[2, 5, 29, 21];
pub const ID_CE_INVALIDITY: &[u64] = &[2, 5, 29, 24];
pub const ID_CE_CERT_ISSUER: &[u64] = &[2, 5, 29, 29];
pub const ID_CE_NO_REV_AVAIL: &[u64] = &[2, 5, 29, 56];
pub const ID_OCSP_NOCHECK: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 5];

/// An extension `SEQUENCE { extnID, critical?, extnValue }` (the same as `common::ext`, repeated to keep this file
/// self-contained about criticality of a `FALSE` default).
pub fn ext(arcs: &[u64], critical: bool, value: &[u8]) -> Vec<u8> {
    super::common::ext(arcs, critical, value)
}

/// An unsigned `INTEGER` of any length (big-endian magnitude, a leading zero octet added when needed).
pub fn big_int(magnitude: &[u8]) -> Vec<u8> {
    let mut m: Vec<u8> = magnitude.to_vec();
    while m.len() > 1 && m[0] == 0 {
        m.remove(0);
    }
    if m[0] & 0x80 != 0 {
        m.insert(0, 0);
    }
    tlv(0x02, &m)
}

pub fn crl_number(n: u64) -> Vec<u8> {
    ext(ID_CE_CRL_NUMBER, false, &big_int(&n.to_be_bytes()))
}

pub fn delta_indicator(base: u64) -> Vec<u8> {
    ext(
        ID_CE_DELTA_CRL_INDICATOR,
        true,
        &big_int(&base.to_be_bytes()),
    )
}

/// `authorityKeyIdentifier` with a key identifier of `id` repeated.
pub fn aki(id: u8) -> Vec<u8> {
    ext(ID_CE_AKI, false, &seq(&[&tlv(0x80, &[id; 20])]))
}

/// A `GeneralName` `uniformResourceIdentifier`.
pub fn uri_name(s: &str) -> Vec<u8> {
    tlv(0x86, s.as_bytes())
}

/// A `GeneralName` `directoryName` of a complete encoded `Name`.
pub fn dir_name(name: &[u8]) -> Vec<u8> {
    tlv(0xa4, name)
}

/// `DistributionPointName` `fullName [0]` of the given general names (already encoded).
pub fn full_name(names: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    tlv(0xa0, &cat(&refs))
}

/// `ReasonFlags` with the listed bits set (bits 1 to 8).
pub fn reason_flags(bits: &[u8]) -> Vec<u8> {
    let mut two = [0u8; 2];
    for b in bits {
        two[usize::from(*b / 8)] |= 0x80 >> (b % 8);
    }
    let (len, last) = if two[1] == 0 {
        (1, two[0])
    } else {
        (2, two[1])
    };
    let unused = last.trailing_zeros().min(7);
    let mut content = vec![u8::try_from(unused).unwrap()];
    content.extend_from_slice(&two[..len]);
    content
}

#[derive(Default, Clone)]
pub struct Dp {
    /// An encoded `DistributionPointName` (use [`full_name`]).
    pub name: Option<Vec<u8>>,
    pub reasons: Option<Vec<u8>>,
    /// `cRLIssuer`: encoded general names.
    pub crl_issuer: Option<Vec<Vec<u8>>>,
}

impl Dp {
    pub fn uri(s: &str) -> Self {
        Self {
            name: Some(full_name(&[uri_name(s)])),
            ..Self::default()
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut parts: Vec<Vec<u8>> = Vec::new();
        if let Some(n) = &self.name {
            // [0] DistributionPointName: the CHOICE is tagged explicitly inside [0].
            parts.push(tlv(0xa0, n));
        }
        if let Some(r) = &self.reasons {
            parts.push(tlv(0x81, r));
        }
        if let Some(names) = &self.crl_issuer {
            let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
            parts.push(tlv(0xa2, &cat(&refs)));
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        seq(&refs)
    }
}

pub fn dp_list(dps: &[Dp]) -> Vec<u8> {
    let enc: Vec<Vec<u8>> = dps.iter().map(Dp::encode).collect();
    let refs: Vec<&[u8]> = enc.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

/// The certificate's `cRLDistributionPoints` extension.
pub fn crl_dp_ext(dps: &[Dp]) -> Vec<u8> {
    ext(ID_CE_CRL_DISTRIBUTION_POINTS, false, &dp_list(dps))
}

pub fn freshest_ext(dps: &[Dp]) -> Vec<u8> {
    ext(ID_CE_FRESHEST_CRL, false, &dp_list(dps))
}

/// The `issuingDistributionPoint` extension (critical).
#[allow(clippy::struct_excessive_bools)]
#[derive(Default, Clone)]
pub struct Idp {
    pub name: Option<Vec<u8>>,
    pub only_user: bool,
    pub only_ca: bool,
    pub only_some_reasons: Option<Vec<u8>>,
    pub indirect: bool,
    pub only_attr: bool,
}

impl Idp {
    pub fn encode_value(&self) -> Vec<u8> {
        let mut parts: Vec<Vec<u8>> = Vec::new();
        if let Some(n) = &self.name {
            parts.push(tlv(0xa0, n));
        }
        if self.only_user {
            parts.push(tlv(0x81, &[0xff]));
        }
        if self.only_ca {
            parts.push(tlv(0x82, &[0xff]));
        }
        if let Some(r) = &self.only_some_reasons {
            parts.push(tlv(0x83, r));
        }
        if self.indirect {
            parts.push(tlv(0x84, &[0xff]));
        }
        if self.only_attr {
            parts.push(tlv(0x85, &[0xff]));
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        seq(&refs)
    }

    pub fn ext(&self) -> Vec<u8> {
        ext(ID_CE_IDP, true, &self.encode_value())
    }
}

/// A CRL entry.
#[derive(Clone)]
pub struct Entry {
    pub serial: u64,
    pub date: Vec<u8>,
    pub exts: Vec<Vec<u8>>,
}

impl Entry {
    pub fn new(serial: u64) -> Self {
        Self {
            serial,
            date: utc("261101000000Z"),
            exts: Vec::new(),
        }
    }

    pub fn reason(mut self, code: u8) -> Self {
        self.exts
            .push(ext(ID_CE_REASON, false, &tlv(0x0a, &[code])));
        self
    }

    pub fn invalidity(mut self, generalized_time: &str) -> Self {
        self.exts
            .push(ext(ID_CE_INVALIDITY, false, &generalized(generalized_time)));
        self
    }

    /// `certificateIssuer` (critical) naming one directory name.
    pub fn issuer(mut self, name: &[u8]) -> Self {
        self.exts
            .push(ext(ID_CE_CERT_ISSUER, true, &seq(&[&dir_name(name)])));
        self
    }

    pub fn with(mut self, e: Vec<u8>) -> Self {
        self.exts.push(e);
        self
    }

    fn encode(&self) -> Vec<u8> {
        let serial = big_int(&self.serial.to_be_bytes());
        if self.exts.is_empty() {
            seq(&[&serial, &self.date])
        } else {
            let refs: Vec<&[u8]> = self.exts.iter().map(Vec::as_slice).collect();
            seq(&[&serial, &self.date, &seq(&refs)])
        }
    }
}

/// A CRL under construction.
#[derive(Clone)]
pub struct CrlBuilder {
    pub issuer: Vec<u8>,
    pub this_update: Vec<u8>,
    pub next_update: Option<Vec<u8>>,
    pub entries: Vec<Entry>,
    pub exts: Vec<Vec<u8>>,
    pub signature: Vec<u8>,
    /// The signature algorithm identifier, both places; `None` is Ed25519.
    pub alg: Option<Vec<u8>>,
}

impl CrlBuilder {
    /// A CRL by `issuer` (an encoded name), `thisUpdate` 2026-11-01 and `nextUpdate` 2027-11-01: current at
    /// `T2027`, 2027-01-01. Carries cRLNumber 1 and a key identifier extension by default.
    pub fn new(issuer: &[u8]) -> Self {
        Self {
            issuer: issuer.to_vec(),
            this_update: utc("261101000000Z"),
            next_update: Some(utc("271101000000Z")),
            entries: Vec::new(),
            exts: vec![aki(1), crl_number(1)],
            signature: vec![0xCC; 64],
            alg: None,
        }
    }

    pub fn number(mut self, n: u64) -> Self {
        self.exts.retain(|e| !contains(e, ID_CE_CRL_NUMBER));
        self.exts.push(crl_number(n));
        self
    }

    pub fn aki(mut self, id: u8) -> Self {
        self.exts.retain(|e| !contains(e, ID_CE_AKI));
        self.exts.push(aki(id));
        self
    }

    pub fn delta(mut self, number: u64, base: u64) -> Self {
        self = self.number(number);
        self.exts.push(delta_indicator(base));
        self
    }

    pub fn entry(mut self, e: Entry) -> Self {
        self.entries.push(e);
        self
    }

    pub fn ext(mut self, e: Vec<u8>) -> Self {
        self.exts.push(e);
        self
    }

    pub fn idp(self, idp: &Idp) -> Self {
        self.ext(idp.ext())
    }

    pub fn times(mut self, this_update: &str, next_update: Option<&str>) -> Self {
        self.this_update = utc(this_update);
        self.next_update = next_update.map(utc);
        self
    }

    pub fn sig_alg() -> Vec<u8> {
        seq(&[&oid(&[1, 3, 101, 112])])
    }

    fn alg_der(&self) -> Vec<u8> {
        self.alg.clone().unwrap_or_else(Self::sig_alg)
    }

    /// The `tbsCertList` encoding.
    pub fn tbs(&self) -> Vec<u8> {
        let version = integer(1);
        let alg = self.alg_der();
        let entries: Vec<Vec<u8>> = self.entries.iter().map(Entry::encode).collect();
        let entry_refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let revoked = if entries.is_empty() {
            Vec::new()
        } else {
            seq(&entry_refs)
        };
        let ext_refs: Vec<&[u8]> = self.exts.iter().map(Vec::as_slice).collect();
        let exts = if self.exts.is_empty() {
            Vec::new()
        } else {
            tlv(0xa0, &seq(&ext_refs))
        };
        let mut parts: Vec<&[u8]> = vec![&version, &alg, &self.issuer, &self.this_update];
        if let Some(n) = &self.next_update {
            parts.push(n);
        }
        parts.push(&revoked);
        parts.push(&exts);
        seq(&parts)
    }

    /// The complete CRL.
    pub fn build(&self) -> Vec<u8> {
        let tbs = self.tbs();
        let mut sig = vec![0u8];
        sig.extend(&self.signature);
        seq(&[&tbs, &self.alg_der(), &tlv(0x03, &sig)])
    }
}

/// True when an encoded extension names these arcs.
fn contains(ext: &[u8], arcs: &[u64]) -> bool {
    let needle = oid(arcs);
    ext.windows(needle.len()).any(|w| w == needle.as_slice())
}

/// `NULL`, the value of `noRevAvail` and `ocsp-nocheck`.
pub fn null_value() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn octet_wrap(v: &[u8]) -> Vec<u8> {
    octets(v)
}
