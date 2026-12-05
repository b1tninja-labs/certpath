//! Builders for certificates that carry policy extensions, on top of `tests/common`. Shared by `tests/policy.rs` and
//! `tests/robustness.rs`. Policy `pN` is the identifier `1.3.6.1.4.1.99999.1.N`; `any` is anyPolicy.
#![allow(dead_code, clippy::missing_panics_doc, clippy::must_use_candidate)]

use crate::common::{Builder, ext, integer, oid, seq, tlv};

pub const ANY: &[u64] = &[2, 5, 29, 32, 0];
pub const ID_CERT_POLICIES: &[u64] = &[2, 5, 29, 32];
pub const ID_POLICY_MAPPINGS: &[u64] = &[2, 5, 29, 33];
pub const ID_POLICY_CONSTRAINTS: &[u64] = &[2, 5, 29, 36];
pub const ID_INHIBIT_ANY: &[u64] = &[2, 5, 29, 54];
pub const QT_CPS: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 2, 1];
pub const QT_UNOTICE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 2, 2];

/// The arcs of a policy label: `any` or `pN`.
pub fn arcs_of(label: &str) -> Vec<u64> {
    if label == "any" {
        return ANY.to_vec();
    }
    let n: u64 = label.strip_prefix('p').unwrap().parse().unwrap();
    let mut v = vec![1, 3, 6, 1, 4, 1, 99999, 1];
    v.push(n);
    v
}

/// The label of a policy identifier, for the policies `pN` with N below 100 and `any`.
pub fn label_of(o: &certpath::policy::PolicyOid) -> String {
    if o.is_any_policy() {
        return "any".into();
    }
    for n in 0..100u64 {
        let l = format!("p{n}");
        if certpath::policy::PolicyOid::from_arcs(&arcs_of(&l)).as_ref() == Some(o) {
            return l;
        }
    }
    panic!("unlabelled policy {o:?}")
}

/// A CPS pointer qualifier.
pub fn cps(uri: &str) -> Vec<u8> {
    seq(&[&oid(QT_CPS), &tlv(0x16, uri.as_bytes())])
}

/// A user notice qualifier with explicit text.
pub fn unotice(text: &str) -> Vec<u8> {
    seq(&[&oid(QT_UNOTICE), &seq(&[&tlv(0x0c, text.as_bytes())])])
}

/// A qualifier whose identifier is unknown.
pub fn unknown_qualifier() -> Vec<u8> {
    seq(&[&oid(&[1, 3, 6, 1, 4, 1, 99999, 5]), &[0x05, 0x00]])
}

/// One `PolicyInformation`.
pub fn pinfo(label: &str, qualifiers: &[Vec<u8>]) -> Vec<u8> {
    let id = oid(&arcs_of(label));
    if qualifiers.is_empty() {
        seq(&[&id])
    } else {
        let refs: Vec<&[u8]> = qualifiers.iter().map(Vec::as_slice).collect();
        seq(&[&id, &seq(&refs)])
    }
}

/// A `certificatePolicies` extension of policies without qualifiers.
pub fn cpol(labels: &[&str]) -> Vec<u8> {
    let infos: Vec<Vec<u8>> = labels.iter().map(|l| pinfo(l, &[])).collect();
    cpol_infos(&infos, false)
}

/// A `certificatePolicies` extension from encoded `PolicyInformation`s.
pub fn cpol_infos(infos: &[Vec<u8>], critical: bool) -> Vec<u8> {
    let refs: Vec<&[u8]> = infos.iter().map(Vec::as_slice).collect();
    ext(ID_CERT_POLICIES, critical, &seq(&refs))
}

/// A `policyMappings` extension of (issuerDomainPolicy, subjectDomainPolicy) pairs.
pub fn pmap(pairs: &[(&str, &str)]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = pairs
        .iter()
        .map(|(a, b)| seq(&[&oid(&arcs_of(a)), &oid(&arcs_of(b))]))
        .collect();
    let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    ext(ID_POLICY_MAPPINGS, true, &seq(&refs))
}

/// A critical `policyConstraints` extension.
pub fn pcons(require: Option<u8>, inhibit: Option<u8>) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if let Some(r) = require {
        parts.push(tlv(0x80, &[r]));
    }
    if let Some(i) = inhibit {
        parts.push(tlv(0x81, &[i]));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    ext(ID_POLICY_CONSTRAINTS, true, &seq(&refs))
}

/// A critical `inhibitAnyPolicy` extension.
pub fn inhany(n: u8) -> Vec<u8> {
    ext(ID_INHIBIT_ANY, true, &integer(n))
}

/// A certificate with only the given extensions (for driving `PolicyState` directly).
pub fn bare(exts: Vec<Vec<u8>>) -> Vec<u8> {
    let mut b = Builder::new("A", "B", 1);
    for e in exts {
        b = b.with(e);
    }
    b.build()
}

/// Certificate `i` of a path of `n` under the anchor named `Anchor`: subject `N{i}`, issuer the previous subject, a CA
/// (with `basicConstraints` and `keyCertSign`) unless it is the target, and the given extensions.
pub fn path_cert(i: usize, n: usize, exts: Vec<Vec<u8>>) -> Vec<u8> {
    let issuer = if i == 0 {
        "Anchor".to_owned()
    } else {
        format!("N{}", i - 1)
    };
    let mut b = Builder::new(&issuer, &format!("N{i}"), u8::try_from(i + 2).unwrap());
    if i + 1 < n {
        b = b.ca(None);
    }
    for e in exts {
        b = b.with(e);
    }
    b.build()
}

/// The anchor certificate for [`path_cert`] paths.
pub fn path_anchor() -> Vec<u8> {
    Builder::new("Anchor", "Anchor", 1).build()
}

/// A TLV with a length of any size (the shared `common::tlv` stops at 65 535 octets).
pub fn tlvx(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 128 {
        out.push(u8::try_from(n).unwrap());
    } else {
        let be = n.to_be_bytes();
        let sig: Vec<u8> = be.iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | u8::try_from(sig.len()).unwrap());
        out.extend(sig);
    }
    out.extend_from_slice(content);
    out
}

/// Like [`bare`] for extensions whose encodings may exceed 65 535 octets: `exts` are complete `Extension` encodings
/// built with [`ext_big`].
pub fn bare_big(exts: &[Vec<u8>]) -> Vec<u8> {
    use crate::common::{cn, ed25519_alg, spki, utc};
    let list: Vec<u8> = exts.concat();
    let version = tlv(0xa0, &integer(2));
    let validity = seq(&[&utc("260101000000Z"), &utc("360101000000Z")]);
    let tbs = tlvx(
        0x30,
        &[
            version,
            integer(1),
            ed25519_alg(),
            cn("A"),
            validity,
            cn("B"),
            spki(1),
            tlvx(0xa3, &tlvx(0x30, &list)),
        ]
        .concat(),
    );
    let mut sig = vec![0u8];
    sig.extend([0xAA; 64]);
    tlvx(0x30, &[tbs, ed25519_alg(), tlv(0x03, &sig)].concat())
}

/// `policyMappings` and `certificatePolicies` as in [`pmap`] and [`cpol`], with big-length encodings.
pub fn ext_big(arcs: &[u64], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![oid(arcs)];
    if critical {
        parts.push(tlv(0x01, &[0xff]));
    }
    parts.push(tlvx(0x04, value));
    tlvx(0x30, &parts.concat())
}

/// A `policyMappings` extension of any size.
pub fn pmap_big(pairs: &[(&str, &str)]) -> Vec<u8> {
    let items: Vec<u8> = pairs
        .iter()
        .flat_map(|(a, b)| seq(&[&oid(&arcs_of(a)), &oid(&arcs_of(b))]))
        .collect();
    ext_big(ID_POLICY_MAPPINGS, true, &tlvx(0x30, &items))
}

/// A `certificatePolicies` extension of any size.
pub fn cpol_big(labels: &[&str]) -> Vec<u8> {
    let items: Vec<u8> = labels.iter().flat_map(|l| pinfo(l, &[])).collect();
    ext_big(ID_CERT_POLICIES, false, &tlvx(0x30, &items))
}
