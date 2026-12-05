//! A three-certificate path (root anchor, intermediate, leaf) with chosen names and extensions, shared by
//! `tests/initial_inputs.rs`, `tests/anchor_constraints.rs` and `tests/costbound.rs`. Signatures are not under test
//! here: the verifier accepts everything.
#![allow(dead_code, clippy::missing_panics_doc, clippy::must_use_candidate)]

use certpath::{AssumeNotRevoked, Inputs, Reason, Step, validate};
use x509kit::oids;

use crate::common::{AcceptAll, Builder, anchor_of, ext, seq, tlv};

pub fn dns(s: &str) -> Vec<u8> {
    tlv(0x82, s.as_bytes())
}
pub fn mail(s: &str) -> Vec<u8> {
    tlv(0x81, s.as_bytes())
}
pub fn ip(octets: &[u8]) -> Vec<u8> {
    tlv(0x87, octets)
}
/// An `otherName` of `SmtpUTF8Mailbox` (RFC 9598 3, `id-on` 1.3.6.1.5.5.7.8.9).
pub fn smtp_utf8(mailbox: &str) -> Vec<u8> {
    other_name(&[1, 3, 6, 1, 5, 5, 7, 8, 9], &tlv(0x0c, mailbox.as_bytes()))
}
/// An `otherName [0]` of `type_id` carrying `inner` (a complete element) in its explicit `[0]`.
pub fn other_name(type_id: &[u64], inner: &[u8]) -> Vec<u8> {
    tlv(
        0xa0,
        &[crate::common::oid(type_id), tlv(0xa0, inner)].concat(),
    )
}
pub fn san(names: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    ext(oids::SUBJECT_ALT_NAME, false, &seq(&refs))
}

/// The value of a `nameConstraints` extension: permitted and excluded `base` encodings, each as a plain subtree.
pub fn nc_value(permitted: &[Vec<u8>], excluded: &[Vec<u8>]) -> Vec<u8> {
    let list = |bases: &[Vec<u8>], tag: u8| {
        let items: Vec<Vec<u8>> = bases.iter().map(|b| seq(&[b])).collect();
        tlv(tag, &items.concat())
    };
    let mut parts = Vec::new();
    if !permitted.is_empty() {
        parts.push(list(permitted, 0xa0));
    }
    if !excluded.is_empty() {
        parts.push(list(excluded, 0xa1));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

/// A critical `nameConstraints` extension of dNSName subtrees.
pub fn nc_dns(permitted: &[&str], excluded: &[&str]) -> Vec<u8> {
    let bases = |list: &[&str]| list.iter().map(|d| dns(d)).collect::<Vec<_>>();
    ext(
        &[2, 5, 29, 30],
        true,
        &nc_value(&bases(permitted), &bases(excluded)),
    )
}

/// The three certificates, root first.
pub struct Chain {
    pub root: Vec<u8>,
    pub int: Vec<u8>,
    pub leaf: Vec<u8>,
}

/// A root with `root_exts`, an intermediate CA with `int_exts` and a leaf whose subjectAltName holds `leaf_names`.
pub fn chain(root_exts: &[Vec<u8>], int_exts: &[Vec<u8>], leaf_names: &[Vec<u8>]) -> Chain {
    chain_with(
        Builder::new("Root", "Root", 1).ca(None),
        root_exts,
        int_exts,
        leaf_names,
    )
}

/// As [`chain`], with the root started from `root` (self-issued, subject `Root`).
pub fn chain_with(
    root: Builder,
    root_exts: &[Vec<u8>],
    int_exts: &[Vec<u8>],
    leaf_names: &[Vec<u8>],
) -> Chain {
    let mut root = root;
    for e in root_exts {
        root = root.with(e.clone());
    }
    let mut int = Builder::new("Root", "Int", 2).ca(None);
    for e in int_exts {
        int = int.with(e.clone());
    }
    let mut leaf = Builder::new("Int", "Leaf", 3);
    if !leaf_names.is_empty() {
        leaf = leaf.with(san(leaf_names));
    }
    Chain {
        root: root.build(),
        int: int.build(),
        leaf: leaf.build(),
    }
}

pub type Outcome = Result<(), (Step, usize, Reason)>;

/// Validate the chain with an accept-all verifier and no revocation.
pub fn check<'a>(c: &'a Chain, inputs: &Inputs<'a>) -> Outcome {
    let anchor = anchor_of(&c.root);
    validate(
        &[&c.int, &c.leaf],
        &anchor,
        inputs,
        &AcceptAll,
        &AssumeNotRevoked,
    )
    .map(|_| ())
    .map_err(|e| (e.step, e.index, e.reason))
}
