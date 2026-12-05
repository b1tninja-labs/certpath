//! The opt-in strict profile (`Inputs::strict_profile`): the `ub-*` upper bounds of RFC 5280 Appendix A.1 on the issuer
//! and subject names (backlog B7) and the authority key identifier against the issuer's subject key identifier
//! (backlog B8). Certificates are built with the shared DER writer.
#![allow(clippy::assert_is_empty)]
mod common;

use certpath::names::TeletexMapping;
use certpath::profile::{self, Bound};
use certpath::{AssumeNotRevoked, Error, Inputs, Reason, Step, validate};
use common::{
    AcceptAll, Builder, anchor_from_parts, anchor_of, attr, cn, ext, name, oid, seq, spki, tlv,
};
use x509kit::{Name, Policy};

const CN_OID: &[u64] = &[2, 5, 4, 3];
const ORG_OID: &[u64] = &[2, 5, 4, 10];
const OU_OID: &[u64] = &[2, 5, 4, 11];
const LOCALITY: &[u64] = &[2, 5, 4, 7];
const STATE: &[u64] = &[2, 5, 4, 8];
const TITLE: &[u64] = &[2, 5, 4, 12];
const SERIAL: &[u64] = &[2, 5, 4, 5];
const COUNTRY: &[u64] = &[2, 5, 4, 6];
const PSEUDONYM: &[u64] = &[2, 5, 4, 65];
const SURNAME: &[u64] = &[2, 5, 4, 4];
const GIVEN_NAME: &[u64] = &[2, 5, 4, 42];
const EMAIL: &[u64] = &[1, 2, 840, 113_549, 1, 9, 1];
const DN_QUALIFIER: &[u64] = &[2, 5, 4, 46];
const UTF8: u8 = 0x0c;
const PRINTABLE: u8 = 0x13;
const IA5: u8 = 0x16;
const TELETEX: u8 = 0x14;
const BMP: u8 = 0x1e;
const UNIVERSAL: u8 = 0x1c;

fn rep(c: char, n: usize) -> String {
    std::iter::repeat_n(c, n).collect()
}

fn raw(arcs: &[u64], tag: u8, octets: &[u8]) -> Vec<u8> {
    seq(&[&oid(arcs), &tlv(tag, octets)])
}

fn found(der: &[u8], teletex: TeletexMapping) -> Vec<(Bound, usize)> {
    let n = Name::decode(der, &Policy::STRICT).unwrap();
    profile::violations(n, teletex)
        .into_iter()
        .map(|v| (v.bound, v.length))
        .collect()
}

/// RFC 5280 A.1: every bound is a limit on characters, and every `SIZE (1..ub)` also refuses the empty value. The
/// table is the Appendix's own (read with `rfc_read` RFC5280:6990-7080 and :6300-6640).
#[test]
fn each_ub_bound_is_enforced_at_its_value() {
    let cases: [(&[u64], Bound, usize); 11] = [
        (CN_OID, Bound::CommonName, 64),
        (LOCALITY, Bound::LocalityName, 128),
        (STATE, Bound::StateName, 128),
        (ORG_OID, Bound::OrganizationName, 64),
        (OU_OID, Bound::OrganizationalUnitName, 64),
        (TITLE, Bound::Title, 64),
        (PSEUDONYM, Bound::Pseudonym, 128),
        (SURNAME, Bound::Name, 32768),
        (GIVEN_NAME, Bound::Name, 32768),
        (EMAIL, Bound::EmailAddress, 255),
        (SERIAL, Bound::SerialNumber, 64),
    ];
    for (arcs, bound, max) in cases {
        assert_eq!(bound.max(), max, "{}", bound.id());
        assert_eq!(bound.min(), 1);
        let tag = if bound == Bound::EmailAddress {
            IA5
        } else {
            UTF8
        };
        let at = |n: usize| name(&[attr(arcs, tag, &rep('a', n))]);
        let t = TeletexMapping::Refuse;
        assert!(found(&at(max), t).is_empty(), "{} at the bound", bound.id());
        assert!(found(&at(1), t).is_empty());
        assert_eq!(
            found(&at(max + 1), t),
            [(bound, max + 1)],
            "{} above",
            bound.id()
        );
        assert_eq!(found(&at(0), t), [(bound, 0)], "{} empty", bound.id());
    }
    // X520countryName is exactly two characters, and serialNumber is a PrintableString.
    let country = |s: &str| name(&[attr(COUNTRY, PRINTABLE, s)]);
    let t = TeletexMapping::Refuse;
    assert!(found(&country("US"), t).is_empty());
    assert_eq!(found(&country("USA"), t), [(Bound::CountryName, 3)]);
    assert_eq!(found(&country("U"), t), [(Bound::CountryName, 1)]);
    // dnQualifier and domainComponent have no size bound in A.1, and an unknown attribute type is not measured.
    let long = rep('a', 5000);
    assert!(found(&name(&[attr(DN_QUALIFIER, PRINTABLE, &long)]), t).is_empty());
    assert!(
        found(
            &name(&[attr(&[1, 3, 6, 1, 4, 1, 99999, 1], UTF8, &long)]),
            t
        )
        .is_empty()
    );
    assert!(found(&name(&[attr(common::DC, IA5, &long)]), t).is_empty());
    // Several violations are listed in name order.
    let bad = name(&[
        attr(COUNTRY, PRINTABLE, "USA"),
        attr(CN_OID, UTF8, &rep('x', 65)),
    ]);
    assert_eq!(
        found(&bad, t),
        [(Bound::CountryName, 3), (Bound::CommonName, 65)]
    );
}

/// A.1 paragraph 164: string bounds are measured in characters, not octets. The count is of characters whatever the
/// encoding: 64 two-octet UTF-8 characters, 64 BMP cells, 64 UCS-4 cells are within `ub-common-name`; 65 are not.
#[test]
fn bounds_are_counted_in_characters_for_every_string_type() {
    let t = TeletexMapping::Refuse;
    let utf8 = |n: usize| name(&[attr(CN_OID, UTF8, &rep('\u{e9}', n))]);
    assert!(found(&utf8(64), t).is_empty());
    assert_eq!(found(&utf8(65), t), [(Bound::CommonName, 65)]);
    let bmp = |n: usize| name(&[raw(CN_OID, BMP, &[0x00, 0xE9].repeat(n))]);
    assert!(found(&bmp(64), t).is_empty());
    assert_eq!(found(&bmp(65), t), [(Bound::CommonName, 65)]);
    let uni = |n: usize| name(&[raw(CN_OID, UNIVERSAL, &[0, 0, 0, 0xE9].repeat(n))]);
    assert!(found(&uni(64), t).is_empty());
    assert_eq!(found(&uni(65), t), [(Bound::CommonName, 65)]);
    // A supplementary-plane character is one character of a UTF8String or UniversalString (4 octets, not 2 cells).
    let astral = name(&[attr(CN_OID, UTF8, &rep('\u{10400}', 64))]);
    assert!(found(&astral, t).is_empty());
    // A TeletexString has no defined character count without a mapping (a T.61 character takes one to four octets),
    // so it is measured only under the Latin-1 reading, where an octet is a character.
    let tele = name(&[raw(CN_OID, TELETEX, &[b'a'; 65])]);
    assert!(found(&tele, t).is_empty());
    assert_eq!(
        found(&tele, TeletexMapping::Latin1),
        [(Bound::CommonName, 65)]
    );
    // A value that is not whole characters is not measured (reading refuses it elsewhere).
    assert!(found(&name(&[raw(CN_OID, BMP, &[0u8; 131])]), t).is_empty());
}

fn leaf_with_subject(subject: &[u8]) -> Vec<u8> {
    let mut b = Builder::new("Root", "Leaf", 2);
    b.subject = subject.to_vec();
    b.build()
}

fn run_one(der: &[u8], strict: bool, teletex: TeletexMapping) -> Result<(), Error> {
    let (n, k) = (cn("Root"), spki(1));
    let anchor = anchor_from_parts(&n, &k);
    let mut inputs = Inputs::new(common::T2027);
    inputs.strict_profile = strict;
    inputs.teletex_mapping = teletex;
    validate(&[der], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).map(|_| ())
}

/// The policy: off by default (real certificates exceed the bounds), an error under `strict_profile`, at the issuer
/// and subject names of every certificate of the path.
#[test]
fn upper_bounds_are_fatal_only_under_the_strict_profile() {
    assert!(!Inputs::new(0).strict_profile);
    let long = leaf_with_subject(&name(&[attr(CN_OID, UTF8, &rep('a', 65))]));
    let ok = leaf_with_subject(&name(&[attr(CN_OID, UTF8, &rep('a', 64))]));
    let t = TeletexMapping::Refuse;
    assert_eq!(run_one(&long, false, t), Ok(()));
    assert_eq!(run_one(&ok, true, t), Ok(()));
    let e = run_one(&long, true, t).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Reading, 0, Reason::UpperBoundExceeded)
    );
    // The issuer name is measured as well: a 65-character issuer common name that is also the anchor's name.
    let big = name(&[attr(CN_OID, UTF8, &rep('r', 65))]);
    let mut b = Builder::new("x", "Leaf", 2);
    b.issuer = big.clone();
    let der = b.build();
    let key = spki(1);
    let anchor = anchor_from_parts(&big, &key);
    let mut inputs = Inputs::new(common::T2027);
    assert!(validate(&[&der], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_ok());
    inputs.strict_profile = true;
    let e = validate(&[&der], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).unwrap_err();
    assert_eq!(e.reason, Reason::UpperBoundExceeded);
    // An empty country (SIZE (2)) and an empty value are violations too.
    let empty = leaf_with_subject(&name(&[attr(ORG_OID, UTF8, "")]));
    assert_eq!(
        run_one(&empty, true, t).unwrap_err().reason,
        Reason::UpperBoundExceeded
    );
    // The Teletex input reaches the measurement: 65 Teletex octets pass without a mapping, fail under Latin-1.
    let tele = leaf_with_subject(&name(&[raw(CN_OID, TELETEX, &[b'a'; 65])]));
    assert_eq!(run_one(&tele, true, TeletexMapping::Refuse), Ok(()));
    assert_eq!(
        run_one(&tele, true, TeletexMapping::Latin1)
            .unwrap_err()
            .reason,
        Reason::UpperBoundExceeded
    );
}

fn key_id_ext(arcs: &[u64], critical: bool, id: &[u8]) -> Vec<u8> {
    ext(arcs, critical, &tlv(0x04, id))
}

fn aki(id: &[u8]) -> Vec<u8> {
    ext(&[2, 5, 29, 35], false, &seq(&[&tlv(0x80, id)]))
}

fn ski(id: &[u8]) -> Vec<u8> {
    key_id_ext(&[2, 5, 29, 14], false, id)
}

fn strict() -> Inputs<'static> {
    let mut i = Inputs::new(common::T2027);
    i.strict_profile = true;
    i
}

/// RFC 5280 4.2.1.1 and 4.2.1.2: the authority key identifier of a certificate is the subject key identifier of its
/// issuer. Applications need not check it, so only the strict profile does, and only when both are present.
#[test]
fn authority_key_identifier_must_match_the_issuers_subject_key_identifier_when_strict() {
    let root_der = Builder::new("Root", "Root", 1)
        .ca(None)
        .with(ski(&[1; 20]))
        .build();
    let anchor = anchor_of(&root_der);
    let mid = |id: &[u8]| {
        Builder::new("Root", "Mid", 2)
            .ca(None)
            .with(ski(&[2; 20]))
            .with(aki(id))
            .build()
    };
    let leaf = |id: Option<&[u8]>| {
        let mut b = Builder::new("Mid", "Leaf", 3);
        if let Some(id) = id {
            b = b.with(aki(id));
        }
        b.build()
    };
    let go = |path: &[&[u8]], inputs: &Inputs<'_>| {
        validate(path, &anchor, inputs, &AcceptAll, &AssumeNotRevoked).map(|_| ())
    };
    let plain = Inputs::new(common::T2027);
    let (good_mid, bad_mid) = (mid(&[1; 20]), mid(&[9; 20]));
    // Consistent: accepted under both.
    let (good_leaf, bad_leaf, bare_leaf) = (leaf(Some(&[2; 20])), leaf(Some(&[8; 20])), leaf(None));
    for inputs in [&plain, &strict()] {
        assert_eq!(go(&[&good_mid, &good_leaf], inputs), Ok(()));
        // No authority key identifier: nothing to compare.
        assert_eq!(go(&[&good_mid, &bare_leaf], inputs), Ok(()));
    }
    // Inconsistent: accepted by default, refused by the strict profile at the certificate that carries the identifier.
    assert_eq!(go(&[&bad_mid, &good_leaf], &plain), Ok(()));
    assert_eq!(go(&[&good_mid, &bad_leaf], &plain), Ok(()));
    let e = go(&[&bad_mid, &good_leaf], &strict()).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Extensions, 0, Reason::KeyIdentifierMismatch)
    );
    let e = go(&[&good_mid, &bad_leaf], &strict()).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Extensions, 1, Reason::KeyIdentifierMismatch)
    );
    // An issuer without a subject key identifier gives nothing to compare with.
    let anchor_name = cn("Root");
    let anchor_key = spki(1);
    let bare_anchor = anchor_from_parts(&anchor_name, &anchor_key);
    let r = validate(
        &[&bad_mid, &good_leaf],
        &bare_anchor,
        &strict(),
        &AcceptAll,
        &AssumeNotRevoked,
    );
    assert_eq!(r.map(|_| ()), Ok(()));
}
