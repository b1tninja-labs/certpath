//! The opt-in strict profile (`Inputs::strict_profile`): the `ub-*` upper bounds of RFC 5280 Appendix A.1 on the issuer
//! and subject names (backlog B7) and the authority key identifier against the issuer's subject key identifier
//! (backlog B8). Certificates are built with the shared DER writer.
#![allow(clippy::assert_is_empty)]
mod common;

use certpath::names::TeletexMapping;
use certpath::profile::{self, Bound};
use certpath::{AssumeNotRevoked, Error, Inputs, Reason, Step, TrustAnchor, validate};
use common::{
    AcceptAll, Builder, anchor_from_parts, anchor_of, attr, cn, ext, name, oid, seq, spki, tlv,
};
use x509kit::profile::Finding;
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

/// The leaves of these tests carry no authority key identifier, which the lint of the strict profile asks for
/// (backlog B5): the tests are about the bounds and the key identifier comparison, so that finding is waived.
const WAIVED: [Finding; 1] = [Finding::MissingAuthorityKeyIdentifier];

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
    inputs.profile_waived = &WAIVED;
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
    inputs.profile_waived = &WAIVED;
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
    i.profile_waived = &WAIVED;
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

// ---------------------------------------------------------------------------------------------------------------------
// Backlog B5: x509kit's profile lint over every certificate of the path, under `Inputs::strict_profile`.
// ---------------------------------------------------------------------------------------------------------------------

use certpath::profile::{Disposition, Warning, disposition};
use common::{
    ID_BASIC_CONSTRAINTS, ID_EXT_KEY_USAGE, ID_KEY_USAGE, ID_NAME_CONSTRAINTS, basic_constraints,
    generalized, integer, key_usage, set, utc,
};

/// A certificate with every field the lint reads under the test's control (the shared `Builder` has a one-octet
/// serial, no unique identifiers and a fixed signature algorithm). A clean end entity by default.
#[derive(Clone)]
struct Cert {
    serial: Vec<u8>,
    issuer: Vec<u8>,
    subject: Vec<u8>,
    not_before: Vec<u8>,
    not_after: Vec<u8>,
    algorithm: Vec<u8>,
    unique_id: bool,
    exts: Vec<Vec<u8>>,
    /// The `SubjectPublicKeyInfo`; an Ed25519 key unless a fixture says otherwise.
    key: Vec<u8>,
    /// The `signatureValue` BIT STRING (a short one unless a fixture says otherwise).
    signature: Vec<u8>,
}

const SKI_ARCS: &[u64] = &[2, 5, 29, 14];
const AKI_ARCS: &[u64] = &[2, 5, 29, 35];
const SAN_ARCS: &[u64] = &[2, 5, 29, 17];
const POLICY_MAPPINGS: &[u64] = &[2, 5, 29, 33];
const POLICY_CONSTRAINTS: &[u64] = &[2, 5, 29, 36];
const INHIBIT_ANY: &[u64] = &[2, 5, 29, 54];
const SDA: &[u64] = &[2, 5, 29, 9];
const AIA: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 1];
const SIA: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 11];
const CRLDP: &[u64] = &[2, 5, 29, 31];
const FRESHEST: &[u64] = &[2, 5, 29, 46];
const NO_REV_AVAIL: &[u64] = &[2, 5, 29, 56];
const ED25519: &[u64] = &[1, 3, 101, 112];

fn ski_ext(critical: bool) -> Vec<u8> {
    ext(SKI_ARCS, critical, &tlv(0x04, &[7; 20]))
}

fn aki_ext(critical: bool) -> Vec<u8> {
    ext(AKI_ARCS, critical, &seq(&[&tlv(0x80, &[1; 20])]))
}

impl Cert {
    /// Clean: version 3, serial 1, `UTCTime` validity, `Ed25519`, a subject key identifier and an authority key identifier.
    fn clean() -> Self {
        Self {
            serial: vec![1],
            issuer: cn("Root"),
            subject: cn("Leaf"),
            not_before: utc("260101000000Z"),
            not_after: utc("360101000000Z"),
            algorithm: seq(&[&oid(ED25519)]),
            unique_id: false,
            exts: vec![ski_ext(false), aki_ext(false)],
            key: spki(2),
            signature: tlv(0x03, &[0, 0xAA, 0xBB]),
        }
    }

    /// Clean certification authority: critical basicConstraints cA, critical keyUsage keyCertSign, key identifiers.
    fn clean_ca() -> Self {
        let mut c = Self::clean();
        c.exts.push(ext(
            ID_BASIC_CONSTRAINTS,
            true,
            &basic_constraints(true, None),
        ));
        c.exts.push(ext(ID_KEY_USAGE, true, &key_usage(&[5])));
        c
    }

    /// Replace (or add) the extension with these arcs, `None` removes it.
    fn set(mut self, arcs: &[u64], with: Option<Vec<u8>>) -> Self {
        let id = oid(arcs);
        self.exts.retain(|e| {
            let content = &e[2..];
            !(content.len() >= id.len() && content[..id.len()] == id[..])
        });
        self.exts.extend(with);
        self
    }

    fn der(&self) -> Vec<u8> {
        let validity = seq(&[&self.not_before, &self.not_after]);
        let version = tlv(0xa0, &integer(2));
        let serial = tlv(0x02, &self.serial);
        let key = self.key.clone();
        let unique = tlv(0x81, &[0, 0xAA]);
        let refs: Vec<&[u8]> = self.exts.iter().map(Vec::as_slice).collect();
        let exts = tlv(0xa3, &seq(&refs));
        let mut parts: Vec<&[u8]> = vec![
            &version,
            &serial,
            &self.algorithm,
            &self.issuer,
            &validity,
            &self.subject,
            &key,
        ];
        if self.unique_id {
            parts.push(&unique);
        }
        if !self.exts.is_empty() {
            parts.push(&exts);
        }
        let tbs = seq(&parts);
        seq(&[&tbs, &self.algorithm, &self.signature])
    }
}

/// `validate` of the certificate as the target of a one-certificate path under an anchor that is its issuer, with the
/// strict profile on and `waived` accepted.
fn strict_run(der: &[u8], issuer: &[u8], waived: &[Finding]) -> Result<Vec<Warning>, Error> {
    let key = spki(1);
    let anchor = anchor_from_parts(issuer, &key);
    let mut inputs = Inputs::new(common::T2027);
    inputs.strict_profile = true;
    inputs.profile_waived = waived;
    validate(&[der], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).map(|o| o.warnings)
}

fn all_but(finding: Finding) -> Vec<Finding> {
    Finding::ALL
        .iter()
        .copied()
        .filter(|f| *f != finding)
        .collect()
}

fn general_names(items: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

fn san(critical: bool, items: &[Vec<u8>]) -> Vec<u8> {
    ext(SAN_ARCS, critical, &general_names(items))
}

fn uri_access(arcs: &[u64], method: &[u64], critical: bool) -> Vec<u8> {
    ext(
        arcs,
        critical,
        &seq(&[&seq(&[&oid(method), &tlv(0x86, b"http://example.test/x")])]),
    )
}

fn distribution_points(arcs: &[u64], critical: bool) -> Vec<u8> {
    let full = tlv(0xa0, &tlv(0xa0, &tlv(0x86, b"http://example.test/crl")));
    ext(arcs, critical, &seq(&[&seq(&[&full])]))
}

/// One certificate for each finding of x509kit's lint (the whole of `Finding::ALL`), made by breaking exactly the rule the finding
/// states in an otherwise clean certificate (a clean end entity, or a clean CA where the rule is about a CA). The
/// `Disposition` is the mapping the test pins, written out independently of `profile::disposition`.
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
fn provoked() -> Vec<(Finding, Disposition, Cert)> {
    use Disposition::{Fatal, Warning as Warn};
    let mut v: Vec<(Finding, Disposition, Cert)> = Vec::new();
    let mut add = |f: Finding, d: Disposition, c: Cert| v.push((f, d, c));
    let clean = Cert::clean;
    let ca = Cert::clean_ca;
    let ku_ca = |c: Cert, bits: &[u8], critical: bool| {
        c.set(
            ID_KEY_USAGE,
            Some(ext(ID_KEY_USAGE, critical, &key_usage(bits))),
        )
    };
    let bc = |c: Cert, is_ca: bool, len: Option<u8>, critical: bool| {
        c.set(
            ID_BASIC_CONSTRAINTS,
            Some(ext(
                ID_BASIC_CONSTRAINTS,
                critical,
                &basic_constraints(is_ca, len),
            )),
        )
    };
    let mut long_serial = clean();
    long_serial.serial = vec![0x01; 21];
    add(Finding::SerialTooLong, Fatal, long_serial);
    let mut zero = clean();
    zero.serial = vec![0];
    add(Finding::SerialNotPositive, Fatal, zero);
    let mut uid = clean();
    uid.unique_id = true;
    add(Finding::UniqueIdentifiersPresent, Fatal, uid);
    let mut late = clean();
    late.not_after = generalized("20300101000000Z");
    add(Finding::ValidityTimeEncoding, Fatal, late);
    let mut alg = clean();
    alg.algorithm = seq(&[&oid(ED25519), &[0x05, 0x00]]);
    add(Finding::SignatureAlgorithmParameters, Fatal, alg);
    let mut legacy_subject = clean();
    legacy_subject.subject = name(&[raw(CN_OID, TELETEX, b"Leaf")]);
    add(Finding::LegacyStringInSubject, Warn, legacy_subject);
    let mut legacy_issuer = clean();
    legacy_issuer.issuer = name(&[raw(CN_OID, BMP, &[0, b'R', 0, b'o'])]);
    add(Finding::LegacyStringInIssuer, Warn, legacy_issuer);
    // An extension that does not decode: a basicConstraints that is a NULL.
    add(
        Finding::MalformedExtension,
        Fatal,
        clean().set(
            ID_BASIC_CONSTRAINTS,
            Some(ext(ID_BASIC_CONSTRAINTS, false, &[0x05, 0x00])),
        ),
    );
    let mut ca_empty = ca();
    ca_empty.subject = seq(&[]);
    ca_empty.exts.push(san(true, &[tlv(0x82, b"ca.example")]));
    add(Finding::CaSubjectEmpty, Fatal, ca_empty);
    let mut empty = clean();
    empty.subject = seq(&[]);
    add(Finding::EmptySubjectWithoutAltName, Fatal, empty.clone());
    empty.exts.push(san(false, &[tlv(0x82, b"a.example")]));
    add(Finding::EmptySubjectAltNameNotCritical, Fatal, empty);
    let mut crit_san = clean();
    crit_san.exts.push(san(true, &[tlv(0x82, b"a.example")]));
    add(Finding::AltNameCriticalWithSubject, Warn, crit_san);
    let mut empty_name = clean();
    empty_name.exts.push(san(false, &[tlv(0x82, b"")]));
    add(Finding::AltNameEmptyName, Fatal, empty_name);
    let mut dns_space = clean();
    dns_space.exts.push(san(false, &[tlv(0x82, b" ")]));
    add(Finding::AltNameDnsSpace, Fatal, dns_space);
    add(
        Finding::BasicConstraintsNotCritical,
        Fatal,
        bc(ca(), true, None, false),
    );
    // keyCertSign without cA: a basicConstraints with cA absent (FALSE) and keyUsage keyCertSign.
    add(
        Finding::KeyCertSignWithoutCa,
        Fatal,
        ku_ca(clean(), &[5], true),
    );
    add(
        Finding::PathLenWithoutCa,
        Fatal,
        bc(clean(), false, Some(1), true),
    );
    add(
        Finding::PathLenWithoutKeyCertSign,
        Fatal,
        ku_ca(bc(ca(), true, Some(1), true), &[0], true),
    );
    add(
        Finding::CaWithoutKeyUsage,
        Fatal,
        ca().set(ID_KEY_USAGE, None),
    );
    add(
        Finding::KeyUsageNotCritical,
        Warn,
        ku_ca(clean(), &[0], false),
    );
    add(
        Finding::CaWithoutSubjectKeyIdentifier,
        Fatal,
        ca().set(SKI_ARCS, None),
    );
    add(
        Finding::EndEntityWithoutSubjectKeyIdentifier,
        Warn,
        clean().set(SKI_ARCS, None),
    );
    add(
        Finding::MissingAuthorityKeyIdentifier,
        Fatal,
        clean().set(AKI_ARCS, None),
    );
    add(
        Finding::AuthorityKeyIdentifierCritical,
        Fatal,
        clean().set(AKI_ARCS, Some(aki_ext(true))),
    );
    add(
        Finding::SubjectKeyIdentifierCritical,
        Fatal,
        clean().set(SKI_ARCS, Some(ski_ext(true))),
    );
    let permitted = tlv(0xa0, &seq(&[&tlv(0x82, b"example.test")]));
    add(
        Finding::NameConstraintsNotCritical,
        Fatal,
        ca().set(
            ID_NAME_CONSTRAINTS,
            Some(ext(ID_NAME_CONSTRAINTS, false, &seq(&[&permitted]))),
        ),
    );
    add(
        Finding::PolicyConstraintsNotCritical,
        Fatal,
        clean().set(
            POLICY_CONSTRAINTS,
            Some(ext(POLICY_CONSTRAINTS, false, &seq(&[&tlv(0x80, &[1])]))),
        ),
    );
    add(
        Finding::InhibitAnyPolicyNotCritical,
        Fatal,
        clean().set(INHIBIT_ANY, Some(ext(INHIBIT_ANY, false, &integer(1)))),
    );
    let mapping = seq(&[&seq(&[
        &oid(&[2, 16, 840, 1, 101, 3, 2, 1, 48, 1]),
        &oid(&[2, 16, 840, 1, 101, 3, 2, 1, 48, 2]),
    ])]);
    add(
        Finding::PolicyMappingsNotCritical,
        Warn,
        ca().set(POLICY_MAPPINGS, Some(ext(POLICY_MAPPINGS, false, &mapping))),
    );
    let attribute = seq(&[&seq(&[&oid(&[2, 5, 4, 3]), &set(&[&tlv(UTF8, b"x")])])]);
    add(
        Finding::SubjectDirectoryAttributesCritical,
        Fatal,
        clean().set(SDA, Some(ext(SDA, true, &attribute))),
    );
    let ca_issuers = &[1, 3, 6, 1, 5, 5, 7, 48, 2];
    let ca_repository = &[1, 3, 6, 1, 5, 5, 7, 48, 5];
    add(
        Finding::AuthorityInfoAccessCritical,
        Fatal,
        clean().set(AIA, Some(uri_access(AIA, ca_issuers, true))),
    );
    add(
        Finding::SubjectInfoAccessCritical,
        Fatal,
        clean().set(SIA, Some(uri_access(SIA, ca_repository, true))),
    );
    add(
        Finding::CrlDistributionPointsCritical,
        Warn,
        clean().set(CRLDP, Some(distribution_points(CRLDP, true))),
    );
    add(
        Finding::FreshestCrlCritical,
        Fatal,
        clean().set(FRESHEST, Some(distribution_points(FRESHEST, true))),
    );
    add(
        Finding::AnyExtendedKeyUsageCritical,
        Warn,
        clean().set(
            ID_EXT_KEY_USAGE,
            Some(ext(
                ID_EXT_KEY_USAGE,
                true,
                &seq(&[&oid(&[2, 5, 29, 37, 0])]),
            )),
        ),
    );
    add(
        Finding::NoRevAvailCritical,
        Fatal,
        clean().set(NO_REV_AVAIL, Some(ext(NO_REV_AVAIL, true, &[0x05, 0x00]))),
    );
    let no_rev = ext(NO_REV_AVAIL, false, &[0x05, 0x00]);
    add(
        Finding::NoRevAvailInCa,
        Fatal,
        ca().set(NO_REV_AVAIL, Some(no_rev.clone())),
    );
    add(
        Finding::NoRevAvailWithRevocationInfo,
        Fatal,
        clean()
            .set(NO_REV_AVAIL, Some(no_rev))
            .set(CRLDP, Some(distribution_points(CRLDP, false))),
    );
    // RFC 5280 A.1: an empty TeletexString is the one value that the strict profile's own bound check (which counts
    // a Teletex value only under `TeletexMapping::Latin1`) leaves to the lint.
    let empty_teletex = |arcs: &[u64]| {
        let mut c = clean();
        c.subject = name(&[raw(arcs, TELETEX, b"")]);
        c
    };
    for (finding, arcs) in [
        (Finding::SizeName, SURNAME),
        (Finding::SizeCommonName, CN_OID),
        (Finding::SizeLocalityName, LOCALITY),
        (Finding::SizeStateName, STATE),
        (Finding::SizeOrganizationName, ORG_OID),
        (Finding::SizeOrganizationalUnitName, OU_OID),
        (Finding::SizeTitle, TITLE),
        (Finding::SizeSerialNumber, SERIAL),
        (Finding::SizePseudonym, PSEUDONYM),
        (Finding::SizeEmailAddress, EMAIL),
        (Finding::SizeCountryName, COUNTRY),
    ] {
        add(finding, Fatal, empty_teletex(arcs));
    }
    // A named bit list that keeps a trailing zero bit: keyCertSign (bit 5) with seven bits, and the reasons of a
    // distribution point with keyCompromise (bit 1) and three bits.
    add(
        Finding::KeyUsageNotMinimal,
        Fatal,
        clean().set(
            ID_KEY_USAGE,
            Some(ext(ID_KEY_USAGE, true, &tlv(0x03, &[1, 0x04]))),
        ),
    );
    let reasons = tlv(0x81, &[5, 0x40]);
    let point = tlv(0xa0, &tlv(0xa0, &tlv(0x86, b"http://example.test/crl")));
    add(
        Finding::ReasonFlagsNotMinimal,
        Fatal,
        clean().set(
            CRLDP,
            Some(ext(CRLDP, false, &seq(&[&seq(&[&point, &reasons])]))),
        ),
    );
    // The post-quantum rules (RFC 9881, RFC 9935, RFC 9909; x509kit's `pq` findings).
    let pq_key = |arcs: &[u64], len: usize| {
        let mut bits = vec![0u8];
        bits.extend(vec![0x11; len]);
        seq(&[&seq(&[&oid(arcs)]), &tlv(0x03, &bits)])
    };
    const ML_DSA_44: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 17];
    const ML_KEM_768: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 4, 2];
    let mut short = clean();
    short.key = pq_key(ML_DSA_44, 1311);
    add(Finding::PqPublicKeyInvalid, Fatal, short);
    let mut agree = clean();
    agree.key = pq_key(ML_DSA_44, 1312);
    add(
        Finding::PqKeyUsageNoSignatureBit,
        Fatal,
        ku_ca(agree, &[4], true),
    );
    let mut enc = clean();
    enc.key = pq_key(ML_DSA_44, 1312);
    add(
        Finding::PqKeyUsageForbiddenBit,
        Fatal,
        ku_ca(enc, &[0, 2], true),
    );
    let mut kem = clean();
    kem.key = pq_key(ML_KEM_768, 1184);
    add(Finding::MlKemKeyUsage, Fatal, ku_ca(kem, &[0, 2], true));
    let mut sig = clean();
    sig.algorithm = seq(&[&oid(ML_DSA_44)]);
    add(Finding::PqSignatureLength, Fatal, sig);
    v
}

/// The base certificates the fixtures are made from have no finding at all, so a finding in a fixture is the
/// rule it was written to break.
#[test]
fn the_clean_fixtures_have_no_finding() {
    for c in [Cert::clean(), Cert::clean_ca()] {
        let der = c.der();
        let view = certpath::CertView::read(&der, &Policy::STRICT).unwrap();
        let found: Vec<_> = view.profile_findings().iter().map(Finding::id).collect();
        assert!(found.is_empty(), "{found:?}");
        // Strict, nothing waived: accepted, with nothing to report.
        assert_eq!(strict_run(&der, &c.issuer, &[]), Ok(vec![]));
    }
}

/// The caller can accept a finding: with all of them waived the profile step neither refuses nor reports (a fixture may
/// still fail a later step of section 6, such as an unrecognised critical extension, which is not the profile's).
fn waived_everything(der: &[u8], issuer: &[u8], id: &str) {
    match strict_run(der, issuer, Finding::ALL) {
        Ok(warnings) => assert_eq!(warnings, vec![], "{id} waived"),
        Err(e) => assert_ne!(e.step, Step::Profile, "{id} waived"),
    }
}

/// Every finding of the lint, one fixture each: the lint reports it, the strict profile maps it as written in the
/// table below (MUST is fatal, SHOULD is a warning), and with every other finding waived the result is exactly that.
/// `Finding::ALL` is the list, so a finding that x509kit gains is a failure here until it is given a fixture.
#[test]
fn each_finding_is_provoked_and_mapped_by_the_strict_profile() {
    let table = provoked();
    let mut covered: Vec<Finding> = table.iter().map(|(f, _, _)| *f).collect();
    covered.sort_by_key(|f| Finding::ALL.iter().position(|a| a == f));
    assert_eq!(
        covered,
        Finding::ALL,
        "one fixture for each finding, in the lint's order"
    );
    for (finding, expected, cert) in table {
        let id = finding.id();
        let der = cert.der();
        let view = certpath::CertView::read(&der, &Policy::STRICT)
            .unwrap_or_else(|e| panic!("{id}: {e:?}"));
        assert!(
            view.profile_findings().contains(finding),
            "{id}: the fixture provokes its finding"
        );
        // The mapping is the one written here, and it follows the requirement of the text.
        assert_eq!(disposition(finding), expected, "{id}");
        assert_eq!(
            expected == Disposition::Fatal,
            finding.requirement() == x509kit::profile::Requirement::Must,
            "{id}: MUST is fatal and SHOULD is a warning"
        );
        let waived = all_but(finding);
        let result = strict_run(&der, &cert.issuer, &waived);
        if expected == Disposition::Fatal {
            let e = result.unwrap_err();
            assert_eq!(
                (e.step, e.index, e.reason),
                (Step::Profile, 0, Reason::ProfileViolation(finding)),
                "{id}"
            );
        } else {
            assert_eq!(result, Ok(vec![Warning { index: 0, finding }]), "{id}");
        }
        waived_everything(&der, &cert.issuer, id);
    }
}

/// The five post-quantum findings of x509kit's lint are fatal under the strict profile, each on its own certificate.
#[test]
fn the_post_quantum_findings_are_fatal_under_the_strict_profile() {
    let pq = [
        Finding::PqPublicKeyInvalid,
        Finding::PqKeyUsageNoSignatureBit,
        Finding::PqKeyUsageForbiddenBit,
        Finding::MlKemKeyUsage,
        Finding::PqSignatureLength,
    ];
    let table = provoked();
    for finding in pq {
        let (_, _, cert) = table.iter().find(|(f, _, _)| *f == finding).unwrap();
        assert_eq!(disposition(finding), Disposition::Fatal, "{}", finding.id());
        let der = cert.der();
        let e = strict_run(&der, &cert.issuer, &all_but(finding)).unwrap_err();
        assert_eq!(
            (e.step, e.reason),
            (Step::Profile, Reason::ProfileViolation(finding)),
            "{}",
            finding.id()
        );
    }
}

/// Off by default: no fixture is refused by the profile step, and no warning is returned, unless `strict_profile` is set.
#[test]
fn the_profile_lint_is_off_by_default() {
    for (finding, _, cert) in provoked() {
        let der = cert.der();
        let key = spki(1);
        let anchor = anchor_from_parts(&cert.issuer, &key);
        let inputs = Inputs::new(common::T2027);
        assert!(!inputs.strict_profile && inputs.profile_waived.is_empty());
        match validate(&[&der], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked) {
            Ok(out) => assert_eq!(out.warnings, vec![], "{}", finding.id()),
            Err(e) => assert_ne!(e.step, Step::Profile, "{}", finding.id()),
        }
    }
}

/// The certificates that exist outside the fixtures of this file, measured with x509kit's lint and the strict profile:
/// the 40 real CA certificates of x509kit's `tests/data/real` (public roots and old CAs, kept as DER), the
/// OpenSSL-built chains of `tests/data/chains` and the RFC 5280 appendix C pair. Everything not listed has no finding.
/// What trips what, and what the strict profile does about it (the notes in `docs/notes/profile.md` say which root is which):
///
/// - a MUST finding refuses the certificate under the strict profile (09: a 1997 `VeriSign` CA, 11 and 13: old Thawte and
///   Certum roots without `keyUsage` or subject key identifier, 12: SECOM `RootCA2` with serial `00`, 23: Certum Trusted Network
///   CA 2 with a `GeneralizedTime` for 2046, `int-nobc` and `int-noca`: OpenSSL-built intermediates with `keyCertSign` and no
///   `cA`);
/// - a SHOULD finding is a warning (10: the 1996 `VeriSign` Class 3 root has no subject key identifier, 20 and 33: `SecureTrust`
///   and Microsoft roots with a non-critical `keyUsage`, `pol-map-ca` and `pol-inhmap-ca2`: non-critical `policyMappings`, the
///   three legacy-string roots that exist to test the string types).
const MEASURED: &[(&str, &[Finding])] = &[
    (
        "../x509kit/tests/data/real/09.der",
        &[
            Finding::BasicConstraintsNotCritical,
            Finding::KeyUsageNotCritical,
            Finding::CaWithoutSubjectKeyIdentifier,
            Finding::MissingAuthorityKeyIdentifier,
        ],
    ),
    (
        "../x509kit/tests/data/real/10.der",
        &[Finding::EndEntityWithoutSubjectKeyIdentifier],
    ),
    (
        "../x509kit/tests/data/real/11.der",
        &[
            Finding::CaWithoutKeyUsage,
            Finding::CaWithoutSubjectKeyIdentifier,
        ],
    ),
    (
        "../x509kit/tests/data/real/12.der",
        &[Finding::SerialNotPositive],
    ),
    (
        "../x509kit/tests/data/real/13.der",
        &[
            Finding::CaWithoutKeyUsage,
            Finding::CaWithoutSubjectKeyIdentifier,
        ],
    ),
    (
        "../x509kit/tests/data/real/20.der",
        &[Finding::KeyUsageNotCritical],
    ),
    (
        "../x509kit/tests/data/real/23.der",
        &[Finding::ValidityTimeEncoding],
    ),
    (
        "../x509kit/tests/data/real/33.der",
        &[Finding::KeyUsageNotCritical],
    ),
    (
        "tests/data/chains/int-nobc.der",
        &[Finding::KeyCertSignWithoutCa],
    ),
    (
        "tests/data/chains/int-noca.der",
        &[Finding::KeyCertSignWithoutCa],
    ),
    (
        "tests/data/chains/pol-inhmap-ca2.der",
        &[Finding::PolicyMappingsNotCritical],
    ),
    (
        "tests/data/chains/pol-map-ca.der",
        &[Finding::PolicyMappingsNotCritical],
    ),
    (
        "tests/data/chains/legacy/lg-bmp-root.der",
        &[
            Finding::LegacyStringInSubject,
            Finding::LegacyStringInIssuer,
        ],
    ),
    (
        "tests/data/chains/legacy/lg-t61-root.der",
        &[
            Finding::LegacyStringInSubject,
            Finding::LegacyStringInIssuer,
        ],
    ),
    (
        "tests/data/chains/legacy/lg-t61c-root.der",
        &[
            Finding::LegacyStringInSubject,
            Finding::LegacyStringInIssuer,
        ],
    ),
];

#[test]
fn real_certificates_trip_the_findings_recorded_in_the_notes() {
    let root = env!("CARGO_MANIFEST_DIR");
    let dirs = [
        "../x509kit/tests/data/real",
        "tests/data/chains",
        "tests/data/chains/legacy",
        "tests/data/chains/hostname",
        "tests/data/rfc5280",
    ];
    let mut seen = 0;
    let mut measured = 0;
    for dir in dirs {
        let mut files: Vec<_> = std::fs::read_dir(format!("{root}/{dir}"))
            .unwrap_or_else(|e| panic!("{dir}: {e}"))
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "der"))
            .collect();
        files.sort();
        for path in files {
            let der = std::fs::read(&path).unwrap();
            let key = format!("{dir}/{}", path.file_name().unwrap().to_string_lossy());
            let Ok(view) = certpath::CertView::read(&der, &Policy::STRICT) else {
                continue; // a CRL or a fixture the reader refuses on purpose
            };
            seen += 1;
            let found: Vec<Finding> = view.profile_findings().iter().collect();
            let expected: &[Finding] = MEASURED
                .iter()
                .find(|(name, _)| *name == key)
                .map_or(&[], |(_, f)| f);
            measured += usize::from(!expected.is_empty());
            assert_eq!(found, expected, "{key}");
            // The strict profile on the certificate alone, as the target under an anchor of its own issuer and key
            // (the signature is the caller's, so the verifier accepts): refused exactly when a finding is fatal.
            let anchor = TrustAnchor::new(view.issuer(), view.spki());
            let mut inputs = Inputs::new(common::T2027);
            inputs.strict_profile = true;
            let result = validate(&[&der], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked);
            let first_fatal = found
                .iter()
                .copied()
                .find(|f| disposition(*f) == Disposition::Fatal);
            match (first_fatal, result) {
                (Some(f), Err(e)) => assert_eq!(
                    (e.step, e.reason),
                    (Step::Profile, Reason::ProfileViolation(f)),
                    "{key}"
                ),
                (None, Ok(out)) => {
                    let warnings: Vec<_> = out.warnings.iter().map(|w| w.finding).collect();
                    assert_eq!(warnings, found, "{key}");
                }
                // Clean as far as the profile goes, refused by a later step (the 40 certificates are mostly expired).
                (None, Err(e)) => assert_ne!(e.step, Step::Profile, "{key}"),
                (Some(_), Ok(_)) => panic!("{key}: a fatal finding was accepted"),
            }
        }
    }
    assert_eq!(measured, MEASURED.len());
    assert!(seen > 100, "{seen} certificates read");
}

/// Over a path: every certificate is linted, warnings carry the position and come in path order, the first fatal
/// finding in path order refuses the path before the signature step of that certificate, and the trust anchor
/// certificate is not linted (it is not a certificate of the path, RFC 5280 6.2).
#[test]
fn the_lint_runs_over_every_certificate_of_the_path() {
    let key_id = |arcs: &[u64], id: u8| ext(arcs, false, &tlv(0x04, &[id; 20]));
    let mut mid = Cert::clean_ca().set(SKI_ARCS, Some(key_id(SKI_ARCS, 1)));
    mid.subject = cn("Mid");
    mid.exts.push(ext(
        POLICY_MAPPINGS,
        false,
        &seq(&[&seq(&[
            &oid(&[2, 16, 840, 1, 101, 3, 2, 1, 48, 1]),
            &oid(&[2, 16, 840, 1, 101, 3, 2, 1, 48, 2]),
        ])]),
    ));
    let mut leaf = Cert::clean().set(SKI_ARCS, None);
    leaf.issuer = cn("Mid");
    let (mid_der, leaf_der) = (mid.der(), leaf.der());
    // The anchor certificate itself has findings (no key identifiers, a CA without keyUsage): not linted.
    let mut root = Cert::clean_ca().set(SKI_ARCS, None).set(ID_KEY_USAGE, None);
    root.subject = cn("Root");
    let root_der = root.der();
    let anchor = anchor_of(&root_der);
    let mut inputs = Inputs::new(common::T2027);
    inputs.strict_profile = true;
    let run = |path: &[&[u8]], verifier: &dyn certpath::SignatureVerifier| {
        validate(path, &anchor, &inputs, verifier, &AssumeNotRevoked).map(|o| o.warnings)
    };
    let warnings = run(&[&mid_der, &leaf_der], &AcceptAll).unwrap();
    assert_eq!(
        warnings,
        vec![
            Warning {
                index: 0,
                finding: Finding::PolicyMappingsNotCritical
            },
            Warning {
                index: 1,
                finding: Finding::EndEntityWithoutSubjectKeyIdentifier
            },
        ]
    );
    // A fatal finding in the second certificate is reported at position 1; in both, at position 0 (the first).
    let mut bad_leaf = leaf.clone();
    bad_leaf.serial = vec![0];
    let bad_leaf_der = bad_leaf.der();
    let e = run(&[&mid_der, &bad_leaf_der], &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (
            Step::Profile,
            1,
            Reason::ProfileViolation(Finding::SerialNotPositive)
        )
    );
    let mut bad_mid = mid.clone();
    bad_mid.unique_id = true;
    let bad_mid_der = bad_mid.der();
    let e = run(&[&bad_mid_der, &bad_leaf_der], &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (
            Step::Profile,
            0,
            Reason::ProfileViolation(Finding::UniqueIdentifiersPresent)
        )
    );
    // The profile step comes before the signature of the same certificate.
    let e = run(&[&mid_der, &bad_leaf_der], &common::Table::default()).unwrap_err();
    assert_eq!((e.step, e.index), (Step::Signature, 0));
    let e = run(&[&bad_mid_der, &leaf_der], &common::Table::default()).unwrap_err();
    assert_eq!((e.step, e.index), (Step::Profile, 0));
    // The error is a fixed value: its text names the finding by the lint's own identifier and copies nothing.
    assert_eq!(
        format!("{e}"),
        "path validation failed at certificate 0 in step Profile: ProfileViolation(UniqueIdentifiersPresent)"
    );
}

/// Two implementations of the A.1 `ub-*` bounds, `certpath::profile::violations` (B7) and x509kit's `size-*` findings,
/// agree on every attribute type, every string type they both count and the lengths 0, 1, the bound and one over: the
/// second one is a read of the first. (An empty or Teletex value is where they differ, as `provoked` shows.)
#[test]
fn the_lint_and_the_own_bound_check_agree() {
    let pairs: [(&[u64], Bound, Finding, u8); 11] = [
        (SURNAME, Bound::Name, Finding::SizeName, UTF8),
        (CN_OID, Bound::CommonName, Finding::SizeCommonName, UTF8),
        (
            LOCALITY,
            Bound::LocalityName,
            Finding::SizeLocalityName,
            UTF8,
        ),
        (STATE, Bound::StateName, Finding::SizeStateName, UTF8),
        (
            ORG_OID,
            Bound::OrganizationName,
            Finding::SizeOrganizationName,
            UTF8,
        ),
        (
            OU_OID,
            Bound::OrganizationalUnitName,
            Finding::SizeOrganizationalUnitName,
            UTF8,
        ),
        (TITLE, Bound::Title, Finding::SizeTitle, UTF8),
        (
            SERIAL,
            Bound::SerialNumber,
            Finding::SizeSerialNumber,
            PRINTABLE,
        ),
        (PSEUDONYM, Bound::Pseudonym, Finding::SizePseudonym, UTF8),
        (EMAIL, Bound::EmailAddress, Finding::SizeEmailAddress, IA5),
        (
            COUNTRY,
            Bound::CountryName,
            Finding::SizeCountryName,
            PRINTABLE,
        ),
    ];
    for (arcs, bound, finding, tag) in pairs {
        let mut lengths = vec![
            bound.min().saturating_sub(1),
            bound.min(),
            bound.max(),
            bound.max() + 1,
        ];
        lengths.dedup();
        for n in lengths {
            // The same text as UTF8String, as its own alphabet, and as BMPString and UniversalString when short.
            let mut values: Vec<(u8, Vec<u8>)> = vec![(tag, vec![b'a'; n])];
            if n <= 255 {
                values.push((BMP, [0, b'a'].repeat(n)));
                values.push((UNIVERSAL, [0, 0, 0, b'a'].repeat(n)));
            }
            for (t, octets) in values {
                let mut c = Cert::clean();
                c.subject = name(&[raw(arcs, t, &octets)]);
                let der = c.der();
                let view = certpath::CertView::read(&der, &Policy::STRICT).unwrap();
                let own =
                    profile::first_violation(view.subject(), TeletexMapping::Refuse).is_some();
                let lint = view.profile_findings().contains(finding);
                assert_eq!(
                    own,
                    lint,
                    "{} with {n} characters as string type {t:#x}",
                    bound.id()
                );
                assert_eq!(own, n < bound.min() || n > bound.max());
            }
        }
    }
}
