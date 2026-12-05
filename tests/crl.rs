//! CRL based revocation, RFC 5280 6.1.3 (a) (3) by the algorithm of 6.3, over caller-supplied CRLs.
//!
//! Chains and CRLs are built here with the small DER writers of `tests/common` and `tests/support/crl_builder.rs`;
//! signatures are dummies and the verifier below decides by table, so a CRL is accepted exactly when its signed
//! octets were registered with the key that must verify it.
#![allow(clippy::large_types_passed_by_value)]
mod common;
#[path = "support/crl_builder.rs"]
mod crl_builder;

use std::collections::HashMap;

use certpath::{
    Assessment, Cause, CertView, CrlChecker, CrlInput, CrlSet, Error, Inputs, MissingInfo, Reason,
    SignatureRequest, SignatureVerifier, Status, Step, Verdict, validate,
};
use common::{
    Builder, ID_BASIC_CONSTRAINTS, ID_KEY_USAGE, T2027, anchor_from_parts, basic_constraints, cn,
    ext, key_usage, spki,
};
use crl_builder::{
    CrlBuilder, Dp, Entry, ID_CE_CRL_DISTRIBUTION_POINTS, Idp, crl_dp_ext, dir_name, freshest_ext,
    full_name, reason_flags, uri_name,
};
use x509kit::crl::CrlReason;

const ROOT_KEY: u8 = 1;
const INT_KEY: u8 = 2;
const LEAF_KEY: u8 = 3;
const SIGNER_KEY: u8 = 4;
const LEAF_SERIAL: u64 = 7;
/// `Builder::new` gives every certificate serial 1; the intermediate keeps it.
const INT_SERIAL: u64 = 1;

/// Accepts any request that is not a registered CRL; a registered CRL needs the registered signature and key.
#[derive(Default)]
struct Sv {
    crl: HashMap<Vec<u8>, (Vec<u8>, Vec<u8>)>,
    unsupported: bool,
}

impl SignatureVerifier for Sv {
    fn verify(&self, r: &SignatureRequest<'_>) -> Verdict {
        match self.crl.get(r.signed) {
            Some((sig, key)) => {
                if self.unsupported {
                    Verdict::Unsupported
                } else if sig == r.signature && key == r.key.spki.encoding {
                    Verdict::Accepted
                } else {
                    Verdict::Rejected
                }
            }
            None => Verdict::Accepted,
        }
    }
}

fn ca_exts(b: Builder, usage: &[u8]) -> Builder {
    b.with(ext(
        ID_BASIC_CONSTRAINTS,
        true,
        &basic_constraints(true, None),
    ))
    .with(ext(ID_KEY_USAGE, true, &key_usage(usage)))
}

struct World {
    int: Vec<u8>,
    leaf: Vec<u8>,
    sv: Sv,
    time: i64,
}

impl World {
    /// Root (the anchor, key 1) issues Int (key 2, keyCertSign and cRLSign) which issues Leaf (key 3, serial 7).
    fn new(leaf_exts: Vec<Vec<u8>>) -> Self {
        let int = ca_exts(Builder::new("Root", "Int", INT_KEY), &[5, 6]).build();
        Self::with_int(int, leaf_exts)
    }

    fn with_int(int: Vec<u8>, leaf_exts: Vec<Vec<u8>>) -> Self {
        let mut leaf = Builder::new("Int", "Leaf", LEAF_KEY);
        leaf.serial = u8::try_from(LEAF_SERIAL).unwrap();
        for e in leaf_exts {
            leaf = leaf.with(e);
        }
        Self {
            int,
            leaf: leaf.build(),
            sv: Sv::default(),
            time: T2027,
        }
    }

    /// Register `crl` as signed by the key `signer_key`; return its DER.
    fn sign(&mut self, crl: &CrlBuilder, signer_key: u8) -> Vec<u8> {
        let der = crl.build();
        let read = x509kit::crl::read_crl(&der).expect("the built CRL reads");
        self.sv.crl.insert(
            read.tbs_cert_list.to_vec(),
            (read.signature_value.data().to_vec(), spki(signer_key)),
        );
        der
    }

    /// An empty CRL by Root, so that the intermediate certificate passes.
    fn root_crl(&mut self) -> Vec<u8> {
        self.sign(&CrlBuilder::new(&cn("Root")), ROOT_KEY)
    }

    /// The full run: `validate` over Int and Leaf with a checker over `crls`.
    fn validate(
        &self,
        crls: &[CrlInput<'_>],
        configure: impl FnOnce(CrlChecker<'_>) -> CrlChecker<'_>,
    ) -> Result<(), Error> {
        let (n, k) = (cn("Root"), spki(ROOT_KEY));
        let anchor = anchor_from_parts(&n, &k);
        let path: [&[u8]; 2] = [&self.int, &self.leaf];
        let inputs = Inputs::new(self.time);
        let checker = configure(CrlChecker::new(
            &path,
            anchor,
            &inputs,
            &self.sv,
            CrlSet::new(crls),
        ));
        validate(&path, &anchor, &inputs, &self.sv, &checker).map(|_| ())
    }

    /// The lookup for the leaf alone.
    fn leaf(
        &self,
        crls: &[CrlInput<'_>],
        configure: impl FnOnce(CrlChecker<'_>) -> CrlChecker<'_>,
    ) -> Assessment {
        let (n, k) = (cn("Root"), spki(ROOT_KEY));
        let anchor = anchor_from_parts(&n, &k);
        let path: [&[u8]; 2] = [&self.int, &self.leaf];
        let inputs = Inputs::new(self.time);
        let checker = configure(CrlChecker::new(
            &path,
            anchor,
            &inputs,
            &self.sv,
            CrlSet::new(crls),
        ));
        let view = CertView::read(&self.leaf, &x509kit::Policy::STRICT).unwrap();
        checker.assess(1, &view, self.time)
    }
}

fn same(c: CrlChecker<'_>) -> CrlChecker<'_> {
    c
}

fn soft(c: CrlChecker<'_>) -> CrlChecker<'_> {
    c.with_missing_info(MissingInfo::SoftFail)
}

/// The CRL bytes and paths are leaked: the tests are short-lived processes and the inputs borrow them.
fn leak(v: &[u8]) -> &'static [u8] {
    Box::leak(v.to_vec().into_boxed_slice())
}

fn leak_path(path: &[&[u8]]) -> &'static [&'static [u8]] {
    let v: Vec<&'static [u8]> = path.iter().map(|d| leak(d)).collect();
    Box::leak(v.into_boxed_slice())
}

fn delegated(der: &[u8], path: &[&[u8]]) -> CrlInput<'static> {
    CrlInput::delegated(leak(der), leak_path(path))
}

fn by_ca(ders: &[&[u8]]) -> Vec<CrlInput<'static>> {
    ders.iter().map(|d| CrlInput::by_ca(leak(d))).collect()
}

fn leaf_crl() -> CrlBuilder {
    CrlBuilder::new(&cn("Int"))
}

#[test]
fn a_current_crl_without_the_certificate_proves_it_not_revoked() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let good = w.sign(&leaf_crl(), INT_KEY);
    let crls = by_ca(&[&root, &good]);
    assert_eq!(w.leaf(&crls, same), Assessment::NotRevoked);
    assert_eq!(w.validate(&crls, same), Ok(()));
}

#[test]
fn a_listed_certificate_is_revoked_with_its_reason() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    // Another serial on the CRL does not matter; the leaf's does.
    let crl = leaf_crl()
        .entry(Entry::new(99).reason(1))
        .entry(Entry::new(LEAF_SERIAL).reason(3));
    let der = w.sign(&crl, INT_KEY);
    let crls = by_ca(&[&root, &der]);
    assert_eq!(
        w.leaf(&crls, same),
        Assessment::Revoked(CrlReason::AffiliationChanged)
    );
    let e = w.validate(&crls, same).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Revocation, 1, Reason::Revoked)
    );
    // No reason code means unspecified.
    let der = w.sign(&leaf_crl().entry(Entry::new(LEAF_SERIAL)), INT_KEY);
    let crls = by_ca(&[&root, &der]);
    assert_eq!(
        w.leaf(&crls, same),
        Assessment::Revoked(CrlReason::Unspecified)
    );
    // A listing of the intermediate on the root's CRL fails the path at index 0.
    let root_revokes = w.sign(
        &CrlBuilder::new(&cn("Root")).entry(Entry::new(INT_SERIAL)),
        ROOT_KEY,
    );
    let good = w.sign(&leaf_crl(), INT_KEY);
    let crls = by_ca(&[&root_revokes, &good]);
    assert_eq!(w.validate(&crls, same).unwrap_err().index, 0);
}

#[test]
fn certificate_hold_is_a_revocation_and_remove_from_crl_is_not_in_a_complete_crl() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let hold = w.sign(
        &leaf_crl().entry(Entry::new(LEAF_SERIAL).reason(6)),
        INT_KEY,
    );
    let crls = by_ca(&[&root, &hold]);
    assert_eq!(
        w.leaf(&crls, same),
        Assessment::Revoked(CrlReason::CertificateHold)
    );
    // removeFromCRL may only appear in a delta CRL (5.3.1): a complete CRL carrying it is not used, so it can
    // neither revoke nor clear anything, and the certificate has no applicable CRL.
    let bad = w.sign(
        &leaf_crl().entry(Entry::new(LEAF_SERIAL).reason(8)),
        INT_KEY,
    );
    let crls = by_ca(&[&root, &bad]);
    assert_eq!(
        w.leaf(&crls, same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
}

#[test]
fn invalidity_date_and_revocation_date_do_not_decide() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    // Validation time is 2027-01-01. The entry says revoked 2026-11-01; the invalidity date is far in the past or
    // far in the future: either way the certificate is on the CRL and is revoked.
    for date in ["19900101000000Z", "20990101000000Z"] {
        let crl = leaf_crl().entry(Entry::new(LEAF_SERIAL).reason(1).invalidity(date));
        let der = w.sign(&crl, INT_KEY);
        let crls = by_ca(&[&root, &der]);
        assert_eq!(
            w.leaf(&crls, same),
            Assessment::Revoked(CrlReason::KeyCompromise),
            "{date}"
        );
    }
    // A revocation date after the validation time is not consulted either (6.3.3 (j) looks at the entry only).
    let mut entry = Entry::new(LEAF_SERIAL);
    entry.date = common::utc("280101000000Z");
    let der = w.sign(&leaf_crl().entry(entry), INT_KEY);
    let crls = by_ca(&[&root, &der]);
    assert_eq!(
        w.leaf(&crls, same),
        Assessment::Revoked(CrlReason::Unspecified)
    );
}

#[test]
fn missing_information_is_a_hard_failure_unless_the_caller_softens_it() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    // Only the root's CRL: nothing covers the leaf.
    let crls = by_ca(&[&root]);
    assert_eq!(
        w.leaf(&crls, same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
    let e = w.validate(&crls, same).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Revocation, 1, Reason::RevocationUnknown)
    );
    // An empty set is a supplied source with nothing in it: still a hard failure, at the first certificate.
    let e = w.validate(&[], same).unwrap_err();
    assert_eq!((e.index, e.reason), (0, Reason::RevocationUnknown));
    // Soft failure passes the unknown ones.
    assert_eq!(w.validate(&crls, soft), Ok(()));
    assert_eq!(w.validate(&[], soft), Ok(()));
    // ... but never a revoked one.
    let revoked = w.sign(&leaf_crl().entry(Entry::new(LEAF_SERIAL)), INT_KEY);
    let crls = by_ca(&[&root, &revoked]);
    assert_eq!(w.validate(&crls, soft).unwrap_err().reason, Reason::Revoked);
    // The policy maps the assessment, nothing else.
    assert_eq!(MissingInfo::default(), MissingInfo::HardFail);
    assert_eq!(MissingInfo::HardFail.for_undetermined(), Status::Unknown);
    assert_eq!(MissingInfo::SoftFail.for_undetermined(), Status::NotRevoked);
}

#[test]
fn a_crl_must_be_current_at_the_validation_time() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let case = |w: &mut World, this: &str, next: Option<&str>| {
        let der = w.sign(&leaf_crl().times(this, next), INT_KEY);
        let crls = by_ca(&[&root, &der]);
        w.leaf(&crls, same)
    };
    let none = Assessment::Undetermined(Cause::NoApplicableCrl);
    // 2027-01-01T00:00:00Z is the validation time. Both ends are inclusive.
    assert_eq!(
        case(&mut w, "270101000000Z", Some("270101000001Z")),
        Assessment::NotRevoked
    );
    assert_eq!(
        case(&mut w, "261231235959Z", Some("270101000000Z")),
        Assessment::NotRevoked
    );
    // Not yet issued, and past nextUpdate.
    assert_eq!(case(&mut w, "270101000001Z", Some("270201000000Z")), none);
    assert_eq!(case(&mut w, "261201000000Z", Some("261231235959Z")), none);
    // No nextUpdate: the profile requires one and this crate does not guess (docs/notes/revocation.md).
    assert_eq!(case(&mut w, "261201000000Z", None), none);
}

#[test]
fn the_crl_issuer_must_be_the_certificate_issuer_and_the_signature_must_verify() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let none = Assessment::Undetermined(Cause::NoApplicableCrl);
    // Another issuer name.
    let other = w.sign(&CrlBuilder::new(&cn("Other")), INT_KEY);
    assert_eq!(w.leaf(&by_ca(&[&root, &other]), same), none);
    // Right name, signed by the wrong key (the root's rather than the intermediate's).
    let wrong = w.sign(&leaf_crl(), ROOT_KEY);
    assert_eq!(w.leaf(&by_ca(&[&root, &wrong]), same), none);
    // Right name and key but the registered signature differs: a one-bit change in the signature.
    let mut tampered = w.sign(&leaf_crl(), INT_KEY);
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(w.leaf(&by_ca(&[&root, &tampered]), same), none);
    // A verifier that does not support the algorithm gives no answer, never a pass.
    let ok = w.sign(&leaf_crl(), INT_KEY);
    w.sv.unsupported = true;
    assert_eq!(w.leaf(&by_ca(&[&root, &ok]), same), none);
    w.sv.unsupported = false;
    assert_eq!(w.leaf(&by_ca(&[&root, &ok]), same), Assessment::NotRevoked);
}

#[test]
fn a_crl_that_does_not_read_or_has_an_unprocessable_critical_extension_is_not_used() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let none = Assessment::Undetermined(Cause::NoApplicableCrl);
    let unknown = [1, 2, 3, 4, 5, 6];
    // A critical extension of the CRL that is not processed: the CRL must not be used (5.2 paragraph 1).
    let crit = w.sign(&leaf_crl().ext(ext(&unknown, true, &[0x05, 0x00])), INT_KEY);
    assert_eq!(w.leaf(&by_ca(&[&root, &crit]), same), none);
    // The same extension non-critical is ignored.
    let noncrit = w.sign(
        &leaf_crl().ext(ext(&unknown, false, &[0x05, 0x00])),
        INT_KEY,
    );
    assert_eq!(
        w.leaf(&by_ca(&[&root, &noncrit]), same),
        Assessment::NotRevoked
    );
    // A critical entry extension that is not processed (5.3 paragraph 1), on an entry for another serial: the CRL
    // is unusable for every certificate.
    let entry = Entry::new(99).with(ext(&unknown, true, &[0x05, 0x00]));
    let bad_entry = w.sign(&leaf_crl().entry(entry), INT_KEY);
    assert_eq!(w.leaf(&by_ca(&[&root, &bad_entry]), same), none);
    // Garbage and an empty input are not CRLs.
    let junk: &'static [u8] = &[0x30, 0x03, 0x02, 0x01, 0x00];
    let crls = vec![
        CrlInput::by_ca(junk),
        CrlInput::by_ca(&[]),
        CrlInput::by_ca(Box::leak(root.clone().into_boxed_slice())),
    ];
    assert_eq!(w.leaf(&crls, same), none);
}

#[test]
fn the_crl_issuer_certificate_needs_key_usage_with_crlsign() {
    // Int without keyUsage at all (RFC 10007 4): the CRL it signs is not used.
    let int = Builder::new("Root", "Int", INT_KEY)
        .with(ext(
            ID_BASIC_CONSTRAINTS,
            true,
            &basic_constraints(true, None),
        ))
        .build();
    let mut w = World::with_int(int, vec![]);
    let root = w.root_crl();
    let der = w.sign(&leaf_crl(), INT_KEY);
    let none = Assessment::Undetermined(Cause::NoApplicableCrl);
    assert_eq!(w.leaf(&by_ca(&[&root, &der]), same), none);
    // keyUsage present with keyCertSign but no cRLSign: not used either.
    let int = ca_exts(Builder::new("Root", "Int", INT_KEY), &[5]).build();
    let mut w = World::with_int(int, vec![]);
    let root = w.root_crl();
    let der = w.sign(&leaf_crl(), INT_KEY);
    assert_eq!(w.leaf(&by_ca(&[&root, &der]), same), none);
    // With cRLSign it is used.
    let int = ca_exts(Builder::new("Root", "Int", INT_KEY), &[6, 5]).build();
    let mut w = World::with_int(int, vec![]);
    let root = w.root_crl();
    let der = w.sign(&leaf_crl(), INT_KEY);
    assert_eq!(w.leaf(&by_ca(&[&root, &der]), same), Assessment::NotRevoked);
}

#[test]
fn a_version_1_crl_issuer_certificate_has_no_key_usage_to_check() {
    // RFC 10007 4: the check is made for version 3 certificates only. A v1 intermediate is accepted by the caller's
    // declaration (6.1.4 (k)), and the CRL it signs is used.
    let mut int = Builder::new("Root", "Int", INT_KEY);
    int.version3 = false;
    let mut w = World::with_int(int.build(), vec![]);
    let root = w.root_crl();
    let der = w.sign(&leaf_crl(), INT_KEY);
    assert_eq!(w.leaf(&by_ca(&[&root, &der]), same), Assessment::NotRevoked);
}

#[test]
fn the_anchor_certificate_key_usage_is_checked_when_the_caller_gives_it() {
    let mut w = World::new(vec![]);
    let der = w.sign(&CrlBuilder::new(&cn("Root")), ROOT_KEY);
    let leaf_crl = w.sign(&leaf_crl(), INT_KEY);
    let crls = by_ca(&[&der, &leaf_crl]);
    // A root certificate with cRLSign: the root's CRL is used.
    let good = ca_exts(Builder::new("Root", "Root", ROOT_KEY), &[5, 6]).build();
    let good = leak(&good);
    assert_eq!(
        w.validate(&crls, move |c| c.with_anchor_certificate(good)),
        Ok(())
    );
    // One without: the root's CRL is refused, and the intermediate has no applicable CRL.
    let bad = ca_exts(Builder::new("Root", "Root", ROOT_KEY), &[5]).build();
    let bad = leak(&bad);
    let e = w
        .validate(&crls, move |c| c.with_anchor_certificate(bad))
        .unwrap_err();
    assert_eq!((e.index, e.reason), (0, Reason::RevocationUnknown));
    // Without the certificate the check cannot be made and is skipped (docs/notes/revocation.md).
    assert_eq!(w.validate(&crls, same), Ok(()));
}

/// A certificate with a CRL distribution point and the matching CRL scope checks.
#[test]
fn distribution_point_and_issuing_distribution_point_names_must_agree() {
    let dp_uri = "http://crl.example/int.crl";
    let leaf_ext = crl_dp_ext(&[Dp::uri(dp_uri)]);
    let mut w = World::new(vec![leaf_ext]);
    let root = w.root_crl();
    let none = Assessment::Undetermined(Cause::NoApplicableCrl);
    let check = |w: &mut World, idp: Option<Idp>| {
        let mut b = leaf_crl().entry(Entry::new(LEAF_SERIAL));
        if let Some(i) = idp {
            b = b.idp(&i);
        }
        let der = w.sign(&b, INT_KEY);
        w.leaf(&by_ca(&[&root, &der]), same)
    };
    let revoked = Assessment::Revoked(CrlReason::Unspecified);
    // No IDP: the CRL covers everything the issuer issued.
    assert_eq!(check(&mut w, None), revoked);
    // An IDP naming the same point.
    let named = |u: &str| Idp {
        name: Some(full_name(&[uri_name(u)])),
        ..Idp::default()
    };
    assert_eq!(check(&mut w, Some(named(dp_uri))), revoked);
    // An IDP naming another point: not this certificate's CRL.
    assert_eq!(
        check(&mut w, Some(named("http://crl.example/other.crl"))),
        none
    );
    // One of several names matching is enough.
    let two = Idp {
        name: Some(full_name(&[
            uri_name("http://crl.example/other.crl"),
            uri_name(dp_uri),
        ])),
        ..Idp::default()
    };
    assert_eq!(check(&mut w, Some(two)), revoked);
}

#[test]
fn the_idp_user_ca_and_attribute_flags_scope_the_crl() {
    // Leaf: not a CA. The intermediate (index 0) is a CA.
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let none = Assessment::Undetermined(Cause::NoApplicableCrl);
    let leaf_with = |w: &mut World, idp: Idp| {
        let der = w.sign(
            &leaf_crl().entry(Entry::new(LEAF_SERIAL)).idp(&idp),
            INT_KEY,
        );
        w.leaf(&by_ca(&[&root, &der]), same)
    };
    let revoked = Assessment::Revoked(CrlReason::Unspecified);
    // onlyContainsUserCerts covers an end-entity certificate, onlyContainsCACerts does not.
    assert_eq!(
        leaf_with(
            &mut w,
            Idp {
                only_user: true,
                ..Idp::default()
            }
        ),
        revoked
    );
    assert_eq!(
        leaf_with(
            &mut w,
            Idp {
                only_ca: true,
                ..Idp::default()
            }
        ),
        none
    );
    // onlyContainsAttributeCerts is never for a public key certificate.
    assert_eq!(
        leaf_with(
            &mut w,
            Idp {
                only_attr: true,
                ..Idp::default()
            }
        ),
        none
    );
    // The other way round for a CA certificate: index 0 with a CRL from the root.
    let int_case = |w: &mut World, idp: Idp| {
        let crl = CrlBuilder::new(&cn("Root"))
            .entry(Entry::new(INT_SERIAL))
            .idp(&idp);
        let der = w.sign(&crl, ROOT_KEY);
        let good = w.sign(&leaf_crl(), INT_KEY);
        w.validate(&by_ca(&[&der, &good]), same)
    };
    assert_eq!(
        int_case(
            &mut w,
            Idp {
                only_ca: true,
                ..Idp::default()
            }
        )
        .unwrap_err()
        .reason,
        Reason::Revoked
    );
    // A user-only CRL does not cover the CA certificate, so there is no applicable CRL for it.
    assert_eq!(
        int_case(
            &mut w,
            Idp {
                only_user: true,
                ..Idp::default()
            }
        )
        .unwrap_err()
        .reason,
        Reason::RevocationUnknown
    );
}

#[test]
fn reasons_are_collected_across_crls_until_all_are_covered() {
    let dps = [
        Dp {
            reasons: Some(reason_flags(&[1, 2, 8])),
            ..Dp::uri("http://crl.example/compromise.crl")
        },
        Dp {
            reasons: Some(reason_flags(&[3, 4, 5, 6, 7])),
            ..Dp::uri("http://crl.example/routine.crl")
        },
    ];
    let mut w = World::new(vec![crl_dp_ext(&dps)]);
    let root = w.root_crl();
    let part = |reasons: &[u8], uri: &str, entry: Option<Entry>| {
        let mut b = leaf_crl().idp(&Idp {
            name: Some(full_name(&[uri_name(uri)])),
            only_some_reasons: Some(reason_flags(reasons)),
            ..Idp::default()
        });
        if let Some(e) = entry {
            b = b.entry(e);
        }
        b
    };
    let compromise = part(&[1, 2, 8], "http://crl.example/compromise.crl", None);
    let routine = part(&[3, 4, 5, 6, 7], "http://crl.example/routine.crl", None);
    let (c, r) = (w.sign(&compromise, INT_KEY), w.sign(&routine, INT_KEY));
    // Both: every reason covered, not revoked.
    assert_eq!(
        w.leaf(&by_ca(&[&root, &c, &r]), same),
        Assessment::NotRevoked
    );
    // Only one: the other reasons are not covered.
    assert_eq!(
        w.leaf(&by_ca(&[&root, &c]), same),
        Assessment::Undetermined(Cause::ReasonsNotCovered)
    );
    assert_eq!(
        w.leaf(&by_ca(&[&root, &r]), same),
        Assessment::Undetermined(Cause::ReasonsNotCovered)
    );
    // Revoked on the partial CRL: found without the other.
    let listed = part(
        &[1, 2, 8],
        "http://crl.example/compromise.crl",
        Some(Entry::new(LEAF_SERIAL).reason(1)),
    );
    let listed = w.sign(&listed, INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &listed]), same),
        Assessment::Revoked(CrlReason::KeyCompromise)
    );
    // A CRL whose reasons do not intersect the distribution point's adds nothing (6.3.3 (e)).
    let wrong_pair = part(&[3, 4, 5, 6, 7], "http://crl.example/compromise.crl", None);
    let wrong_pair = w.sign(&wrong_pair, INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &wrong_pair]), same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
}

#[test]
fn a_distribution_point_with_reasons_limits_a_crl_that_has_no_idp() {
    let dp = Dp {
        reasons: Some(reason_flags(&[1])),
        ..Dp::uri("http://crl.example/a.crl")
    };
    let mut w = World::new(vec![crl_dp_ext(&[dp])]);
    let root = w.root_crl();
    let der = w.sign(&leaf_crl(), INT_KEY);
    // The only distribution point supports keyCompromise alone: the certificate is not cleared for the rest, even
    // though the assumed distribution point then admits the same CRL (it has no reasons restriction): the CRL is
    // processed twice and the second pass covers all reasons.
    assert_eq!(w.leaf(&by_ca(&[&root, &der]), same), Assessment::NotRevoked);
}

// Indirect CRLs and delegated CRL issuers.

fn signer_cert(usage: &[u8]) -> Vec<u8> {
    let mut b = Builder::new("Root", "Signer", SIGNER_KEY);
    b.serial = 4;
    ca_exts(b, usage).build()
}

#[test]
fn a_delegated_indirect_crl_is_used_when_its_issuer_is_certified_for_it() {
    // The leaf names the signer as its cRLIssuer; the signer's CRL is indirect and lists the leaf under the
    // certificateIssuer of Int.
    let dp = Dp {
        name: Some(full_name(&[uri_name("http://crl.example/signer.crl")])),
        reasons: None,
        crl_issuer: Some(vec![dir_name(&cn("Signer"))]),
    };
    let mut w = World::new(vec![crl_dp_ext(&[dp])]);
    let root = w.root_crl();
    let signer = signer_cert(&[6]);
    let indirect = Idp {
        indirect: true,
        ..Idp::default()
    };
    let crl = |entries: Vec<Entry>, idp: &Idp| {
        let mut b = CrlBuilder::new(&cn("Signer")).idp(idp);
        for e in entries {
            b = b.entry(e);
        }
        b
    };
    let with_path = |der: &[u8]| delegated(der, &[&signer]);
    let by_root = || CrlInput::by_ca(leak(&root));
    let revoked = Assessment::Revoked(CrlReason::KeyCompromise);
    let listed = crl(
        vec![Entry::new(LEAF_SERIAL).reason(1).issuer(&cn("Int"))],
        &indirect,
    );
    let der = w.sign(&listed, SIGNER_KEY);
    assert_eq!(w.leaf(&[by_root(), with_path(&der)], same), revoked);
    // The same serial attributed to another certificate issuer does not match.
    let other_issuer = crl(
        vec![Entry::new(LEAF_SERIAL).reason(1).issuer(&cn("Elsewhere"))],
        &indirect,
    );
    let der2 = w.sign(&other_issuer, SIGNER_KEY);
    assert_eq!(
        w.leaf(&[by_root(), with_path(&der2)], same),
        Assessment::NotRevoked
    );
    // An entry with no certificateIssuer continues the issuer of the entry before it (5.3.3): the second entry
    // inherits Int and is the leaf.
    let inherited = crl(
        vec![
            Entry::new(50).issuer(&cn("Int")),
            Entry::new(LEAF_SERIAL).reason(5),
        ],
        &indirect,
    );
    let der3 = w.sign(&inherited, SIGNER_KEY);
    assert_eq!(
        w.leaf(&[by_root(), with_path(&der3)], same),
        Assessment::Revoked(CrlReason::CessationOfOperation)
    );
    // The first entry with no certificateIssuer is the CRL issuer's own, which is not Int.
    let first_default = crl(vec![Entry::new(LEAF_SERIAL)], &indirect);
    let der4 = w.sign(&first_default, SIGNER_KEY);
    assert_eq!(
        w.leaf(&[by_root(), with_path(&der4)], same),
        Assessment::NotRevoked
    );
    // The CRL must assert indirectCRL when the distribution point names a cRLIssuer (6.3.3 (b) (1)).
    let direct = crl(
        vec![Entry::new(LEAF_SERIAL)],
        &Idp {
            only_user: true,
            ..Idp::default()
        },
    );
    let der5 = w.sign(&direct, SIGNER_KEY);
    let none = Assessment::Undetermined(Cause::NoApplicableCrl);
    assert_eq!(w.leaf(&[by_root(), with_path(&der5)], same), none);
    // The signer's certificate must have cRLSign (RFC 10007).
    let bad_signer = signer_cert(&[5]);
    assert_eq!(
        w.leaf(&[by_root(), delegated(&der, &[&bad_signer])], same),
        none
    );
    // The issuer path must be a path from the anchor: a signer certificate issued by someone else is refused by the
    // path validation (here by the verifier through the chain: a different issuer name).
    let stray = ca_exts(Builder::new("Stranger", "Signer", SIGNER_KEY), &[6]).build();
    assert_eq!(w.leaf(&[by_root(), delegated(&der, &[&stray])], same), none);
    // A CRL signed by the CA's key itself (no issuer path) is not the signer's: the names differ.
    assert_eq!(
        w.leaf(&[by_root(), CrlInput::by_ca(leak(&der))], same),
        none
    );
    // The path's last certificate must be the CRL issuer: a signer path whose subject is another name.
    let other_subject = ca_exts(Builder::new("Root", "Someone", SIGNER_KEY), &[6]).build();
    assert_eq!(
        w.leaf(&[by_root(), delegated(&der, &[&other_subject])], same),
        none
    );
}

#[test]
fn a_certificate_issuer_extension_belongs_to_an_indirect_crl() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let crl = leaf_crl().entry(Entry::new(LEAF_SERIAL).issuer(&cn("Int")));
    let der = w.sign(&crl, INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &der]), same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
    // With indirectCRL asserted by a CRL whose issuer is the certificate issuer, the same entry revokes.
    let der = w.sign(
        &crl.idp(&Idp {
            indirect: true,
            ..Idp::default()
        }),
        INT_KEY,
    );
    assert_eq!(
        w.leaf(&by_ca(&[&root, &der]), same),
        Assessment::Revoked(CrlReason::Unspecified)
    );
}

// Delta CRLs.

/// A leaf that points at a delta CRL source (freshestCRL), so that deltas are required.
fn delta_world() -> World {
    World::new(vec![freshest_ext(&[Dp::uri(
        "http://crl.example/delta.crl",
    )])])
}

#[test]
fn a_delta_crl_updates_the_complete_crl() {
    let mut w = delta_world();
    let root = w.root_crl();
    // Complete CRL 5: the leaf is on hold. Delta 6 (base 5) releases it.
    let complete = w.sign(
        &leaf_crl()
            .number(5)
            .entry(Entry::new(LEAF_SERIAL).reason(6)),
        INT_KEY,
    );
    let release = w.sign(
        &leaf_crl()
            .delta(6, 5)
            .entry(Entry::new(LEAF_SERIAL).reason(8)),
        INT_KEY,
    );
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete, &release]), same),
        Assessment::NotRevoked
    );
    // Without the delta the hold stands.
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete]), same),
        Assessment::Revoked(CrlReason::CertificateHold)
    );
    // With deltas switched off the delta is ignored and the hold stands.
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete, &release]), |c| c
            .with_use_deltas(false)),
        Assessment::Revoked(CrlReason::CertificateHold)
    );
    // A delta that revokes a certificate the complete CRL does not list.
    let clean = w.sign(&leaf_crl().number(5), INT_KEY);
    let revoke = w.sign(
        &leaf_crl()
            .delta(6, 5)
            .entry(Entry::new(LEAF_SERIAL).reason(4)),
        INT_KEY,
    );
    assert_eq!(
        w.leaf(&by_ca(&[&root, &clean, &revoke]), same),
        Assessment::Revoked(CrlReason::Superseded)
    );
    // The delta wins over the complete CRL, and the later delta wins over the earlier one (5.2.4 paragraph 23).
    let early = w.sign(
        &leaf_crl()
            .delta(6, 5)
            .times("261101000000Z", Some("271101000000Z"))
            .entry(Entry::new(LEAF_SERIAL).reason(4)),
        INT_KEY,
    );
    let late = w.sign(
        &leaf_crl()
            .delta(7, 5)
            .times("261201000000Z", Some("271101000000Z"))
            .entry(Entry::new(LEAF_SERIAL).reason(8)),
        INT_KEY,
    );
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete, &early, &late]), same),
        Assessment::NotRevoked
    );
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete, &late, &early]), same),
        Assessment::NotRevoked
    );
}

#[test]
fn a_delta_crl_is_combined_only_when_the_four_conditions_hold() {
    let mut w = delta_world();
    let root = w.root_crl();
    let complete = w.sign(
        &leaf_crl()
            .number(5)
            .entry(Entry::new(LEAF_SERIAL).reason(6)),
        INT_KEY,
    );
    let release =
        |w: &mut World, b: CrlBuilder| w.sign(&b.entry(Entry::new(LEAF_SERIAL).reason(8)), INT_KEY);
    let held = Assessment::Revoked(CrlReason::CertificateHold);
    let good = release(&mut w, leaf_crl().delta(6, 5));
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete, &good]), same),
        Assessment::NotRevoked
    );
    // (c) the complete CRL number is below the base number.
    let base_too_high = release(&mut w, leaf_crl().delta(8, 6));
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete, &base_too_high]), same),
        held
    );
    // (d) the complete CRL number is not below the delta's number.
    let not_after = release(&mut w, leaf_crl().delta(5, 5));
    assert_eq!(w.leaf(&by_ca(&[&root, &complete, &not_after]), same), held);
    // (c) allows a complete CRL number above the base.
    let base_lower = release(&mut w, leaf_crl().delta(9, 2));
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete, &base_lower]), same),
        Assessment::NotRevoked
    );
    // (b) the scopes differ: the delta carries an IDP the complete CRL does not.
    let scope = release(
        &mut w,
        leaf_crl().delta(6, 5).idp(&Idp {
            only_user: true,
            ..Idp::default()
        }),
    );
    assert_eq!(w.leaf(&by_ca(&[&root, &complete, &scope]), same), held);
    // 6.3.3 (c) (3): the authority key identifiers differ.
    let other_aki = release(&mut w, leaf_crl().delta(6, 5).aki(9));
    assert_eq!(w.leaf(&by_ca(&[&root, &complete, &other_aki]), same), held);
    // (a) another issuer.
    let other_issuer = w.sign(
        &CrlBuilder::new(&cn("Other"))
            .delta(6, 5)
            .entry(Entry::new(LEAF_SERIAL).reason(8)),
        INT_KEY,
    );
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete, &other_issuer]), same),
        held
    );
    // The delta is not current.
    let old = release(
        &mut w,
        leaf_crl()
            .delta(6, 5)
            .times("261101000000Z", Some("261231235959Z")),
    );
    assert_eq!(w.leaf(&by_ca(&[&root, &complete, &old]), same), held);
    // The delta's signature does not verify (signed by another key).
    let forged = w.sign(
        &leaf_crl()
            .delta(6, 5)
            .entry(Entry::new(LEAF_SERIAL).reason(8)),
        ROOT_KEY,
    );
    assert_eq!(w.leaf(&by_ca(&[&root, &complete, &forged]), same), held);
}

#[test]
fn a_complete_crl_that_needs_a_delta_and_has_none_cannot_clear_a_certificate() {
    let mut w = delta_world();
    let root = w.root_crl();
    // The certificate points at a delta CRL source; the complete CRL is current; no delta is supplied.
    let complete = w.sign(&leaf_crl().number(5), INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete]), same),
        Assessment::Undetermined(Cause::DeltaRequired)
    );
    assert_eq!(
        w.validate(&by_ca(&[&root, &complete]), same)
            .unwrap_err()
            .reason,
        Reason::RevocationUnknown
    );
    // With deltas off, the complete CRL alone is taken as it is.
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete]), |c| c.with_use_deltas(false)),
        Assessment::NotRevoked
    );
    // A certificate with no freshestCRL, on a CRL with none, needs no delta.
    let mut plain = World::new(vec![]);
    let root = plain.root_crl();
    let c = plain.sign(&leaf_crl().number(5), INT_KEY);
    assert_eq!(
        plain.leaf(&by_ca(&[&root, &c]), same),
        Assessment::NotRevoked
    );
    // The CRL itself may carry the freshestCRL pointer.
    let pointer = plain.sign(
        &leaf_crl()
            .number(5)
            .ext(freshest_ext(&[Dp::uri("http://crl.example/d.crl")])),
        INT_KEY,
    );
    assert_eq!(
        plain.leaf(&by_ca(&[&root, &pointer]), same),
        Assessment::Undetermined(Cause::DeltaRequired)
    );
    // A revoked entry on the complete CRL stands without a delta.
    let revoked = plain.sign(
        &leaf_crl()
            .number(5)
            .ext(freshest_ext(&[Dp::uri("http://crl.example/d.crl")]))
            .entry(Entry::new(LEAF_SERIAL).reason(1)),
        INT_KEY,
    );
    assert_eq!(
        plain.leaf(&by_ca(&[&root, &revoked]), same),
        Assessment::Revoked(CrlReason::KeyCompromise)
    );
}

#[test]
fn a_stale_complete_crl_is_usable_only_with_a_current_delta() {
    let mut w = delta_world();
    let root = w.root_crl();
    // Complete CRL 5 expired on 2026-12-01; the delta 6 is current.
    let stale = w.sign(
        &leaf_crl()
            .number(5)
            .times("261001000000Z", Some("261201000000Z")),
        INT_KEY,
    );
    let delta = w.sign(&leaf_crl().delta(6, 5), INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &stale, &delta]), same),
        Assessment::NotRevoked
    );
    // A complete CRL with no nextUpdate is not "stale", it is not used at all, and no delta rescues it.
    let open_ended = w.sign(&leaf_crl().number(5).times("261001000000Z", None), INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &open_ended, &delta]), same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
    // No delta: the stale CRL is not used.
    assert_eq!(
        w.leaf(&by_ca(&[&root, &stale]), same),
        Assessment::Undetermined(Cause::DeltaRequired)
    );
    // Deltas off: stale means unusable even with the delta in hand.
    assert_eq!(
        w.leaf(&by_ca(&[&root, &stale, &delta]), |c| c
            .with_use_deltas(false)),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
    // A certificate that does not point at deltas, and a CRL that does not, cannot rescue a stale CRL.
    let mut plain = World::new(vec![]);
    let root = plain.root_crl();
    let stale = plain.sign(
        &leaf_crl()
            .number(5)
            .times("261001000000Z", Some("261201000000Z")),
        INT_KEY,
    );
    let delta = plain.sign(&leaf_crl().delta(6, 5), INT_KEY);
    assert_eq!(
        plain.leaf(&by_ca(&[&root, &stale, &delta]), same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
}

#[test]
fn a_delta_crl_is_never_taken_for_a_complete_one() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let delta_only = w.sign(&leaf_crl().delta(6, 5), INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &delta_only]), same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
    let _ = ID_CE_CRL_DISTRIBUTION_POINTS;
}

#[test]
fn ocsp_answers_stand_in_for_a_missing_crl_but_never_override_a_revocation() {
    use certpath::{OcspRecord, OcspStatus};
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let rec = |certificate: &[u8],
               status: OcspStatus,
               this_update: i64,
               next_update: Option<i64>,
               max_age: Option<i64>| OcspRecord {
        certificate: leak(certificate),
        status,
        this_update,
        next_update,
        max_age,
    };
    let leaf = w.leaf.clone();
    let int = w.int.clone();
    let none = Assessment::Undetermined(Cause::NoApplicableCrl);
    let answer = |w: &World, r: OcspRecord<'static>| {
        let records: &'static [OcspRecord<'static>] = Box::leak(vec![r].into_boxed_slice());
        w.leaf(&by_ca(&[&root]), move |c| c.with_ocsp(records))
    };
    // A current "good" answer stands in for the CRL that is not there.
    let good = rec(&leaf, OcspStatus::Good, T2027 - 10, Some(T2027 + 10), None);
    assert_eq!(answer(&w, good), Assessment::NotRevoked);
    // Outside its window, or not good, or for another certificate, it is nothing.
    let stale = rec(&leaf, OcspStatus::Good, T2027 - 20, Some(T2027 - 1), None);
    assert_eq!(answer(&w, stale), none);
    let early = rec(&leaf, OcspStatus::Good, T2027 + 1, Some(T2027 + 20), None);
    assert_eq!(answer(&w, early), none);
    let unknown = rec(
        &leaf,
        OcspStatus::Unknown,
        T2027 - 10,
        Some(T2027 + 10),
        None,
    );
    assert_eq!(answer(&w, unknown), none);
    let other = rec(&int, OcspStatus::Good, T2027 - 10, Some(T2027 + 10), None);
    assert_eq!(answer(&w, other), none);
    // The caller's window for an answer with no nextUpdate.
    let windowed = rec(&leaf, OcspStatus::Good, T2027 - 10, None, Some(10));
    assert_eq!(answer(&w, windowed), Assessment::NotRevoked);
    let too_old = rec(&leaf, OcspStatus::Good, T2027 - 11, None, Some(10));
    assert_eq!(answer(&w, too_old), none);
    // A current revoked answer revokes whatever the CRL says.
    let revoked = rec(
        &leaf,
        OcspStatus::Revoked,
        T2027 - 10,
        Some(T2027 + 10),
        None,
    );
    assert_eq!(
        answer(&w, revoked),
        Assessment::Revoked(CrlReason::Unspecified)
    );
    let clean = w.sign(&leaf_crl(), INT_KEY);
    let records: &'static [OcspRecord<'static>] = Box::leak(vec![revoked].into_boxed_slice());
    assert_eq!(
        w.leaf(&by_ca(&[&root, &clean]), move |c| c.with_ocsp(records)),
        Assessment::Revoked(CrlReason::Unspecified)
    );
    // A stale revoked answer is not used, and a good answer does not clear a revoked CRL entry.
    let stale_revoked = rec(
        &leaf,
        OcspStatus::Revoked,
        T2027 - 20,
        Some(T2027 - 1),
        None,
    );
    assert_eq!(answer(&w, stale_revoked), none);
    let listed = w.sign(
        &leaf_crl().entry(Entry::new(LEAF_SERIAL).reason(1)),
        INT_KEY,
    );
    let records: &'static [OcspRecord<'static>] = Box::leak(vec![good].into_boxed_slice());
    assert_eq!(
        w.leaf(&by_ca(&[&root, &listed]), move |c| c.with_ocsp(records)),
        Assessment::Revoked(CrlReason::KeyCompromise)
    );
}

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// Run the leaf lookup over `crl`, trapping a panic. `None` is a panic.
fn leaf_over(w: &World, root: &[u8], crl: &[u8]) -> Option<Assessment> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let crls = [CrlInput::by_ca(leak(root)), CrlInput::by_ca(leak(crl))];
        w.leaf(&crls, same)
    }))
    .ok()
}

#[test]
fn hostile_crls_never_panic_and_never_clear_a_listed_certificate() {
    let mut w = World::new(vec![freshest_ext(&[Dp::uri("http://crl.example/d.crl")])]);
    let root = w.root_crl();
    let listed = w.sign(
        &leaf_crl()
            .number(5)
            .idp(&Idp {
                indirect: true,
                ..Idp::default()
            })
            .entry(Entry::new(40).issuer(&cn("Int")))
            .entry(
                Entry::new(LEAF_SERIAL)
                    .reason(1)
                    .invalidity("20261001000000Z"),
            ),
        INT_KEY,
    );
    // The unmodified CRL revokes.
    assert_eq!(
        leaf_over(&w, &root, &listed),
        Some(Assessment::Revoked(CrlReason::KeyCompromise))
    );
    // Any one-byte change or truncation of a signed CRL: no panic, and never "not revoked" (the signature table
    // rejects every changed tbsCertList or signature, and the structure refuses the rest).
    for i in 0..listed.len() {
        let mut m = listed.clone();
        m[i] ^= 0xff;
        let a = leaf_over(&w, &root, &m).unwrap_or_else(|| panic!("panic at flip {i}"));
        assert_ne!(a, Assessment::NotRevoked, "flip at {i}");
        let cut = leaf_over(&w, &root, &listed[..i]).unwrap_or_else(|| panic!("panic at cut {i}"));
        assert_ne!(cut, Assessment::NotRevoked, "cut at {i}");
    }
    // With a verifier that accepts everything a mutated CRL may legitimately say anything, but it must not panic.
    let lenient = {
        let mut x = World::new(vec![]);
        x.sv.crl.clear();
        x
    };
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    for _ in 0..4000 {
        let mut m = listed.clone();
        let flips = 1 + (xorshift(&mut state) % 4) as usize;
        for _ in 0..flips {
            let at =
                usize::try_from(xorshift(&mut state) % u64::try_from(m.len()).unwrap()).unwrap();
            m[at] = (xorshift(&mut state) & 0xff) as u8;
        }
        assert!(
            leaf_over(&lenient, &root, &m).is_some(),
            "panic on {m:02x?}"
        );
    }
    // Random garbage of random lengths.
    for _ in 0..2000 {
        let n = (xorshift(&mut state) % 400) as usize;
        let junk: Vec<u8> = (0..n)
            .map(|_| (xorshift(&mut state) & 0xff) as u8)
            .collect();
        assert!(leaf_over(&lenient, &root, &junk).is_some());
    }
    // A path with a CRL set far larger than the bound of work: a thousand copies is still answered.
    let many: Vec<CrlInput<'static>> = (0..1000).map(|_| CrlInput::by_ca(leak(&root))).collect();
    assert_eq!(
        w.leaf(&many, same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
}

/// Fixtures made by OpenSSL 3.5.6 (`tests/data/chains/crl/gen_crl.sh`; the oracle's own verdicts are in
/// `tests/data/chains/crl/oracle.txt`, captured once). The real signatures are stood in for by a table of the
/// signatures the fixtures carry, so what is exercised is the reading of OpenSSL's CRL encoding and the decisions;
/// the oracle verified the signatures.
mod openssl_fixtures {
    use super::*;
    use common::Table;

    fn data(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/tests/data/chains/crl/{name}.der",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    fn table(root: &[u8], int: &[u8], root_crl: &[u8], int_crl: &[u8], leaves: &[&[u8]]) -> Table {
        let mut t = Table::default();
        t.add(int, root);
        for l in leaves {
            t.add(l, int);
        }
        for (crl, signer) in [(root_crl, root), (int_crl, int)] {
            let c = x509kit::crl::read_crl(crl).unwrap();
            let s = CertView::read(signer, &x509kit::Policy::STRICT).unwrap();
            t.entries.insert(
                c.tbs_cert_list.to_vec(),
                (
                    c.signature_value.data().to_vec(),
                    s.spki().encoding.to_vec(),
                ),
            );
        }
        t
    }

    fn run(leaf: &[u8], crls: &[&[u8]], time: i64) -> Result<(), Error> {
        let (root, int) = (data("root"), data("int"));
        let (root_crl, int_crl) = (data("root.crl"), data("int.crl"));
        let leaves = [data("leaf-good"), data("leaf-revoked"), data("leaf-hold")];
        let leaf_refs: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
        let table = table(&root, &int, &root_crl, &int_crl, &leaf_refs);
        let view = CertView::read(&root, &x509kit::Policy::STRICT).unwrap();
        let anchor = certpath::TrustAnchor::from_certificate(&view);
        let path: [&[u8]; 2] = [&int, leaf];
        let inputs = Inputs::new(time);
        let set: Vec<CrlInput<'_>> = crls.iter().map(|c| CrlInput::by_ca(c)).collect();
        let checker = CrlChecker::new(&path, anchor, &inputs, &table, CrlSet::new(&set))
            .with_anchor_certificate(&root);
        validate(&path, &anchor, &inputs, &table, &checker).map(|_| ())
    }

    #[test]
    fn openssl_built_chains_get_the_oracles_verdicts() {
        let (root_crl, int_crl) = (data("root.crl"), data("int.crl"));
        let both: [&[u8]; 2] = [&root_crl, &int_crl];
        // oracle.txt: leaf-good OK; leaf-revoked and leaf-hold "certificate revoked" at depth 0.
        assert_eq!(run(&data("leaf-good"), &both, T2027), Ok(()));
        for name in ["leaf-revoked", "leaf-hold"] {
            let e = run(&data(name), &both, T2027).unwrap_err();
            assert_eq!(
                (e.step, e.index, e.reason),
                (Step::Revocation, 1, Reason::Revoked),
                "{name}"
            );
        }
        // The reasons are the ones in the CRL (keyCompromise and certificateHold).
        let int = data("int");
        let int_crl_read = x509kit::crl::read_crl(&int_crl).unwrap();
        let reasons: Vec<_> = int_crl_read
            .tbs
            .revoked
            .iter()
            .map(|e| e.reason_code(&x509kit::Policy::STRICT).unwrap().unwrap())
            .collect();
        assert_eq!(
            reasons,
            [CrlReason::KeyCompromise, CrlReason::CertificateHold]
        );
        let _ = int;
        // oracle.txt: with only the intermediate's CRL, crl_check_all fails at depth 1 "unable to get certificate
        // CRL"; certpath fails at path index 0, the intermediate. With no CRL at all, the same.
        let only_int: [&[u8]; 1] = [&int_crl];
        let e = run(&data("leaf-good"), &only_int, T2027).unwrap_err();
        assert_eq!((e.index, e.reason), (0, Reason::RevocationUnknown));
        let e = run(&data("leaf-good"), &[], T2027).unwrap_err();
        assert_eq!((e.index, e.reason), (0, Reason::RevocationUnknown));
        // oracle.txt: at 2028-01-01 "CRL has expired" (error 12), at every depth. Certpath: unknown at index 0.
        let e = run(&data("leaf-good"), &both, 1_830_297_600).unwrap_err();
        assert_eq!((e.index, e.reason), (0, Reason::RevocationUnknown));
    }
}

#[test]
fn crl_issuer_path_revocation_is_checked() {
    // The leaf names the signer as its cRLIssuer. The signer's certificate is revoked by the root's CRL: the CRL the
    // signer crl_der is then not used (6.3.3 (f)), and the leaf has no applicable CRL.
    let dp = Dp {
        name: Some(full_name(&[uri_name("http://crl.example/signer.crl")])),
        reasons: None,
        crl_issuer: Some(vec![dir_name(&cn("Signer"))]),
    };
    let mut w = World::new(vec![crl_dp_ext(&[dp])]);
    let signer = signer_cert(&[6]);
    let indirect = Idp {
        indirect: true,
        ..Idp::default()
    };
    let crl_der = w.sign(
        &CrlBuilder::new(&cn("Signer"))
            .idp(&indirect)
            .entry(Entry::new(LEAF_SERIAL).issuer(&cn("Int"))),
        SIGNER_KEY,
    );
    let signer_serial = 4; // `signer_cert`
    let root_clean = w.root_crl();
    let root_revokes = w.sign(
        &CrlBuilder::new(&cn("Root")).entry(Entry::new(signer_serial).reason(1)),
        ROOT_KEY,
    );
    let inputs = |root: &[u8]| vec![CrlInput::by_ca(leak(root)), delegated(&crl_der, &[&signer])];
    assert_eq!(
        w.leaf(&inputs(&root_clean), same),
        Assessment::Revoked(CrlReason::Unspecified)
    );
    assert_eq!(
        w.leaf(&inputs(&root_revokes), same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
    // With no CRL for the signer's own certificate at all, the signer's path has no revocation answer either.
    assert_eq!(
        w.leaf(&[delegated(&crl_der, &[&signer])], same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );

    // A signer whose own status is given by the CRL it signs (PKITS 4.14.30): that CRL is taken for the path it is
    // validating, so an honest signer is accepted ...
    let own_dp = Dp {
        name: Some(full_name(&[uri_name("http://crl.example/signer.crl")])),
        reasons: None,
        crl_issuer: Some(vec![dir_name(&cn("Signer"))]),
    };
    let self_ref = {
        let mut b = Builder::new("Root", "Signer", SIGNER_KEY);
        b.serial = 4;
        ca_exts(b, &[6]).with(crl_dp_ext(&[own_dp])).build()
    };
    let crl_with = |w: &mut World, lists_itself: bool| {
        let mut b = CrlBuilder::new(&cn("Signer")).idp(&indirect);
        if lists_itself {
            b = b.entry(Entry::new(signer_serial).issuer(&cn("Root")));
        }
        w.sign(
            &b.entry(Entry::new(LEAF_SERIAL).issuer(&cn("Int"))),
            SIGNER_KEY,
        )
    };
    let honest = crl_with(&mut w, false);
    let crls = vec![
        CrlInput::by_ca(leak(&root_clean)),
        delegated(&honest, &[&self_ref]),
    ];
    assert_eq!(
        w.leaf(&crls, same),
        Assessment::Revoked(CrlReason::Unspecified)
    );
    // ... and a signer that lists itself is not.
    let listed = crl_with(&mut w, true);
    let crls = vec![
        CrlInput::by_ca(leak(&root_clean)),
        delegated(&listed, &[&self_ref]),
    ];
    assert_eq!(
        w.leaf(&crls, same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
}

#[test]
fn the_checker_answers_only_for_the_path_it_was_built_over() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let good = w.sign(&leaf_crl(), INT_KEY);
    let (n, k) = (cn("Root"), spki(ROOT_KEY));
    let anchor = anchor_from_parts(&n, &k);
    let path: [&[u8]; 2] = [&w.int, &w.leaf];
    let inputs = Inputs::new(T2027);
    let set = by_ca(&[&root, &good]);
    let checker = CrlChecker::new(&path, anchor, &inputs, &w.sv, CrlSet::new(&set));
    let leaf = CertView::read(&w.leaf, &x509kit::Policy::STRICT).unwrap();
    let int = CertView::read(&w.int, &x509kit::Policy::STRICT).unwrap();
    assert_eq!(checker.assess(1, &leaf, T2027), Assessment::NotRevoked);
    // The wrong certificate for the position, and a position past the end, are never "not revoked".
    let unusable = Assessment::Undetermined(Cause::CertificateUnusable);
    assert_eq!(checker.assess(0, &leaf, T2027), unusable);
    assert_eq!(checker.assess(1, &int, T2027), unusable);
    assert_eq!(checker.assess(2, &leaf, T2027), unusable);
    assert_eq!(set.len(), 2);
    assert!(!CrlSet::new(&set).is_empty() && CrlSet::default().is_empty());
}

fn two_rdn_name(second: &str) -> Vec<u8> {
    common::name(&[
        common::attr(common::CN, common::PRINTABLE, "Int"),
        common::attr(common::CN, common::PRINTABLE, second),
    ])
}

#[test]
fn a_relative_distribution_point_name_is_appended_to_the_issuer_name() {
    // RFC 5280 4.2.1.13 paragraph 6: the leaf's distribution point is the relative name CN=CRL1 under the issuer.
    let rel = |s: &str| tlv_rel(s);
    let dp = Dp {
        name: Some(rel("CRL1")),
        ..Dp::default()
    };
    let mut w = World::new(vec![crl_dp_ext(&[dp])]);
    let root = w.root_crl();
    let case = |w: &mut World, name: Vec<u8>| {
        let idp = Idp {
            name: Some(name),
            ..Idp::default()
        };
        let der = w.sign(
            &leaf_crl().entry(Entry::new(LEAF_SERIAL)).idp(&idp),
            INT_KEY,
        );
        w.leaf(&by_ca(&[&root, &der]), same)
    };
    let revoked = Assessment::Revoked(CrlReason::Unspecified);
    let none = Assessment::Undetermined(Cause::NoApplicableCrl);
    // The IDP names it in full: issuer RDNs followed by CN=CRL1.
    assert_eq!(
        case(&mut w, full_name(&[dir_name(&two_rdn_name("CRL1"))])),
        revoked
    );
    // Another fragment, and the fragment under a different base, do not match.
    assert_eq!(
        case(&mut w, full_name(&[dir_name(&two_rdn_name("CRL2"))])),
        none
    );
    // The issuer's own name is the assumed distribution point (6.3.3 paragraph 35): that CRL is still processed.
    assert_eq!(case(&mut w, full_name(&[dir_name(&cn("Int"))])), revoked);
    let three = common::name(&[
        common::attr(common::CN, common::PRINTABLE, "Int"),
        common::attr(common::CN, common::PRINTABLE, "CRL1"),
        common::attr(common::CN, common::PRINTABLE, "CRL1"),
    ]);
    assert_eq!(case(&mut w, full_name(&[dir_name(&three)])), none);
    let other_base = common::name(&[
        common::attr(common::CN, common::PRINTABLE, "Other"),
        common::attr(common::CN, common::PRINTABLE, "CRL1"),
    ]);
    assert_eq!(case(&mut w, full_name(&[dir_name(&other_base)])), none);
    // The IDP uses the same relative name: a match; another one: no.
    assert_eq!(case(&mut w, rel("CRL1")), revoked);
    assert_eq!(case(&mut w, rel("CRL2")), none);
}

/// `nameRelativeToCRLIssuer [1]`: a one-attribute RDN, as the content of the implicit tag.
fn tlv_rel(second: &str) -> Vec<u8> {
    common::tlv(0xa1, &common::attr(common::CN, common::PRINTABLE, second))
}

#[test]
fn idp_names_against_the_assumed_distribution_point_and_a_crl_issuer_only_one() {
    // No cRLDistributionPoints in the certificate: the assumed distribution point is the certificate issuer's name
    // (6.3.3 paragraph 35); an IDP naming it applies, an IDP naming a URI does not.
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let case = |w: &mut World, name: Vec<u8>| {
        let idp = Idp {
            name: Some(name),
            ..Idp::default()
        };
        let der = w.sign(
            &leaf_crl().entry(Entry::new(LEAF_SERIAL)).idp(&idp),
            INT_KEY,
        );
        w.leaf(&by_ca(&[&root, &der]), same)
    };
    let revoked = Assessment::Revoked(CrlReason::Unspecified);
    let none = Assessment::Undetermined(Cause::NoApplicableCrl);
    assert_eq!(case(&mut w, full_name(&[dir_name(&cn("Int"))])), revoked);
    assert_eq!(case(&mut w, full_name(&[dir_name(&cn("Other"))])), none);
    assert_eq!(
        case(&mut w, full_name(&[uri_name("http://crl.example/x.crl")])),
        none
    );
    assert_eq!(case(&mut w, tlv_rel("Int")), none);
    // The issuerAltName of the certificate also names the assumed point.
    let alt = ext(
        &[2, 5, 29, 18],
        false,
        &common::seq(&[&uri_name("http://crl.example/alt")]),
    );
    let mut w = World::new(vec![alt]);
    let root = w.root_crl();
    assert_eq!(
        case_alt(&mut w, &root, uri_name("http://crl.example/alt")),
        revoked
    );
    assert_eq!(
        case_alt(&mut w, &root, uri_name("http://crl.example/other")),
        none
    );
    // A distribution point with only a cRLIssuer: the IDP name is matched against the cRLIssuer's names.
    let dp = Dp {
        crl_issuer: Some(vec![dir_name(&cn("Int"))]),
        ..Dp::default()
    };
    let mut w = World::new(vec![crl_dp_ext(&[dp])]);
    let root = w.root_crl();
    let idp = |n: &str| Idp {
        name: Some(full_name(&[dir_name(&cn(n))])),
        indirect: true,
        ..Idp::default()
    };
    let ok = w.sign(
        &leaf_crl().entry(Entry::new(LEAF_SERIAL)).idp(&idp("Int")),
        INT_KEY,
    );
    assert_eq!(w.leaf(&by_ca(&[&root, &ok]), same), revoked);
    let bad = w.sign(
        &leaf_crl()
            .entry(Entry::new(LEAF_SERIAL))
            .idp(&idp("Elsewhere")),
        INT_KEY,
    );
    assert_eq!(w.leaf(&by_ca(&[&root, &bad]), same), none);
}

fn case_alt(w: &mut World, root: &[u8], uri: Vec<u8>) -> Assessment {
    let idp = Idp {
        name: Some(full_name(&[uri])),
        ..Idp::default()
    };
    let der = w.sign(
        &leaf_crl().entry(Entry::new(LEAF_SERIAL)).idp(&idp),
        INT_KEY,
    );
    w.leaf(&by_ca(&[root, &der]), same)
}

#[test]
fn a_crl_signed_with_id_alg_unsigned_is_never_used() {
    // RFC 9925 4: id-alg-unsigned is never a valid signature, whatever a verifier says.
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let mut crl = leaf_crl();
    crl.alg = Some(common::seq(&[&common::oid(certpath::sig::ID_ALG_UNSIGNED)]));
    let der = w.sign(&crl, INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &der]), same),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
}

/// A CRL number or base number of up to 20 octets as a CRL extension pair: `(crlNumber, deltaCRLIndicator)`.
fn big_number_exts(number: &[u8], base: Option<&[u8]>) -> Vec<Vec<u8>> {
    use crl_builder::{ID_CE_CRL_NUMBER, ID_CE_DELTA_CRL_INDICATOR, aki, big_int};
    let mut exts = vec![aki(1), ext(ID_CE_CRL_NUMBER, false, &big_int(number))];
    if let Some(b) = base {
        exts.push(ext(ID_CE_DELTA_CRL_INDICATOR, true, &big_int(b)));
    }
    exts
}

/// RFC 5280 5.2.3 paragraph 4 and Appendix B paragraph 3: CRL verifiers handle CRL numbers up to 20 octets. The numbers
/// are compared as integers, not as 64-bit values, and a longer number is the larger one.
#[test]
fn crl_numbers_of_twenty_octets_are_compared_as_integers() {
    let mut w = delta_world();
    let root = w.root_crl();
    let short = [0x7f_u8; 19];
    let mut long_low = [0u8; 20];
    long_low[0] = 0x01;
    let mut long_high = long_low;
    long_high[19] = 0x01;
    let numbered = |number: &[u8], base: Option<&[u8]>, reason: u8| {
        let mut b = leaf_crl().entry(Entry::new(LEAF_SERIAL).reason(reason));
        b.exts = big_number_exts(number, base);
        b
    };
    let complete = w.sign(&numbered(&short, None, 6), INT_KEY);
    let held = Assessment::Revoked(CrlReason::CertificateHold);
    // The delta is numbered above the complete CRL (a 20-octet number against a 19-octet one) and names it as its base.
    let release = w.sign(&numbered(&long_low, Some(&short), 8), INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete, &release]), same),
        Assessment::NotRevoked
    );
    // A base number above the complete CRL's number (long against short, then high against low) is not combined.
    let base_above = w.sign(&numbered(&long_high, Some(&long_low), 8), INT_KEY);
    assert_eq!(w.leaf(&by_ca(&[&root, &complete, &base_above]), same), held);
    let complete_long = w.sign(&numbered(&long_low, None, 6), INT_KEY);
    let base_above = w.sign(&numbered(&long_high, Some(&long_high), 8), INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete_long, &base_above]), same),
        held
    );
    // Two octets that differ only in the last place still order the numbers.
    let release_high = w.sign(&numbered(&long_high, Some(&long_low), 8), INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &complete_long, &release_high]), same),
        Assessment::NotRevoked
    );
}

/// A version 1 CRL (no `version`, no extensions) by `issuer` listing `serials`, signed by `signer_key` in the table.
fn v1_crl(w: &mut World, issuer: &[u8], serials: &[u64], signer_key: u8) -> Vec<u8> {
    let alg = CrlBuilder::sig_alg();
    let entries: Vec<Vec<u8>> = serials
        .iter()
        .map(|s| {
            common::seq(&[
                &crl_builder::big_int(&s.to_be_bytes()),
                &common::utc("261101000000Z"),
            ])
        })
        .collect();
    let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
    let revoked = if serials.is_empty() {
        Vec::new()
    } else {
        common::seq(&refs)
    };
    let (this_update, next_update) = (common::utc("261101000000Z"), common::utc("271101000000Z"));
    let tbs = common::seq(&[&alg, issuer, &this_update, &next_update, &revoked]);
    let mut sig = vec![0u8];
    sig.extend([0xCC; 64]);
    let der = common::seq(&[&tbs, &alg, &common::tlv(0x03, &sig)]);
    let read = x509kit::crl::read_crl(&der).expect("the version 1 CRL reads");
    w.sv.crl.insert(
        read.tbs_cert_list.to_vec(),
        (read.signature_value.data().to_vec(), spki(signer_key)),
    );
    der
}

/// RFC 5280 5 paragraph 10: applications that support CRLs are REQUIRED to process version 1 and version 2 complete
/// CRLs that cover all certificates of one CA.
#[test]
fn a_version_1_complete_crl_is_processed() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let clean = v1_crl(&mut w, &cn("Int"), &[], INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &clean]), same),
        Assessment::NotRevoked
    );
    let listed = v1_crl(&mut w, &cn("Int"), &[99, LEAF_SERIAL], INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &listed]), same),
        Assessment::Revoked(CrlReason::Unspecified)
    );
    // A version 1 CRL signed by the wrong key proves nothing.
    let forged = v1_crl(&mut w, &cn("Int"), &[], ROOT_KEY);
    assert_ne!(
        w.leaf(&by_ca(&[&root, &forged]), same),
        Assessment::NotRevoked
    );
}

/// RFC 5280 5.1.1.2 paragraph 2 and 5.1.2.2 paragraph 2: the CRL's outer `signatureAlgorithm` equals the `signature`
/// field of `tbsCertList`. A CRL whose two differ is not used, so the certificate it lists nobody on is not cleared.
#[test]
fn a_crl_whose_two_signature_algorithms_differ_is_not_used() {
    let mut w = World::new(vec![]);
    let root = w.root_crl();
    let crl = leaf_crl();
    let outer = common::seq(&[&common::oid(&[1, 2, 840, 10045, 4, 3, 2])]);
    let mut sig = vec![0u8];
    sig.extend(&crl.signature);
    let der = common::seq(&[&crl.tbs(), &outer, &common::tlv(0x03, &sig)]);
    if let Ok(read) = x509kit::crl::read_crl(&der) {
        w.sv.crl.insert(
            read.tbs_cert_list.to_vec(),
            (read.signature_value.data().to_vec(), spki(INT_KEY)),
        );
    }
    assert_ne!(w.leaf(&by_ca(&[&root, &der]), same), Assessment::NotRevoked);
    // The same CRL with agreeing algorithms clears the certificate.
    let good = w.sign(&leaf_crl(), INT_KEY);
    assert_eq!(
        w.leaf(&by_ca(&[&root, &good]), same),
        Assessment::NotRevoked
    );
}
