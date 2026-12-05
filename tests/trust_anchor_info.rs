//! RFC 5914 trust anchor formats (backlog B6): `TrustAnchorInfo`, `TrustAnchorChoice` and `TrustAnchorList` read from DER
//! and mapped into the initial inputs of path validation. RFC 5914 has no worked example and OpenSSL has no reader
//! for the format, so the evidence is the syntax of Appendix A, the statements of section 2, and every control shown
//! equal to the same inputs written by hand (as `tests/anchor_constraints.rs` does for RFC 5937). The structures are
//! built with the shared DER writer, with the implicit tags of the module (A.1: `IMPLICIT TAGS`).
#![allow(clippy::too_many_lines)]
mod common;
#[path = "support/pathkit.rs"]
mod pathkit;
#[path = "support/polcerts.rs"]
mod polcerts;

use certpath::policy::UserPolicySet;
use certpath::trust_anchor_info::{
    CertPathControls, Error, ID_CT_TRUST_ANCHOR_LIST, MAX_EXTENSIONS, MAX_INPUT_OCTETS,
    MAX_LIST_ENTRIES, MAX_POLICIES, PolicyFlags, TrustAnchorChoice, TrustAnchorInfo,
    TrustAnchorList,
};
use certpath::{AnchorConstraints, AssumeNotRevoked, Inputs, Reason, Step, TrustAnchor, validate};
use common::{AcceptAll, Builder, Recording, T2027, cn, ext, integer, oid, seq, spki, tlv};
use pathkit::{Chain, chain, dns, nc_dns, nc_value};
use x509kit::{GeneralName, Policy};

const POLICY: Policy = Policy::STRICT;

fn retag(der: &[u8], tag: u8) -> Vec<u8> {
    let mut out = der.to_vec();
    out[0] = tag;
    out
}

/// `CertPathControls` fields, each already encoded with its implicit tag.
#[derive(Default, Clone)]
struct Controls {
    name: Option<Vec<u8>>,
    certificate: Option<Vec<u8>>,
    policy_set: Option<Vec<u8>>,
    flags: Option<Vec<u8>>,
    name_constraints: Option<Vec<u8>>,
    path_len: Option<Vec<u8>>,
}

impl Controls {
    /// `taName` that is an empty sequence of RDNs (RFC 5914 2.5 paragraph 3: not allowed).
    fn empty_name() -> Self {
        Self {
            name: Some(seq(&[])),
            ..Self::default()
        }
    }

    fn named(name: &str) -> Self {
        Self {
            name: Some(cn(name)),
            ..Self::default()
        }
    }

    /// `[0] Certificate`: the certificate with its `SEQUENCE` tag replaced.
    fn certificate(mut self, cert_der: &[u8]) -> Self {
        self.certificate = Some(retag(cert_der, 0xa0));
        self
    }

    /// `[1] CertificatePolicies` of unqualified policies.
    fn policies(mut self, labels: &[&str]) -> Self {
        let infos: Vec<Vec<u8>> = labels.iter().map(|l| polcerts::pinfo(l, &[])).collect();
        self.policy_set = Some(tlv(0xa1, &infos.concat()));
        self
    }

    /// `[2] CertPolicyFlags`: the bit numbers set (0, 1, 2), as a DER named bit list.
    fn flags(mut self, set: &[u8]) -> Self {
        self.flags = Some(flags_bits(set));
        self
    }

    /// `[3] NameConstraints` of dNSName subtrees.
    fn names(mut self, permitted: &[&str], excluded: &[&str]) -> Self {
        let bases = |l: &[&str]| l.iter().map(|d| dns(d)).collect::<Vec<_>>();
        self.name_constraints = Some(retag(&nc_value(&bases(permitted), &bases(excluded)), 0xa3));
        self
    }

    /// `[4] INTEGER`.
    fn path_len(mut self, n: u8) -> Self {
        self.path_len = Some(tlv(0x84, &[n]));
        self
    }

    fn der(&self) -> Vec<u8> {
        let parts: Vec<&[u8]> = [
            self.name.as_deref(),
            self.certificate.as_deref(),
            self.policy_set.as_deref(),
            self.flags.as_deref(),
            self.name_constraints.as_deref(),
            self.path_len.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        seq(&parts)
    }
}

/// `[2] IMPLICIT BIT STRING` holding the named bits in `set`, minimally (X.690 11.2.2).
fn flags_bits(set: &[u8]) -> Vec<u8> {
    let Some(&top) = set.iter().max() else {
        return tlv(0x82, &[0]);
    };
    let mut byte = 0u8;
    for b in set {
        byte |= 0x80 >> b;
    }
    tlv(0x82, &[7 - top, byte])
}

/// `TrustAnchorInfo` fields, encoded.
#[derive(Clone)]
struct Info {
    version: Option<Vec<u8>>,
    key: Vec<u8>,
    key_id: Vec<u8>,
    title: Option<Vec<u8>>,
    cert_path: Option<Vec<u8>>,
    exts: Option<Vec<u8>>,
    lang: Option<Vec<u8>>,
}

impl Info {
    /// A key identifier of 20 octets of the key's fill byte; no title, controls or extensions.
    fn new(key_fill: u8) -> Self {
        Self {
            version: None,
            key: spki(key_fill),
            key_id: tlv(0x04, &[key_fill; 20]),
            title: None,
            cert_path: None,
            exts: None,
            lang: None,
        }
    }

    fn controls(mut self, c: &Controls) -> Self {
        self.cert_path = Some(c.der());
        self
    }

    fn der(&self) -> Vec<u8> {
        let parts: Vec<&[u8]> = [
            self.version.as_deref(),
            Some(&self.key),
            Some(&self.key_id),
            self.title.as_deref(),
            self.cert_path.as_deref(),
            self.exts.as_deref(),
            self.lang.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        seq(&parts)
    }
}

/// The `Extensions` of `exts [1] EXPLICIT`.
fn exts_field(items: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
    tlv(0xa1, &seq(&refs))
}

/// `taInfo [2] EXPLICIT TrustAnchorInfo`.
fn ta_info_choice(info: &[u8]) -> Vec<u8> {
    tlv(0xa2, info)
}

/// `SEQUENCE OF`, with the three-octet length a list of thousands of entries needs.
fn list(entries: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = entries.concat();
    let n = body.len();
    let mut out = vec![0x30];
    if n < 0x10000 {
        out.extend(tlv(0x30, &body)[1..].iter());
    } else {
        out.extend([
            0x83,
            u8::try_from(n >> 16).unwrap(),
            u8::try_from((n >> 8) & 0xff).unwrap(),
            u8::try_from(n & 0xff).unwrap(),
        ]);
        out.extend(&body);
    }
    out
}

type Outcome = Result<(), (Step, usize, Reason)>;

/// Validate the three-certificate chain of `pathkit` (anchor named `Root`, key 1) under `anchor`.
fn run(c: &Chain, anchor: &TrustAnchor<'_>, inputs: &Inputs<'_>) -> Outcome {
    validate(
        &[&c.int, &c.leaf],
        anchor,
        inputs,
        &AcceptAll,
        &AssumeNotRevoked,
    )
    .map(|_| ())
    .map_err(|e| (e.step, e.index, e.reason))
}

fn anchor_of_info<'a>(info: &'a TrustAnchorInfo<'a>) -> TrustAnchor<'a> {
    info.anchor().expect("the information has certPath")
}

fn decode(der: &[u8]) -> Result<TrustAnchorInfo<'_>, Error> {
    TrustAnchorInfo::decode(der, &POLICY)
}

#[test]
fn the_content_type_identifier_is_the_one_of_appendix_a() {
    // RFC 5914 A.1 paragraph 12: { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9) id-smime(16) id-ct(1) 34 }.
    assert_eq!(
        oid(ID_CT_TRUST_ANCHOR_LIST),
        [
            0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x22
        ]
    );
}

/// RFC 5914 2: every field of `TrustAnchorInfo` is read at its tag, the optional ones when present.
#[test]
fn every_field_of_trust_anchor_info_is_read() {
    let mut info = Info::new(1);
    info.title = Some(tlv(0x0c, "Example Root".as_bytes()));
    info.cert_path = Some(Controls::named("Root").der());
    info.exts = Some(exts_field(&[ext(
        &[1, 3, 6, 1, 4, 1, 99999, 1],
        false,
        &[0x05, 0x00],
    )]));
    info.lang = Some(tlv(0x82, b"en"));
    let der = info.der();
    let parsed = decode(&der).unwrap();
    assert_eq!(parsed.public_key().encoding, spki(1));
    assert_eq!(parsed.key_id(), [1; 20]);
    assert_eq!(parsed.title(), Some("Example Root"));
    assert_eq!(parsed.title_lang_tag(), Some("en"));
    assert_eq!(parsed.extensions().len(), 1);
    assert!(!parsed.extensions()[0].critical);
    assert!(!parsed.has_unrecognised_critical_extension());
    let controls = parsed.controls().unwrap();
    assert_eq!(
        controls.name().content(),
        x509kit::Name::decode(&cn("Root"), &POLICY)
            .unwrap()
            .content()
    );
    assert!(controls.certificate().is_none() && controls.policy_set().is_none());
    assert!(controls.policy_flags().is_none() && controls.name_constraints().is_none());
    assert_eq!(controls.path_len_constraint(), None);
    // Only the two required fields.
    let bare = Info::new(2).der();
    let parsed = decode(&bare).unwrap();
    assert!(
        parsed.title().is_none() && parsed.controls().is_none() && parsed.extensions().is_empty()
    );
    // RFC 5914 2.5 paragraph 2: without certPath the information cannot validate a certificate.
    assert_eq!(parsed.anchor().unwrap_err(), Error::NoCertPathControls);
}

/// The anchor of a `TrustAnchorInfo` is its `taName` and `pubKey`, and the verifier is asked with that key.
#[test]
fn the_anchor_is_the_name_and_the_key_of_the_information() {
    let c = chain(&[], &[], &[dns("www.example.com")]);
    // The root's own certificate gives the name and the key; the information gives the same two.
    let der = Info::new(1).controls(&Controls::named("Root")).der();
    let info = decode(&der).unwrap();
    let anchor = anchor_of_info(&info);
    assert!(!anchor.has_certificate());
    let rec = Recording::default();
    validate(
        &[&c.int, &c.leaf],
        &anchor,
        &Inputs::new(T2027),
        &rec,
        &AssumeNotRevoked,
    )
    .unwrap();
    assert_eq!(rec.seen.borrow()[0].key_spki, spki(1));
    // A different key in the information is a different anchor: the verifier sees it.
    let other = Info::new(9).controls(&Controls::named("Root")).der();
    let info = decode(&other).unwrap();
    let rec = Recording::default();
    validate(
        &[&c.int, &c.leaf],
        &anchor_of_info(&info),
        &Inputs::new(T2027),
        &rec,
        &AssumeNotRevoked,
    )
    .unwrap();
    assert_eq!(rec.seen.borrow()[0].key_spki, spki(9));
    // A different taName does not chain.
    let wrong = Info::new(1).controls(&Controls::named("Elsewhere")).der();
    let info = decode(&wrong).unwrap();
    assert_eq!(
        run(&c, &anchor_of_info(&info), &Inputs::new(T2027)),
        Err((Step::IssuerName, 0, Reason::IssuerMismatch))
    );
}

/// RFC 5914 2.5 paragraph 23: `nameConstr` sets the initial subtrees, and RFC 5937 2 paragraph 2 makes it apply "in all
/// cases": here with `AnchorConstraints::Ignore`, the default. The same inputs by hand give the same answers.
#[test]
fn name_constr_enters_the_initial_subtrees_whatever_the_enforce_input_says() {
    let der = Info::new(1)
        .controls(&Controls::named("Root").names(&["example.com"], &["bad.example.com"]))
        .der();
    let info = decode(&der).unwrap();
    let anchor = anchor_of_info(&info);
    let permitted = [GeneralName::DnsName("example.com")];
    let excluded = [GeneralName::DnsName("bad.example.com")];
    let mut by_hand = Inputs::new(T2027);
    by_hand.names.initial_permitted_subtrees = &permitted;
    by_hand.names.initial_excluded_subtrees = &excluded;
    let plain = chain(&[], &[], &[dns("www.example.com")]);
    let bare = TrustAnchor::new(anchor.name(), anchor.key());
    for (name, expected) in [
        ("www.example.com", Ok(())),
        (
            "www.example.net",
            Err((Step::NameConstraints, 1, Reason::NameNotPermitted)),
        ),
        (
            "x.bad.example.com",
            Err((Step::NameConstraints, 1, Reason::NameExcluded)),
        ),
    ] {
        let c = chain(&[], &[], &[dns(name)]);
        assert_eq!(run(&c, &anchor, &Inputs::new(T2027)), expected, "{name}");
        let mut enforcing = Inputs::new(T2027);
        enforcing.anchor_constraints = AnchorConstraints::Enforce;
        assert_eq!(run(&c, &anchor, &enforcing), expected, "{name} enforcing");
        assert_eq!(run(&c, &bare, &by_hand), expected, "{name} by hand");
        // The same anchor as a bare name and key does not constrain: the controls are what constrains.
        assert_eq!(run(&c, &bare, &Inputs::new(T2027)), Ok(()), "{name} bare");
    }
    // RFC 5914 2.5 paragraph 29 and 5937 3.2: the caller's own subtrees are intersected and united, not replaced.
    let user_permitted = [GeneralName::DnsName("www.example.com")];
    let mut both = Inputs::new(T2027);
    both.names.initial_permitted_subtrees = &user_permitted;
    assert_eq!(run(&plain, &anchor, &both), Ok(()));
    assert_eq!(
        run(&chain(&[], &[], &[dns("mail.example.com")]), &anchor, &both),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );
    // The decoded value is what was encoded.
    let nc = info.controls().unwrap().name_constraints().unwrap();
    assert_eq!(nc.permitted.unwrap().iter().count(), 1);
    assert_eq!(nc.excluded.unwrap().iter().count(), 1);
    // The state holds the folded sets.
    let state = certpath::PathState::initialise(2, &anchor, &Inputs::new(T2027)).unwrap();
    assert_eq!(
        state
            .name_constraints
            .permitted_count(certpath::name_constraints::NameKind::Dns),
        Some(1)
    );
    assert_eq!(
        state
            .name_constraints
            .excluded_count(certpath::name_constraints::NameKind::Dns),
        1
    );
}

fn policy_run(
    anchor: &TrustAnchor<'_>,
    exts: [Vec<Vec<u8>>; 2],
    inputs: &Inputs<'_>,
) -> Result<Vec<String>, (Step, usize, Reason)> {
    let certs: Vec<Vec<u8>> = exts
        .into_iter()
        .enumerate()
        .map(|(i, e)| polcerts::path_cert(i, 2, e))
        .collect();
    let path: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    validate(&path, anchor, inputs, &AcceptAll, &AssumeNotRevoked)
        .map(|o| {
            let mut labels: Vec<String> = o
                .policy
                .user_constrained
                .iter()
                .map(|e| polcerts::label_of(&e.policy))
                .collect();
            labels.sort();
            labels
        })
        .map_err(|e| (e.step, e.index, e.reason))
}

/// An information named `Anchor` with these controls, for the policy paths of `polcerts`.
fn policy_info(controls: &Controls) -> Vec<u8> {
    let mut c = controls.clone();
    c.name = Some(cn("Anchor"));
    Info::new(1).controls(&c).der()
}

/// RFC 5914 2.5 paragraphs 14 and 26: `policySet` is the user-initial-policy-set (by intersection with the caller's);
/// absent it is `anyPolicy`.
#[test]
fn policy_set_intersects_the_user_initial_policy_set() {
    let both = || {
        [
            vec![polcerts::cpol(&["p1", "p2"])],
            vec![polcerts::cpol(&["p1", "p2"])],
        ]
    };
    let der = policy_info(&Controls::default().policies(&["p1"]));
    let info = decode(&der).unwrap();
    let anchor = anchor_of_info(&info);
    assert_eq!(
        info.controls().unwrap().policy_set().unwrap(),
        [polcerts::arcs_of("p1")]
    );
    assert_eq!(
        policy_run(&anchor, both(), &Inputs::new(T2027)),
        Ok(vec!["p1".into()])
    );
    // By hand: the user set {p1} with the anchor ignored.
    let (p1, p2) = (polcerts::arcs_of("p1"), polcerts::arcs_of("p2"));
    let only_p1: [&[u64]; 1] = [&p1];
    let mut by_hand = Inputs::new(T2027);
    by_hand.policy.user_initial_policy_set = UserPolicySet::Set(&only_p1);
    let bare = TrustAnchor::new(anchor.name(), anchor.key());
    assert_eq!(policy_run(&bare, both(), &by_hand), Ok(vec!["p1".into()]));
    // The caller's set {p2} meets {p1}: nothing is left.
    let only_p2: [&[u64]; 1] = [&p2];
    let mut user = Inputs::new(T2027);
    user.policy.user_initial_policy_set = UserPolicySet::Set(&only_p2);
    assert_eq!(policy_run(&anchor, both(), &user), Ok(vec![]));
    // No policySet: anyPolicy, nothing restricted. A policySet that names anyPolicy restricts nothing either.
    let der = policy_info(&Controls::default());
    let info = decode(&der).unwrap();
    assert_eq!(
        policy_run(&anchor_of_info(&info), both(), &Inputs::new(T2027)),
        Ok(vec!["p1".into(), "p2".into()])
    );
    let der = policy_info(&Controls::default().policies(&["any"]));
    let info = decode(&der).unwrap();
    assert_eq!(
        policy_run(&anchor_of_info(&info), both(), &Inputs::new(T2027)),
        Ok(vec!["p1".into(), "p2".into()])
    );
}

/// RFC 5914 2.5 paragraphs 15 to 19: the three flags are the three initial booleans, each only ever stricter.
#[test]
fn policy_flags_are_the_three_initial_booleans() {
    let plain = || [vec![], vec![]];
    let mapped = || {
        [
            vec![polcerts::cpol(&["p1"]), polcerts::pmap(&[("p1", "p2")])],
            vec![polcerts::cpol(&["p2"])],
        ]
    };
    let with_any = || {
        [
            vec![polcerts::cpol(&["any"])],
            vec![polcerts::cpol(&["p1"])],
        ]
    };
    let go = |flags: &[u8], policies: bool, exts: [Vec<Vec<u8>>; 2]| {
        let mut c = Controls::default().flags(flags);
        if policies {
            c = c.policies(&["p1", "p2"]);
        }
        let der = policy_info(&c);
        let info = decode(&der).unwrap();
        let flags = info.controls().unwrap().policy_flags().unwrap();
        let r = policy_run(&anchor_of_info(&info), exts, &Inputs::new(T2027));
        (flags, r)
    };
    // requireExplicitPolicy (1): initial-explicit-policy; the paths have no policies at all.
    let (flags, r) = go(&[1], true, plain());
    assert_eq!(
        flags,
        PolicyFlags {
            inhibit_policy_mapping: false,
            require_explicit_policy: true,
            inhibit_any_policy: false
        }
    );
    assert_eq!(r, Err((Step::Policy, 0, Reason::PolicyRequired)));
    let mut by_hand = Inputs::new(T2027);
    by_hand.policy.initial_explicit_policy = true;
    let anchor_der = common::Builder::new("Anchor", "Anchor", 1).build();
    let bare = common::anchor_of(&anchor_der);
    assert_eq!(policy_run(&bare, plain(), &by_hand), r);
    // inhibitPolicyMapping (0): the mapping of the first certificate is not applied.
    let (flags, r) = go(&[0], false, mapped());
    assert!(
        flags.inhibit_policy_mapping && !flags.require_explicit_policy && !flags.inhibit_any_policy
    );
    assert_eq!(r, Ok(vec![]));
    let mut by_hand = Inputs::new(T2027);
    by_hand.policy.initial_policy_mapping_inhibit = true;
    assert_eq!(policy_run(&bare, mapped(), &by_hand), r);
    // inhibitAnyPolicy (2): anyPolicy in the first certificate is ignored.
    let (flags, r) = go(&[2], false, with_any());
    assert!(flags.inhibit_any_policy && !flags.inhibit_policy_mapping);
    assert_eq!(r, Ok(vec![]));
    let mut by_hand = Inputs::new(T2027);
    by_hand.policy.initial_any_policy_inhibit = true;
    assert_eq!(policy_run(&bare, with_any(), &by_hand), r);
    // All three false, written out: the same as no flags.
    let (flags, r) = go(&[], false, with_any());
    assert_eq!(flags, PolicyFlags::default());
    assert_eq!(r, Ok(vec!["p1".into()]));
    // All three set.
    let (flags, _) = go(&[0, 1, 2], true, plain());
    assert!(
        flags.inhibit_policy_mapping && flags.require_explicit_policy && flags.inhibit_any_policy
    );
}

/// RFC 5914 2.5 paragraph 24: `pathLenConstraint` is the number of non-self-issued intermediates that may follow.
#[test]
fn path_len_constraint_becomes_max_path_length() {
    let c = chain(&[], &[], &[dns("www.example.com")]);
    let anchor_with = |len: Option<u8>| {
        let mut ctl = Controls::named("Root");
        if let Some(n) = len {
            ctl = ctl.path_len(n);
        }
        Info::new(1).controls(&ctl).der()
    };
    let der = anchor_with(Some(0));
    let info = decode(&der).unwrap();
    assert_eq!(info.controls().unwrap().path_len_constraint(), Some(0));
    // One intermediate follows the anchor: zero is one too few.
    assert_eq!(
        run(&c, &anchor_of_info(&info), &Inputs::new(T2027)),
        Err((Step::PathLength, 0, Reason::PathLengthExceeded))
    );
    let der = anchor_with(Some(1));
    let info = decode(&der).unwrap();
    assert_eq!(run(&c, &anchor_of_info(&info), &Inputs::new(T2027)), Ok(()));
    let state =
        certpath::PathState::initialise(2, &anchor_of_info(&info), &Inputs::new(T2027)).unwrap();
    assert_eq!(state.max_path_length, 1);
    // Absent: no limit is imposed, n stays.
    let der = anchor_with(None);
    let info = decode(&der).unwrap();
    let state =
        certpath::PathState::initialise(2, &anchor_of_info(&info), &Inputs::new(T2027)).unwrap();
    assert_eq!(state.max_path_length, 2);
    // A value beyond u64 is read as "no path is that long".
    let huge = tlv(0x84, &[0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mut ctl = Controls::named("Root");
    ctl.path_len = Some(huge);
    let der = Info::new(1).controls(&ctl).der();
    let info = decode(&der).unwrap();
    assert_eq!(
        info.controls().unwrap().path_len_constraint(),
        Some(u64::MAX)
    );
    assert_eq!(run(&c, &anchor_of_info(&info), &Inputs::new(T2027)), Ok(()));
}

/// A root certificate named `Root` (key 1) with these extensions, for the embedded-certificate cases.
fn root_cert(exts: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Builder::new("Root", "Root", 1).ca(None);
    for e in exts {
        b = b.with(e.clone());
    }
    b.build()
}

fn ski(id: u8) -> Vec<u8> {
    ext(&[2, 5, 29, 14], false, &tlv(0x04, &[id; 20]))
}

/// RFC 5914 2.5 paragraph 4: the embedded certificate must agree with `taName`, `pubKey` and `keyId`; its own
/// constraints are enforced only if no control replaces them, and follow `Inputs::anchor_constraints` as for any
/// anchor certificate.
#[test]
fn an_embedded_certificate_must_agree_and_its_extensions_yield_to_the_controls() {
    let cert = root_cert(&[ski(1), nc_dns(&["example.net"], &[])]);
    let ok = |ctl: &Controls| Info::new(1).controls(ctl).der();
    let der = ok(&Controls::named("Root").certificate(&cert));
    let info = decode(&der).unwrap();
    let anchor = anchor_of_info(&info);
    assert!(anchor.has_certificate());
    assert!(info.controls().unwrap().certificate().is_some());
    // Agreement: subject, key, and the subject key identifier (when the certificate has one).
    let other_subject = Builder::new("Root", "Other", 1).ca(None).build();
    let other_key = Builder::new("Root", "Root", 7).ca(None).build();
    let other_ski = root_cert(&[ski(2)]);
    for (why, bad) in [
        ("subject", &other_subject),
        ("key", &other_key),
        ("ski", &other_ski),
    ] {
        let der = ok(&Controls::named("Root").certificate(bad));
        assert_eq!(
            decode(&der).unwrap_err(),
            Error::CertificateMismatch,
            "{why}"
        );
    }
    // No subject key identifier in the certificate: nothing to compare.
    let der = ok(&Controls::named("Root").certificate(&root_cert(&[])));
    assert!(decode(&der).is_ok());
    // The certificate's name constraints follow the enforce input...
    let c = chain(&[], &[], &[dns("www.example.com")]);
    assert_eq!(run(&c, &anchor, &Inputs::new(T2027)), Ok(()));
    let mut enforcing = Inputs::new(T2027);
    enforcing.anchor_constraints = AnchorConstraints::Enforce;
    assert_eq!(
        run(&c, &anchor, &enforcing),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );
    // ...unless nameConstr replaces them: example.com is permitted by the control, the certificate's example.net is not enforced.
    let der = ok(&Controls::named("Root")
        .certificate(&cert)
        .names(&["example.com"], &[]));
    let info = decode(&der).unwrap();
    assert_eq!(run(&c, &anchor_of_info(&info), &enforcing), Ok(()));
    let net = chain(&[], &[], &[dns("www.example.net")]);
    assert_eq!(
        run(&net, &anchor_of_info(&info), &enforcing),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );
    // A certificate pathLenConstraint is replaced by pathLenConstraint, and survives when there is none.
    let zero = Builder::new("Root", "Root", 1).ca(Some(0)).build();
    let der = ok(&Controls::named("Root").certificate(&zero));
    let info = decode(&der).unwrap();
    assert_eq!(
        run(&c, &anchor_of_info(&info), &enforcing),
        Err((Step::PathLength, 0, Reason::PathLengthExceeded))
    );
    let der = ok(&Controls::named("Root").certificate(&zero).path_len(5));
    let info = decode(&der).unwrap();
    assert_eq!(run(&c, &anchor_of_info(&info), &enforcing), Ok(()));
    // The certificate's policies yield to policySet; policyFlags replace policyConstraints and inhibitAnyPolicy both.
    let pcert = Builder::new("Anchor", "Anchor", 1)
        .with(polcerts::pcons(Some(0), None))
        .build();
    let der = Info::new(1)
        .controls(&Controls::named("Anchor").certificate(&pcert))
        .der();
    let info = decode(&der).unwrap();
    let plain = || [vec![], vec![]];
    assert_eq!(
        policy_run(&anchor_of_info(&info), plain(), &Inputs::new(T2027)),
        Ok(vec![])
    );
    assert_eq!(
        policy_run(&anchor_of_info(&info), plain(), &enforcing),
        Err((Step::Policy, 0, Reason::PolicyRequired))
    );
    let der = Info::new(1)
        .controls(&Controls::named("Anchor").certificate(&pcert).flags(&[]))
        .der();
    let info = decode(&der).unwrap();
    assert_eq!(
        policy_run(&anchor_of_info(&info), plain(), &enforcing),
        Ok(vec![])
    );
    // The certificate's certificatePolicies yield to policySet: {p1} from the certificate, {p1, p2} from the control.
    let both = || {
        [
            vec![polcerts::cpol(&["p1", "p2"])],
            vec![polcerts::cpol(&["p1", "p2"])],
        ]
    };
    let pol_cert = Builder::new("Anchor", "Anchor", 1)
        .with(polcerts::cpol(&["p1"]))
        .build();
    let der = Info::new(1)
        .controls(&Controls::named("Anchor").certificate(&pol_cert))
        .der();
    let info = decode(&der).unwrap();
    assert_eq!(
        policy_run(&anchor_of_info(&info), both(), &enforcing),
        Ok(vec!["p1".into()])
    );
    let der = Info::new(1)
        .controls(
            &Controls::named("Anchor")
                .certificate(&pol_cert)
                .policies(&["p1", "p2"]),
        )
        .der();
    let info = decode(&der).unwrap();
    assert_eq!(
        policy_run(&anchor_of_info(&info), both(), &enforcing),
        Ok(vec!["p1".into(), "p2".into()])
    );
}

/// RFC 5937 2 paragraph 2 and RFC 5914 2.6: an unrecognised critical extension of `exts` refuses the path; the four
/// extensions that must not appear in `exts` are ignored; `critical` is DER (an encoded FALSE is refused); duplicates and
/// an empty list are refused.
#[test]
fn extensions_of_the_information() {
    let c = chain(&[], &[], &[dns("www.example.com")]);
    let with_exts = |items: &[Vec<u8>]| {
        let mut info = Info::new(1).controls(&Controls::named("Root"));
        info.exts = Some(exts_field(items));
        info.der()
    };
    let unknown = |critical| ext(&[1, 3, 6, 1, 4, 1, 99999, 9], critical, &[0x05, 0x00]);
    let der = with_exts(&[unknown(true)]);
    let info = decode(&der).unwrap();
    assert!(info.has_unrecognised_critical_extension());
    // Always: the controls are enforced in all cases.
    assert_eq!(
        run(&c, &anchor_of_info(&info), &Inputs::new(T2027)),
        Err((Step::Inputs, 0, Reason::UnrecognisedCriticalExtension))
    );
    let der = with_exts(&[unknown(false)]);
    let info = decode(&der).unwrap();
    assert!(!info.has_unrecognised_critical_extension());
    assert_eq!(run(&c, &anchor_of_info(&info), &Inputs::new(T2027)), Ok(()));
    // A critical extension this crate recognises (key usage) is no refusal.
    let der = with_exts(&[ext(common::ID_KEY_USAGE, true, &common::key_usage(&[5]))]);
    let info = decode(&der).unwrap();
    assert_eq!(run(&c, &anchor_of_info(&info), &Inputs::new(T2027)), Ok(()));
    // RFC 5914 2.6: certificatePolicies, policyConstraints, inhibitAnyPolicy and nameConstraints in exts are ignored.
    let ignored = [
        ext(
            polcerts::ID_CERT_POLICIES,
            true,
            &seq(&[&polcerts::pinfo("p1", &[])]),
        ),
        polcerts::pcons(Some(0), None),
        polcerts::inhany(0),
        nc_dns(&["example.net"], &[]),
    ];
    let der = with_exts(&ignored);
    let info = decode(&der).unwrap();
    assert!(!info.has_unrecognised_critical_extension());
    assert_eq!(info.extensions().len(), 4);
    assert_eq!(run(&c, &anchor_of_info(&info), &Inputs::new(T2027)), Ok(()));
    // The syntax: an encoded critical FALSE, a duplicate, an empty list, a non-sequence.
    let false_critical = seq(&[
        &oid(&[1, 3, 6, 1, 4, 1, 99999, 9]),
        &tlv(0x01, &[0]),
        &tlv(0x04, &[5, 0]),
    ]);
    assert_eq!(
        decode(&with_exts(&[false_critical])).unwrap_err(),
        Error::BadExtensions
    );
    assert_eq!(
        decode(&with_exts(&[unknown(false), unknown(true)])).unwrap_err(),
        Error::BadExtensions
    );
    assert_eq!(decode(&with_exts(&[])).unwrap_err(), Error::BadExtensions);
    let mut info = Info::new(1);
    info.exts = Some(tlv(0xa1, &tlv(0x04, &[1])));
    assert_eq!(decode(&info.der()).unwrap_err(), Error::BadExtensions);
}

/// The choice: a certificate is a certificate anchor, a `tbsCert` is a certificate with a placeholder signature, a
/// `taInfo` is the information. The constraints of the first two follow `Inputs::anchor_constraints` (RFC 5937 3.1).
#[test]
fn trust_anchor_choice_has_its_three_alternatives() {
    let c = chain(
        &[nc_dns(&["example.net"], &[])],
        &[],
        &[dns("www.example.com")],
    );
    let mut enforcing = Inputs::new(T2027);
    enforcing.anchor_constraints = AnchorConstraints::Enforce;
    // certificate
    let choice = TrustAnchorChoice::decode(&c.root, &POLICY).unwrap();
    let TrustAnchorChoice::Certificate(_) = &choice else {
        panic!("a certificate")
    };
    let anchor = choice.anchor().unwrap();
    assert!(anchor.has_certificate());
    assert_eq!(run(&c, &anchor, &Inputs::new(T2027)), Ok(()));
    assert_eq!(
        run(&c, &anchor, &enforcing),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );
    // tbsCert [1] EXPLICIT: the root's TBSCertificate without its signature.
    let view = certpath::CertView::read(&c.root, &POLICY).unwrap();
    let tbs_choice = tlv(0xa1, view.tbs_der());
    let choice = TrustAnchorChoice::decode(&tbs_choice, &POLICY).unwrap();
    let TrustAnchorChoice::TbsCert(tbs) = &choice else {
        panic!("a tbsCert")
    };
    assert_eq!(tbs.certificate().unwrap().tbs_der(), view.tbs_der());
    let anchor = choice.anchor().unwrap();
    assert!(anchor.has_certificate());
    assert_eq!(run(&c, &anchor, &Inputs::new(T2027)), Ok(()));
    assert_eq!(
        run(&c, &anchor, &enforcing),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );
    // A tbsCert with a long TBS (a two-octet length for the synthetic certificate) and one that is no TBSCertificate.
    let mut big = Builder::new("Root", "Root", 1).ca(None);
    big = big.with(ext(
        &[1, 3, 6, 1, 4, 1, 99999, 3],
        false,
        &tlv(0x04, &[0x55; 300]),
    ));
    let big_der = big.build();
    let big_view = certpath::CertView::read(&big_der, &POLICY).unwrap();
    let big_choice = tlv(0xa1, big_view.tbs_der());
    let choice = TrustAnchorChoice::decode(&big_choice, &POLICY).unwrap();
    assert!(choice.anchor().is_ok());
    assert_eq!(
        TrustAnchorChoice::decode(&tlv(0xa1, &seq(&[&integer(1)])), &POLICY).unwrap_err(),
        Error::BadCertificate
    );
    assert_eq!(
        TrustAnchorChoice::decode(&tlv(0xa1, &tlv(0x04, &[1])), &POLICY).unwrap_err(),
        Error::UnexpectedStructure
    );
    // taInfo [2] EXPLICIT.
    let info = Info::new(1)
        .controls(&Controls::named("Root").names(&["example.com"], &[]))
        .der();
    let info_choice = ta_info_choice(&info);
    let choice = TrustAnchorChoice::decode(&info_choice, &POLICY).unwrap();
    assert!(matches!(choice, TrustAnchorChoice::TaInfo(_)));
    let anchor = choice.anchor().unwrap();
    assert_eq!(run(&c, &anchor, &Inputs::new(T2027)), Ok(()));
    // taInfo without controls has no anchor; an unknown alternative is refused; so is a second element in the explicit tag.
    let no_controls = ta_info_choice(&Info::new(1).der());
    assert_eq!(
        TrustAnchorChoice::decode(&no_controls, &POLICY)
            .unwrap()
            .anchor()
            .unwrap_err(),
        Error::NoCertPathControls
    );
    assert_eq!(
        TrustAnchorChoice::decode(&tlv(0xa3, &info), &POLICY).unwrap_err(),
        Error::UnexpectedStructure
    );
    assert_eq!(
        TrustAnchorChoice::decode(&tlv(0xa2, &[info.clone(), info.clone()].concat()), &POLICY)
            .unwrap_err(),
        Error::UnexpectedStructure
    );
}

/// RFC 5914 3: a list holds one or more choices; the first refused entry is reported with its position.
#[test]
fn trust_anchor_list_holds_one_or_more_choices() {
    let c = chain(&[], &[], &[dns("www.example.com")]);
    let info = Info::new(1).controls(&Controls::named("Root")).der();
    let entries = [
        c.root.clone(),
        ta_info_choice(&info),
        tlv(
            0xa1,
            certpath::CertView::read(&c.root, &POLICY)
                .unwrap()
                .tbs_der(),
        ),
    ];
    let der = list(&entries);
    let parsed = TrustAnchorList::decode(&der, &POLICY).unwrap();
    assert_eq!(parsed.len(), 3);
    assert!(!parsed.is_empty());
    let kinds: Vec<&str> = parsed
        .entries()
        .iter()
        .map(|e| match e {
            TrustAnchorChoice::Certificate(_) => "certificate",
            TrustAnchorChoice::TbsCert(_) => "tbsCert",
            TrustAnchorChoice::TaInfo(_) => "taInfo",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, ["certificate", "taInfo", "tbsCert"]);
    for e in parsed.entries() {
        assert_eq!(run(&c, &e.anchor().unwrap(), &Inputs::new(T2027)), Ok(()));
    }
    // SIZE (1..MAX): an empty list is refused.
    assert_eq!(
        TrustAnchorList::decode(&list(&[]), &POLICY)
            .unwrap_err()
            .error,
        Error::ListSize
    );
    // The position of the first bad entry.
    let bad = ta_info_choice(&Info::new(1).controls(&Controls::empty_name()).der());
    let der = list(&[c.root.clone(), ta_info_choice(&info), bad]);
    let e = TrustAnchorList::decode(&der, &POLICY).unwrap_err();
    assert_eq!((e.index, e.error), (2, Error::BadName));
    assert_eq!(
        e.to_string(),
        "trust anchor list refused at entry 2: BadName"
    );
    // Not a sequence, an element that is not DER, trailing octets.
    assert_eq!(
        TrustAnchorList::decode(&c.root[..5], &POLICY)
            .unwrap_err()
            .error,
        Error::NotDer
    );
    assert_eq!(
        TrustAnchorList::decode(&tlv(0x31, &c.root), &POLICY)
            .unwrap_err()
            .error,
        Error::UnexpectedStructure
    );
    let mut trailing = der.clone();
    trailing.push(0);
    assert_eq!(
        TrustAnchorList::decode(&trailing, &POLICY)
            .unwrap_err()
            .error,
        Error::NotDer
    );
}

/// The sizes are bounded and the bounds are the documented ones.
#[test]
fn sizes_are_bounded() {
    // The entries: the cap and one more. The smallest entry is a taInfo with two fields.
    let one = ta_info_choice(&Info::new(1).der());
    let many = |n: usize| list(&vec![one.clone(); n]);
    assert_eq!(
        TrustAnchorList::decode(&many(MAX_LIST_ENTRIES), &POLICY)
            .unwrap()
            .len(),
        MAX_LIST_ENTRIES
    );
    let e = TrustAnchorList::decode(&many(MAX_LIST_ENTRIES + 1), &POLICY).unwrap_err();
    assert_eq!((e.index, e.error), (0, Error::ListSize));
    // The input.
    let huge = vec![0u8; MAX_INPUT_OCTETS + 1];
    assert_eq!(
        TrustAnchorList::decode(&huge, &POLICY).unwrap_err().error,
        Error::TooLarge
    );
    assert_eq!(
        TrustAnchorInfo::decode(&huge, &POLICY).unwrap_err(),
        Error::TooLarge
    );
    assert_eq!(
        TrustAnchorChoice::decode(&huge, &POLICY).unwrap_err(),
        Error::TooLarge
    );
    // The policies: MAX_POLICIES distinct ones are held, one more is refused.
    let policies = |n: usize| {
        let infos: Vec<Vec<u8>> = (0..n)
            .map(|i| {
                seq(&[&oid(&[
                    1,
                    3,
                    6,
                    1,
                    4,
                    1,
                    99999,
                    7,
                    u64::try_from(i).unwrap(),
                ])])
            })
            .collect();
        let mut ctl = Controls::named("Root");
        ctl.policy_set = Some(tlv(0xa1, &infos.concat()));
        Info::new(1).controls(&ctl).der()
    };
    let der = policies(MAX_POLICIES);
    assert_eq!(
        decode(&der)
            .unwrap()
            .controls()
            .unwrap()
            .policy_set()
            .unwrap()
            .len(),
        MAX_POLICIES
    );
    assert_eq!(
        decode(&policies(MAX_POLICIES + 1)).unwrap_err(),
        Error::BadPolicySet
    );
    // The extensions.
    let extensions = |n: usize| {
        let items: Vec<Vec<u8>> = (0..n)
            .map(|i| {
                ext(
                    &[1, 3, 6, 1, 4, 1, 99999, 8, u64::try_from(i).unwrap()],
                    false,
                    &[0x05, 0x00],
                )
            })
            .collect();
        let mut info = Info::new(1);
        info.exts = Some(exts_field(&items));
        info.der()
    };
    let der = extensions(MAX_EXTENSIONS);
    assert_eq!(decode(&der).unwrap().extensions().len(), MAX_EXTENSIONS);
    assert_eq!(
        decode(&extensions(MAX_EXTENSIONS + 1)).unwrap_err(),
        Error::BadExtensions
    );
    // The nesting: a hostile depth is refused by the reader, not by the stack.
    let mut deep = vec![0x05, 0x00];
    for _ in 0..200 {
        deep = tlv(0x30, &deep);
    }
    assert_eq!(decode(&deep).unwrap_err(), Error::NotDer);
}

/// Each syntax rule of RFC 5914 that the decoder enforces, one refusal each, with the nearest accepted encoding.
#[test]
fn the_syntax_is_enforced_field_by_field() {
    let good = || Info::new(1).controls(&Controls::named("Root"));
    let bad = |f: &dyn Fn(&mut Info)| {
        let mut i = good();
        f(&mut i);
        decode(&i.der()).unwrap_err()
    };
    assert!(decode(&good().der()).is_ok());
    // version DEFAULT v1: the default is not encoded in DER, v1 is the only version.
    assert_eq!(
        bad(&|i| i.version = Some(integer(1))),
        Error::DefaultVersionEncoded
    );
    assert_eq!(
        bad(&|i| i.version = Some(integer(2))),
        Error::UnsupportedVersion
    );
    assert_eq!(
        bad(&|i| i.version = Some(integer(0))),
        Error::UnsupportedVersion
    );
    // pubKey and keyId are required and typed.
    assert_eq!(
        bad(&|i| i.key = tlv(0x04, &[1])),
        Error::UnexpectedStructure
    );
    assert_eq!(bad(&|i| i.key = seq(&[&integer(1)])), Error::BadPublicKey);
    assert_eq!(
        bad(&|i| i.key_id = tlv(0x0c, b"id")),
        Error::UnexpectedStructure
    );
    // taTitle is UTF8String (SIZE (1..64)) counted in characters.
    let title = |n: usize, c: char| {
        Some(tlv(
            0x0c,
            std::iter::repeat_n(c, n).collect::<String>().as_bytes(),
        ))
    };
    assert!(
        decode(&{
            let mut i = good();
            i.title = title(64, 'e');
            i.der()
        })
        .is_ok()
    );
    assert!(
        decode(&{
            let mut i = good();
            i.title = title(64, '\u{e9}');
            i.der()
        })
        .is_ok()
    );
    assert_eq!(bad(&|i| i.title = title(65, 'e')), Error::BadTitle);
    assert_eq!(bad(&|i| i.title = title(0, 'e')), Error::BadTitle);
    assert_eq!(
        bad(&|i| i.title = Some(tlv(0x0c, &[0xff, 0xfe]))),
        Error::BadTitle
    );
    assert_eq!(bad(&|i| i.lang = Some(tlv(0x82, &[0xff]))), Error::BadTitle);
    // The fields are in order: a title after certPath is out of place, and so is a second certPath.
    assert_eq!(
        decode(&seq(&[
            &spki(1),
            &tlv(0x04, &[1; 20]),
            &Controls::named("Root").der(),
            &tlv(0x0c, b"late")
        ]))
        .unwrap_err(),
        Error::UnexpectedStructure
    );
    assert_eq!(
        decode(&seq(&[
            &spki(1),
            &tlv(0x04, &[1; 20]),
            &Controls::named("Root").der(),
            &Controls::named("Root").der()
        ]))
        .unwrap_err(),
        Error::UnexpectedStructure
    );
    // Not a SEQUENCE at all, BER indefinite length, trailing octets.
    assert_eq!(
        decode(&tlv(0x31, &[])).unwrap_err(),
        Error::UnexpectedStructure
    );
    assert_eq!(
        decode(&[0x30, 0x80, 0x00, 0x00]).unwrap_err(),
        Error::NotDer
    );
    let mut trailing = good().der();
    trailing.push(0);
    assert_eq!(decode(&trailing).unwrap_err(), Error::NotDer);
    // CertPathControls: taName is not empty, and is a Name.
    let controls_err = |c: &Controls| decode(&Info::new(1).controls(c).der()).unwrap_err();
    assert_eq!(controls_err(&Controls::empty_name()), Error::BadName);
    assert_eq!(controls_err(&Controls::default()), Error::BadName);
    let mut c = Controls::named("Root");
    c.name = Some(tlv(0x04, &[1]));
    assert_eq!(controls_err(&c), Error::BadName);
    // policySet: no qualifiers, no duplicates, not empty, a real CertificatePolicies.
    let with_qualifier = tlv(
        0xa1,
        &polcerts::pinfo("p1", &[polcerts::cps("https://example.test/cps")]),
    );
    let mut c = Controls::named("Root");
    c.policy_set = Some(with_qualifier);
    assert_eq!(controls_err(&c), Error::BadPolicySet);
    assert_eq!(
        controls_err(&Controls::named("Root").policies(&["p1", "p1"])),
        Error::BadPolicySet
    );
    let mut c = Controls::named("Root");
    c.policy_set = Some(tlv(0xa1, &[]));
    assert_eq!(controls_err(&c), Error::BadPolicySet);
    // policyFlags: a named bit list of at most three bits, minimal.
    let flags = |raw: &[u8]| {
        let mut c = Controls::named("Root").policies(&["p1"]);
        c.flags = Some(tlv(0x82, raw));
        controls_err(&c)
    };
    assert_eq!(flags(&[4, 0b1111_0000]), Error::BadPolicyFlags, "four bits");
    assert_eq!(
        flags(&[5, 0b0100_0000]),
        Error::BadPolicyFlags,
        "a trailing zero bit is not trimmed"
    );
    assert_eq!(
        flags(&[1, 0b1000_0001]),
        Error::BadPolicyFlags,
        "an unused bit is set"
    );
    assert_eq!(flags(&[]), Error::BadPolicyFlags, "no initial octet");
    // requireExplicitPolicy needs a policySet (2.5 paragraph 18).
    assert_eq!(
        controls_err(&Controls::named("Root").flags(&[1])),
        Error::ExplicitPolicyWithoutPolicySet
    );
    assert!(
        decode(
            &Info::new(1)
                .controls(&Controls::named("Root").flags(&[0, 2]))
                .der()
        )
        .is_ok()
    );
    // nameConstr: a NameConstraints, with a structure x509kit reads.
    let mut c = Controls::named("Root");
    c.name_constraints = Some(tlv(0xa3, &tlv(0x04, &[1])));
    assert_eq!(controls_err(&c), Error::BadNameConstraints);
    // pathLenConstraint: INTEGER (0..MAX).
    let mut c = Controls::named("Root");
    c.path_len = Some(tlv(0x84, &[0x80]));
    assert_eq!(controls_err(&c), Error::BadPathLength);
    c.path_len = Some(tlv(0x84, &[]));
    assert_eq!(controls_err(&c), Error::BadPathLength);
    c.path_len = Some(tlv(0x84, &[0x00, 0x05]));
    assert_eq!(
        controls_err(&c),
        Error::BadPathLength,
        "a redundant leading octet"
    );
    // Fields of CertPathControls out of order or repeated.
    let c = Controls::named("Root").path_len(1).names(&["a.test"], &[]);
    let out_of_order = seq(&[
        &cn("Root"),
        c.path_len.as_ref().unwrap(),
        c.name_constraints.as_ref().unwrap(),
    ]);
    let mut info = Info::new(1);
    info.cert_path = Some(out_of_order);
    assert_eq!(decode(&info.der()).unwrap_err(), Error::UnexpectedStructure);
    // An embedded certificate that is not one.
    let mut c = Controls::named("Root");
    c.certificate = Some(tlv(0xa0, &integer(1)));
    assert_eq!(controls_err(&c), Error::BadCertificate);
}

/// The errors are fixed values: no input octet is copied into one, so two different inputs that fail the same rule give
/// the same text.
#[test]
fn errors_carry_no_input() {
    let a = decode(&Info::new(1).controls(&Controls::empty_name()).der()).unwrap_err();
    let b = decode(&Info::new(7).controls(&Controls::empty_name()).der()).unwrap_err();
    assert_eq!(a, b);
    assert_eq!(a.to_string(), "trust anchor information refused: BadName");
    let r: &dyn std::error::Error = &a;
    assert!(r.source().is_none());
}

/// Hostile input never panics and never yields an anchor it should not: every truncation and every single-octet change of a
/// list holding the three alternatives with every control, and a deterministic stream of random octets, is either refused
/// with a typed error or read and then validated without a panic.
#[test]
fn hostile_input_never_panics() {
    let c = chain(&[], &[], &[dns("www.example.com")]);
    let cert = root_cert(&[ski(1)]);
    let controls = Controls::named("Root")
        .certificate(&cert)
        .policies(&["p1", "p2"])
        .flags(&[0, 1, 2])
        .names(&["example.com"], &["bad.example.com"])
        .path_len(3);
    let mut info = Info::new(1).controls(&controls);
    info.title = Some(tlv(0x0c, b"Title"));
    info.exts = Some(exts_field(&[ext(
        &[1, 3, 6, 1, 4, 1, 99999, 9],
        false,
        &[0x05, 0x00],
    )]));
    info.lang = Some(tlv(0x82, b"en"));
    let entries = [
        c.root.clone(),
        ta_info_choice(&info.der()),
        tlv(
            0xa1,
            certpath::CertView::read(&c.root, &POLICY)
                .unwrap()
                .tbs_der(),
        ),
    ];
    let valid = list(&entries);
    assert_eq!(TrustAnchorList::decode(&valid, &POLICY).unwrap().len(), 3);
    let exercise = |bytes: &[u8]| {
        let outcome = std::panic::catch_unwind(|| {
            if let Ok(parsed) = TrustAnchorList::decode(bytes, &POLICY) {
                for e in parsed.entries() {
                    if let Ok(anchor) = e.anchor() {
                        let mut inputs = Inputs::new(T2027);
                        inputs.anchor_constraints = AnchorConstraints::Enforce;
                        let _ = validate(
                            &[&c.int, &c.leaf],
                            &anchor,
                            &inputs,
                            &AcceptAll,
                            &AssumeNotRevoked,
                        );
                        let _ = anchor.name().is_empty();
                    }
                }
            }
            let _ = TrustAnchorInfo::decode(bytes, &POLICY);
            let _ = TrustAnchorChoice::decode(bytes, &POLICY);
        });
        assert!(outcome.is_ok(), "panic on {bytes:02x?}");
    };
    for end in 0..valid.len() {
        exercise(&valid[..end]);
    }
    for at in 0..valid.len() {
        for delta in [0x01u8, 0x80, 0xff] {
            let mut m = valid.clone();
            m[at] ^= delta;
            exercise(&m);
        }
    }
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2000 {
        let len = usize::try_from(next() % 200).unwrap();
        let mut bytes: Vec<u8> = (0..len)
            .map(|_| u8::try_from(next() & 0xff).unwrap())
            .collect();
        // Start like a structure often enough to get past the first tag.
        if let Some(first) = bytes.first_mut() {
            *first = [0x30, 0xa1, 0xa2, 0x30][usize::try_from(next() % 4).unwrap()];
        }
        exercise(&bytes);
    }
}

/// The controls are borrowed from the information: [`CertPathControls`] is not `Copy`, the anchor is.
#[test]
fn the_anchor_is_copy_and_borrows_the_information() {
    fn is_copy<T: Copy>() {}
    is_copy::<TrustAnchor<'_>>();
    let der = Info::new(1).controls(&Controls::named("Root")).der();
    let info = decode(&der).unwrap();
    let a = anchor_of_info(&info);
    let b = a;
    assert_eq!(a.name().content(), b.name().content());
    let _: &CertPathControls<'_> = info.controls().unwrap();
}
