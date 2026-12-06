//! OCSP response checking, RFC 6960 over `src/ocsp.rs`.
//!
//! Two kinds of evidence. Responses built here with the DER writers of `tests/support/ocsp_builder.rs` and
//! `tests/common` (dummy signatures: the verifier decides by table, and a fake digest stands in for SHA-1 and SHA-256)
//! pin each rule one at a time. Responses built once by Git's OpenSSL 3.5.6 (`tests/data/ocsp`, provenance in
//! `docs/notes/oracles.md`) pin the encodings against a real encoder; their digests come from OpenSSL's own output, and
//! their signatures are verified for real in `extras/certpath-tlskit/tests/ocsp.rs`.
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::items_after_statements
)]
mod common;
#[path = "support/ocsp_builder.rs"]
mod ocsp_builder;

use certpath::ocsp::{
    DigestProvider, Error, Expected, Freshness, Issuer, NONCE_LENGTHS, Nonce, NonceFault,
    NotAuthorized, ResponseStatus, Signer, Verified, check_response,
};
use certpath::{CertView, OcspStatus, SignatureRequest, SignatureVerifier, Verdict, WorkingKey};
use common::{
    Builder, ID_EXT_KEY_USAGE, Recording, Seen, Table, anchor_of, cn, ext, oid, seq, spki, tlv,
};
use ocsp_builder as ob;
use x509kit::{HashAlgorithm, Policy};

const CA_KEY: u8 = 1;
const RESP_KEY: u8 = 2;
const LEAF_KEY: u8 = 3;
const OTHER_KEY: u8 = 9;
const LEAF_SERIAL: u8 = 5;

/// 2026-12-01T00:00:00Z .. 2026-12-08T00:00:00Z is the response window used by the built responses.
fn unix(y: i32, m: u8, d: u8, h: u8, mi: u8, s: u8) -> i64 {
    x509kit::days_from_civil(y, m, d) * 86_400
        + i64::from(h) * 3600
        + i64::from(mi) * 60
        + i64::from(s)
}

const THIS: &str = "20261201000000Z";
const NEXT: &str = "20261208000000Z";

fn this_unix() -> i64 {
    unix(2026, 12, 1, 0, 0, 0)
}

fn next_unix() -> i64 {
    unix(2026, 12, 8, 0, 0, 0)
}

/// The validation time of the built responses: one day after `thisUpdate`.
fn now() -> i64 {
    unix(2026, 12, 2, 0, 0, 0)
}

// ---------------------------------------------------------------------------------------------------------------
// The fake digest: deterministic, of the right length, depends on every input octet.

fn mix(len: usize, data: &[u8]) -> Vec<u8> {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ u64::try_from(len).unwrap();
    for b in data {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (0..len)
        .map(|i| {
            let r = h.rotate_left(u32::try_from(i * 7 % 64).unwrap());
            let x = r ^ (u64::try_from(i).unwrap().wrapping_mul(0x9e37_79b9));
            x.to_le_bytes()[i % 8]
        })
        .collect()
}

struct Fake {
    sha1: bool,
    sha256: bool,
}

const FAKE: Fake = Fake {
    sha1: true,
    sha256: true,
};

impl DigestProvider for Fake {
    fn digest(
        &self,
        algorithm: &HashAlgorithm<'_>,
        data: &[u8],
        out: &mut [u8; 64],
    ) -> Option<usize> {
        let len = match algorithm {
            HashAlgorithm::Sha1 if self.sha1 => 20,
            HashAlgorithm::Sha256 if self.sha256 => 32,
            _ => return None,
        };
        out[..len].copy_from_slice(&mix(len, data));
        Some(len)
    }
}

#[derive(Clone, Copy)]
enum H {
    Sha1,
    Sha256,
}

impl H {
    fn alg(self) -> Vec<u8> {
        match self {
            Self::Sha1 => ob::alg_null(ob::SHA1),
            Self::Sha256 => ob::alg_null(ob::SHA256),
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        mix(
            match self {
                Self::Sha1 => 20,
                Self::Sha256 => 32,
            },
            data,
        )
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The world: a CA, a leaf it issued, a delegated responder.

struct W {
    ca: Vec<u8>,
    leaf: Vec<u8>,
    resp: Vec<u8>,
}

fn ocsp_signing_eku() -> Vec<u8> {
    ext(
        ID_EXT_KEY_USAGE,
        false,
        &seq(&[&oid(ob::ID_KP_OCSP_SIGNING)]),
    )
}

fn nocheck() -> Vec<u8> {
    ext(ob::ID_NOCHECK, false, &[5, 0])
}

fn responder_cert(subject: &str) -> Builder {
    Builder::new("OCSP CA", subject, RESP_KEY)
        .with(ocsp_signing_eku())
        .with(nocheck())
}

fn world() -> W {
    let mut leaf = Builder::new("OCSP CA", "Leaf", LEAF_KEY);
    leaf.serial = LEAF_SERIAL;
    W {
        ca: Builder::new("OCSP CA", "OCSP CA", CA_KEY).ca(None).build(),
        leaf: leaf.build(),
        resp: responder_cert("OCSP Responder").build(),
    }
}

/// The octets the key hash covers for a key made by `spki(fill)`: the 32 key octets, no unused-bits octet.
fn key_bits(fill: u8) -> Vec<u8> {
    vec![fill; 32]
}

/// The name hash input of the leaf: the DER of the issuer field.
fn ca_name() -> Vec<u8> {
    cn("OCSP CA")
}

fn default_id(h: H) -> Vec<u8> {
    ob::cert_id(
        &h.alg(),
        &h.hash(&ca_name()),
        &h.hash(&key_bits(CA_KEY)),
        &[LEAF_SERIAL],
    )
}

/// A response under construction. The default is a good answer for the leaf, current at [`now`], signed by the CA.
#[derive(Clone)]
struct Case {
    status: u8,
    kind: &'static [u64],
    version: Option<Vec<u8>>,
    responder: Vec<u8>,
    produced: Vec<u8>,
    this: Vec<u8>,
    next: Option<Vec<u8>>,
    cert_status: Vec<u8>,
    id: Vec<u8>,
    singles: Option<Vec<Vec<u8>>>,
    resp_ext: Option<Vec<u8>>,
    single_ext: Option<Vec<u8>>,
    sig_alg: Vec<u8>,
    sig_unused: u8,
    /// The key the table accepts the response signature under.
    sig_key: u8,
    certs: Vec<Vec<u8>>,
}

struct Built {
    der: Vec<u8>,
    tbs: Vec<u8>,
    sig: Vec<u8>,
}

impl Case {
    fn issuer_signed() -> Self {
        Self {
            status: 0,
            kind: ob::ID_BASIC,
            version: None,
            responder: ob::by_name(&ca_name()),
            produced: common::generalized(THIS),
            this: common::generalized(THIS),
            next: Some(common::generalized(NEXT)),
            cert_status: ob::good(),
            id: default_id(H::Sha1),
            singles: None,
            resp_ext: None,
            single_ext: None,
            sig_alg: ob::alg(&[1, 3, 101, 112]),
            sig_unused: 0,
            sig_key: CA_KEY,
            certs: Vec::new(),
        }
    }

    fn delegated(w: &W) -> Self {
        Self {
            responder: ob::by_name(&cn("OCSP Responder")),
            sig_key: RESP_KEY,
            certs: vec![w.resp.clone()],
            ..Self::issuer_signed()
        }
    }

    fn build(&self) -> Built {
        let singles = self.singles.clone().unwrap_or_else(|| {
            vec![ob::single(
                &self.id,
                &self.cert_status,
                &self.this,
                self.next.as_deref(),
                self.single_ext.as_deref(),
            )]
        });
        let tbs = ob::response_data(
            self.version.as_deref(),
            &self.responder,
            &self.produced,
            &singles,
            self.resp_ext.as_deref(),
        );
        let mut sig = vec![self.sig_unused];
        sig.extend([0x55; 64]);
        if self.sig_unused != 0 {
            // Padding bits must be zero in DER: the last octet is clean.
            *sig.last_mut().unwrap() = 0;
        }
        let der = ob::ocsp_response(
            self.status,
            Some((
                self.kind,
                &ob::basic(&tbs, &self.sig_alg, &sig, &self.certs),
            )),
        );
        Built {
            der,
            tbs,
            sig: sig[1..].to_vec(),
        }
    }
}

/// The table: the leaf and the responder certificate are signed by the CA key, the response by `sig_key`.
fn table(w: &W, b: &Built, sig_key: u8) -> Table {
    let mut t = Table::default();
    t.add(&w.leaf, &w.ca);
    t.add(&w.resp, &w.ca);
    t.entries
        .insert(b.tbs.clone(), (b.sig.clone(), spki(sig_key)));
    t
}

fn issuer(w: &W) -> Issuer<'_> {
    let ca = CertView::read(&w.ca, &Policy::STRICT).unwrap();
    Issuer::from_certificate(&ca)
}

fn expected(w: &W) -> Expected<'_> {
    Expected::new(&w.leaf, issuer(w), now())
}

fn check<'a>(
    w: &'a W,
    c: &Case,
    tweak: impl FnOnce(&mut Expected<'a>),
) -> Result<Verified<'a>, Error> {
    let b = c.build();
    let mut t = table(w, &b, c.sig_key);
    for cert in &c.certs {
        if *cert != w.ca {
            t.add(cert, &w.ca);
        }
    }
    let mut e = expected(w);
    tweak(&mut e);
    check_response(&b.der, &e, &t, &FAKE)
}

fn run<'a>(w: &'a W, c: &Case) -> Result<Verified<'a>, Error> {
    check(w, c, |_| {})
}

fn refused(w: &W, c: &Case) -> Error {
    run(w, c).expect_err("the response is refused")
}

// ---------------------------------------------------------------------------------------------------------------
// Status, type, structure.

#[test]
fn a_good_response_signed_by_the_issuer_gives_the_record() {
    let w = world();
    let v = run(&w, &Case::issuer_signed()).expect("accepted");
    assert_eq!(v.signer, Signer::Issuer);
    assert_eq!(v.record.status, OcspStatus::Good);
    assert_eq!(v.record.certificate, w.leaf.as_slice());
    assert_eq!(v.record.this_update, this_unix());
    assert_eq!(v.record.next_update, Some(next_unix()));
    assert_eq!(v.record.max_age, None);
    assert_eq!(v.produced_at, this_unix());
    assert!(!v.nonce_matched);
    assert!(v.record.is_current(now()));
}

#[test]
fn an_error_status_is_a_typed_refusal_and_never_a_record() {
    let w = world();
    let e = expected(&w);
    let t = Table::default();
    for (code, want) in [
        (1, ResponseStatus::MalformedRequest),
        (2, ResponseStatus::InternalError),
        (3, ResponseStatus::TryLater),
        (5, ResponseStatus::SigRequired),
        (6, ResponseStatus::Unauthorized),
    ] {
        let der = ob::ocsp_response(code, None);
        assert_eq!(
            check_response(&der, &e, &t, &FAKE).unwrap_err(),
            Error::Status(want),
            "status {code}"
        );
    }
    // 4 is not used, 7 and beyond are not defined, and an error with response bytes is malformed.
    for code in [4, 7, 255] {
        let der = ob::ocsp_response(code, None);
        assert_eq!(
            check_response(&der, &e, &t, &FAKE).unwrap_err(),
            Error::Malformed
        );
    }
    let built = Case::issuer_signed().build();
    let with_bytes = ob::ocsp_response(6, Some((ob::ID_BASIC, &built.der)));
    assert_eq!(
        check_response(&with_bytes, &e, &t, &FAKE).unwrap_err(),
        Error::Malformed
    );
    // `successful` with no responseBytes is malformed.
    let none = ob::ocsp_response(0, None);
    assert_eq!(
        check_response(&none, &e, &t, &FAKE).unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn only_the_basic_response_type_is_read() {
    let w = world();
    let c = Case {
        kind: &[1, 3, 6, 1, 5, 5, 7, 48, 1, 4],
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::UnsupportedResponseType);
}

#[test]
fn the_encoding_must_be_exactly_der() {
    let w = world();
    let b = Case::issuer_signed().build();
    let e = expected(&w);
    let t = table(&w, &b, CA_KEY);
    assert!(check_response(&b.der, &e, &t, &FAKE).is_ok());
    // Trailing octets.
    let mut trailing = b.der.clone();
    trailing.push(0);
    assert_eq!(
        check_response(&trailing, &e, &t, &FAKE).unwrap_err(),
        Error::Malformed
    );
    // Truncation, and an empty input.
    assert_eq!(
        check_response(&b.der[..b.der.len() - 1], &e, &t, &FAKE).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        check_response(&[], &e, &t, &FAKE).unwrap_err(),
        Error::Malformed
    );
    // An indefinite length is BER, not DER.
    let header = if b.der[1] < 0x80 {
        2
    } else {
        2 + usize::from(b.der[1] & 0x7f)
    };
    let mut ber = vec![0x30, 0x80];
    ber.extend_from_slice(&b.der[header..]);
    ber.extend([0, 0]);
    assert_eq!(
        check_response(&ber, &e, &t, &FAKE).unwrap_err(),
        Error::Malformed
    );
    // The response octets inside responseBytes carry trailing data.
    let basic = {
        let sig = [vec![0u8], vec![0x55; 64]].concat();
        let mut inner = ob::basic(&b.tbs, &ob::alg(&[1, 3, 101, 112]), &sig, &[]);
        inner.push(0);
        inner
    };
    let der = ob::ocsp_response(0, Some((ob::ID_BASIC, &basic)));
    assert_eq!(
        check_response(&der, &e, &t, &FAKE).unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn the_response_data_version_is_v1_and_v1_is_not_encoded() {
    let w = world();
    // DEFAULT v1: a DER encoder omits it, so an encoded 0 is malformed and 1 is a version this module cannot read.
    let encoded = |v: u8| Some(tlv(0xa0, &common::integer(v)));
    let c = Case {
        version: encoded(0),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::Malformed);
    let c = Case {
        version: encoded(1),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::UnsupportedVersion);
}

#[test]
fn the_signature_is_a_whole_number_of_octets() {
    let w = world();
    let c = Case {
        sig_unused: 3,
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::Malformed);
}

#[test]
fn times_are_generalized_time_in_the_rfc_5280_form() {
    let w = world();
    for bad in [
        // UTCTime in place of GeneralizedTime.
        common::utc("261201000000Z"),
        // A fraction, a zone offset, no seconds, a day that does not exist.
        common::generalized("20261201000000.5Z"),
        common::generalized("20261201000000+0100"),
        common::generalized("202612010000Z"),
        common::generalized("20261131000000Z"),
    ] {
        let c = Case {
            this: bad.clone(),
            ..Case::issuer_signed()
        };
        assert_eq!(refused(&w, &c), Error::Malformed, "thisUpdate {bad:02x?}");
        let c = Case {
            next: Some(bad.clone()),
            ..Case::issuer_signed()
        };
        assert_eq!(refused(&w, &c), Error::Malformed, "nextUpdate {bad:02x?}");
        let c = Case {
            produced: bad,
            ..Case::issuer_signed()
        };
        assert_eq!(refused(&w, &c), Error::Malformed, "producedAt");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The certificate status and its window.

#[test]
fn good_revoked_and_unknown_become_the_three_statuses() {
    let w = world();
    let case = |s: Vec<u8>| Case {
        cert_status: s,
        ..Case::issuer_signed()
    };
    let status = |s: Vec<u8>| run(&w, &case(s)).expect("accepted").record.status;
    assert_eq!(status(ob::good()), OcspStatus::Good);
    assert_eq!(status(ob::unknown()), OcspStatus::Unknown);
    assert_eq!(
        status(ob::revoked("20261105000000Z", None)),
        OcspStatus::Revoked
    );
    // The CRLReason is checked against its enumeration (7 is unassigned).
    assert_eq!(
        status(ob::revoked("20261105000000Z", Some(1))),
        OcspStatus::Revoked
    );
    assert_eq!(
        status(ob::revoked("20261105000000Z", Some(6))),
        OcspStatus::Revoked
    );
    for bad in [
        ob::revoked("20261105000000Z", Some(7)),
        ob::revoked("20261105000000Z", Some(11)),
        // A revocation time that is not a time, a good with content, a tag that is not a CertStatus.
        tlv(0xa1, &common::utc("261105000000Z")),
        vec![0x80, 0x01, 0x00],
        vec![0x83, 0x00],
        vec![0xa0, 0x00],
        tlv(0xa1, &[]),
    ] {
        assert_eq!(
            refused(&w, &case(bad.clone())),
            Error::Malformed,
            "{bad:02x?}"
        );
    }
}

#[test]
fn the_window_is_this_update_through_next_update_inclusive() {
    let w = world();
    let c = Case::issuer_signed();
    let at = |t: i64| check(&w, &c, |e| e.time = t).map(|v| v.record.status);
    assert_eq!(at(this_unix()), Ok(OcspStatus::Good));
    assert_eq!(at(next_unix()), Ok(OcspStatus::Good));
    assert_eq!(
        at(this_unix() - 1),
        Err(Error::Freshness(Freshness::NotYetValid))
    );
    assert_eq!(at(next_unix() + 1), Err(Error::Freshness(Freshness::Stale)));
}

#[test]
fn without_next_update_the_callers_max_age_decides() {
    let w = world();
    let c = Case {
        next: None,
        ..Case::issuer_signed()
    };
    let with = |age: Option<i64>, t: i64| {
        check(&w, &c, |e| {
            e.max_age = age;
            e.time = t;
        })
        .map(|v| v.record)
    };
    assert_eq!(
        with(None, now()).unwrap_err(),
        Error::Freshness(Freshness::NoWindow)
    );
    let ok = with(Some(86_400), now()).expect("exactly max_age after thisUpdate");
    assert_eq!(ok.max_age, Some(86_400));
    assert_eq!(ok.next_update, None);
    assert_eq!(
        with(Some(86_399), now()).unwrap_err(),
        Error::Freshness(Freshness::Stale)
    );
    assert_eq!(
        with(Some(86_400), this_unix() - 1).unwrap_err(),
        Error::Freshness(Freshness::NotYetValid)
    );
}

#[test]
fn a_window_that_ends_before_it_starts_is_malformed() {
    let w = world();
    let c = Case {
        next: Some(common::generalized("20261130000000Z")),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::Malformed);
}

// ---------------------------------------------------------------------------------------------------------------
// Who may sign.

#[test]
fn the_issuer_signs_by_name_or_by_key_hash() {
    let w = world();
    let by_key = |hash: Vec<u8>| Case {
        responder: ob::by_key(&hash),
        ..Case::issuer_signed()
    };
    // RFC 6960 errata 6166 and 6167: the SHA-1 of the BIT STRING value without the unused-bits octet.
    let good = H::Sha1.hash(&key_bits(CA_KEY));
    assert_eq!(
        run(&w, &by_key(good.clone())).expect("accepted").signer,
        Signer::Issuer
    );
    let with_unused = H::Sha1.hash(&[vec![0u8], key_bits(CA_KEY)].concat());
    assert_eq!(refused(&w, &by_key(with_unused)), Error::ResponderNotFound);
    let whole_spki = H::Sha1.hash(&spki(CA_KEY));
    assert_eq!(refused(&w, &by_key(whole_spki)), Error::ResponderNotFound);
    assert_eq!(
        refused(&w, &by_key(H::Sha1.hash(&key_bits(OTHER_KEY)))),
        Error::ResponderNotFound
    );
    // A byKey hash needs SHA-1 from the provider.
    let b = by_key(good).build();
    let t = table(&w, &b, CA_KEY);
    let no_sha1 = Fake {
        sha1: false,
        sha256: true,
    };
    assert_eq!(
        check_response(&b.der, &expected(&w), &t, &no_sha1).unwrap_err(),
        Error::DigestUnsupported
    );
}

#[test]
fn a_response_names_the_signer_it_was_signed_by() {
    let w = world();
    let other_name = Case {
        responder: ob::by_name(&cn("Someone Else")),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &other_name), Error::ResponderNotFound);
}

#[test]
fn the_signature_covers_the_exact_response_data_octets() {
    let w = world();
    let c = Case::issuer_signed();
    let b = c.build();
    let rec = Recording::default();
    let v = check_response(&b.der, &expected(&w), &rec, &FAKE).expect("accepted");
    assert_eq!(v.signer, Signer::Issuer);
    let seen = rec.seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].signed, b.tbs);
    assert_eq!(seen[0].signature, b.sig);
    assert_eq!(seen[0].key_spki, spki(CA_KEY));
    assert_eq!(seen[0].algorithm, ob::alg(&[1, 3, 101, 112]));
}

#[test]
fn a_signature_that_does_not_verify_is_refused() {
    let w = world();
    let c = Case::issuer_signed();
    let b = c.build();
    // Table: the response is registered under another key.
    let t = table(&w, &b, OTHER_KEY);
    assert_eq!(
        check_response(&b.der, &expected(&w), &t, &FAKE).unwrap_err(),
        Error::SignatureRejected
    );
    // Not registered at all.
    assert_eq!(
        check_response(&b.der, &expected(&w), &Table::default(), &FAKE).unwrap_err(),
        Error::SignatureRejected
    );
    // A verifier that does not implement the algorithm.
    struct Unsupported;
    impl SignatureVerifier for Unsupported {
        fn verify(&self, _: &SignatureRequest<'_>) -> Verdict {
            Verdict::Unsupported
        }
    }
    assert_eq!(
        check_response(&b.der, &expected(&w), &Unsupported, &FAKE).unwrap_err(),
        Error::SignatureUnsupported
    );
}

#[test]
fn id_alg_unsigned_is_never_a_signature() {
    let w = world();
    let c = Case {
        sig_alg: ob::alg(ob::ID_ALG_UNSIGNED),
        ..Case::issuer_signed()
    };
    // The accept-all verifier would take it; the module refuses before asking.
    let b = c.build();
    assert_eq!(
        check_response(&b.der, &expected(&w), &common::AcceptAll, &FAKE).unwrap_err(),
        Error::SignatureRejected
    );
}

#[test]
fn a_delegated_responder_needs_every_condition_of_the_rfc() {
    let w = world();
    let ok = |c: &Case| run(&w, c).expect("accepted");
    let d = Case::delegated(&w);
    let v = ok(&d);
    assert_eq!(v.signer, Signer::Delegated);
    assert_eq!(v.record.status, OcspStatus::Good);

    let with_cert = |cert: Vec<u8>| Case {
        certs: vec![cert],
        ..Case::delegated(&w)
    };
    let not_auth = |cert: Vec<u8>, why: NotAuthorized| {
        assert_eq!(
            refused(&w, &with_cert(cert)),
            Error::ResponderNotAuthorized(why)
        );
    };

    // No extended key usage, or one without id-kp-OCSPSigning; anyExtendedKeyUsage is not it.
    not_auth(
        Builder::new("OCSP CA", "OCSP Responder", RESP_KEY)
            .with(nocheck())
            .build(),
        NotAuthorized::NoOcspSigningUsage,
    );
    for purpose in [ob::ID_KP_SERVER_AUTH, ob::ID_ANY_EKU] {
        not_auth(
            Builder::new("OCSP CA", "OCSP Responder", RESP_KEY)
                .with(ext(ID_EXT_KEY_USAGE, false, &seq(&[&oid(purpose)])))
                .with(nocheck())
                .build(),
            NotAuthorized::NoOcspSigningUsage,
        );
    }
    // OCSPSigning among several purposes is enough.
    ok(&with_cert(
        Builder::new("OCSP CA", "OCSP Responder", RESP_KEY)
            .with(ext(
                ID_EXT_KEY_USAGE,
                false,
                &seq(&[&oid(ob::ID_KP_SERVER_AUTH), &oid(ob::ID_KP_OCSP_SIGNING)]),
            ))
            .with(nocheck())
            .build(),
    ));

    // Issued by another name.
    not_auth(
        Builder::new("Other CA", "OCSP Responder", RESP_KEY)
            .with(ocsp_signing_eku())
            .with(nocheck())
            .build(),
        NotAuthorized::NotIssuedByIssuer,
    );
    // Outside its validity period at the validation time, before and after.
    for (nb, na) in [
        ("250101000000Z", "251201000000Z"),
        ("270101000000Z", "280101000000Z"),
    ] {
        let mut b = responder_cert("OCSP Responder");
        b.not_before = common::utc(nb);
        b.not_after = common::utc(na);
        not_auth(b.build(), NotAuthorized::Validity);
    }
    // A critical extension certpath does not know.
    not_auth(
        responder_cert("OCSP Responder")
            .with(ext(&[1, 2, 3, 4, 5], true, &[5, 0]))
            .build(),
        NotAuthorized::Unusable,
    );
}

#[test]
fn the_responder_certificate_must_be_signed_by_the_issuer_key() {
    let w = world();
    let c = Case::delegated(&w);
    let b = c.build();
    // The CA's key signed the leaf but another key signed the responder certificate.
    let mut t = Table::default();
    t.add(&w.leaf, &w.ca);
    let other = Builder::new("OCSP CA", "OCSP CA", OTHER_KEY)
        .ca(None)
        .build();
    t.add(&w.resp, &other);
    t.entries
        .insert(b.tbs.clone(), (b.sig.clone(), spki(RESP_KEY)));
    assert_eq!(
        check_response(&b.der, &expected(&w), &t, &FAKE).unwrap_err(),
        Error::ResponderNotAuthorized(NotAuthorized::NotIssuedByIssuer)
    );
}

#[test]
fn the_delegation_and_the_certificate_checked_share_the_issuers_key() {
    // RFC 6960 4.2.2.2 paragraph 5: recognised only if both were signed by the same key.
    let w = world();
    let c = Case::delegated(&w);
    let b = c.build();
    let mut t = Table::default();
    t.add(&w.resp, &w.ca);
    let other = Builder::new("OCSP CA", "OCSP CA", OTHER_KEY)
        .ca(None)
        .build();
    t.add(&w.leaf, &other);
    t.entries
        .insert(b.tbs.clone(), (b.sig.clone(), spki(RESP_KEY)));
    assert_eq!(
        check_response(&b.der, &expected(&w), &t, &FAKE).unwrap_err(),
        Error::ResponderNotAuthorized(NotAuthorized::TargetSignedByOtherKey)
    );
}

#[test]
fn the_delegated_responder_signs_with_its_own_key() {
    let w = world();
    let c = Case::delegated(&w);
    let b = c.build();
    let rec = Recording::default();
    let v = check_response(&b.der, &expected(&w), &rec, &FAKE).expect("accepted");
    assert_eq!(v.signer, Signer::Delegated);
    let seen: Vec<Seen> = rec.seen.borrow().clone();
    let by_ca = |s: &Seen| s.key_spki == spki(CA_KEY);
    // The responder certificate and the leaf under the CA key; the response under the responder's key.
    assert!(seen.iter().any(|s| by_ca(s) && s.signed.len() > 100));
    let last = seen.last().unwrap();
    assert_eq!(last.key_spki, spki(RESP_KEY));
    assert_eq!(last.signed, b.tbs);
    assert_eq!(seen.iter().filter(|s| by_ca(s)).count(), 2);
}

#[test]
fn a_delegated_responder_without_nocheck_is_refused_unless_the_caller_accepts_it() {
    let w = world();
    let plain = Builder::new("OCSP CA", "OCSP Responder", RESP_KEY)
        .with(ocsp_signing_eku())
        .build();
    let mut t = Table::default();
    let c = Case {
        certs: vec![plain.clone()],
        ..Case::delegated(&w)
    };
    let b = c.build();
    t.add(&w.leaf, &w.ca);
    t.add(&plain, &w.ca);
    t.entries
        .insert(b.tbs.clone(), (b.sig.clone(), spki(RESP_KEY)));
    assert_eq!(
        check_response(&b.der, &expected(&w), &t, &FAKE).unwrap_err(),
        Error::ResponderNotAuthorized(NotAuthorized::RevocationUnchecked)
    );
    let mut e = expected(&w);
    e.accept_unchecked_responder = true;
    assert_eq!(
        check_response(&b.der, &e, &t, &FAKE)
            .expect("accepted by local policy")
            .signer,
        Signer::Delegated
    );
    // A nocheck that is not the NULL the extension is defined with does not count.
    let odd = Builder::new("OCSP CA", "OCSP Responder", RESP_KEY)
        .with(ocsp_signing_eku())
        .with(ext(ob::ID_NOCHECK, false, &[5, 1, 0]))
        .build();
    let c = Case {
        certs: vec![odd.clone()],
        ..Case::delegated(&w)
    };
    let b = c.build();
    let mut t = Table::default();
    t.add(&w.leaf, &w.ca);
    t.add(&odd, &w.ca);
    t.entries
        .insert(b.tbs.clone(), (b.sig.clone(), spki(RESP_KEY)));
    assert!(check_response(&b.der, &expected(&w), &t, &FAKE).is_err());
}

#[test]
fn a_cert_in_the_response_that_is_the_issuer_signs_as_the_issuer() {
    let w = world();
    let c = Case {
        certs: vec![w.ca.clone()],
        ..Case::issuer_signed()
    };
    assert_eq!(run(&w, &c).expect("accepted").signer, Signer::Issuer);
}

#[test]
fn a_certificate_that_is_not_the_named_responder_is_not_used() {
    let w = world();
    // The response names "OCSP Responder" but carries a certificate for another subject.
    let stranger = Builder::new("OCSP CA", "Stranger", RESP_KEY)
        .with(ocsp_signing_eku())
        .with(nocheck())
        .build();
    let c = Case {
        certs: vec![stranger],
        ..Case::delegated(&w)
    };
    assert_eq!(refused(&w, &c), Error::ResponderNotFound);
}

#[test]
fn the_certificate_checked_must_be_the_issuers() {
    let w = world();
    let mut e_issuer_other = Builder::new("Elsewhere CA", "Leaf", LEAF_KEY);
    e_issuer_other.serial = LEAF_SERIAL;
    let leaf = e_issuer_other.build();
    let b = Case::issuer_signed().build();
    let t = table(&w, &b, CA_KEY);
    let e = Expected::new(&leaf, issuer(&w), now());
    assert_eq!(
        check_response(&b.der, &e, &t, &FAKE).unwrap_err(),
        Error::IssuerMismatch
    );
    // Garbage in place of the certificate.
    let e = Expected::new(&[1, 2, 3], issuer(&w), now());
    assert_eq!(
        check_response(&b.der, &e, &t, &FAKE).unwrap_err(),
        Error::Certificate
    );
}

#[test]
fn an_anchor_can_stand_for_the_issuer() {
    let w = world();
    let anchor = anchor_of(&w.ca);
    let b = Case::issuer_signed().build();
    let t = table(&w, &b, CA_KEY);
    let e = Expected::new(&w.leaf, Issuer::from_anchor(&anchor), now());
    assert!(check_response(&b.der, &e, &t, &FAKE).is_ok());
    // And a bare name and key.
    let (name_der, key_der) = (cn("OCSP CA"), spki(CA_KEY));
    let name = x509kit::Name::decode(&name_der, &Policy::STRICT).unwrap();
    let key = x509kit::SubjectPublicKeyInfo::decode(&key_der).unwrap();
    let e = Expected::new(
        &w.leaf,
        Issuer::new(name, WorkingKey::from_spki(key)),
        now(),
    );
    assert!(check_response(&b.der, &e, &t, &FAKE).is_ok());
}

// ---------------------------------------------------------------------------------------------------------------
// CertID.

#[test]
fn the_certid_must_match_hash_name_key_and_serial() {
    let w = world();
    let with_id = |id: Vec<u8>| Case {
        id,
        ..Case::issuer_signed()
    };
    let name = ca_name();
    let key = key_bits(CA_KEY);
    for h in [H::Sha1, H::Sha256] {
        let good = ob::cert_id(&h.alg(), &h.hash(&name), &h.hash(&key), &[LEAF_SERIAL]);
        assert!(run(&w, &with_id(good)).is_ok());
    }
    let h = H::Sha1;
    let no_match = |id: Vec<u8>| {
        assert_eq!(refused(&w, &with_id(id)), Error::NoMatchingResponse);
    };
    // The issuer name hash covers the DER of the whole Name, header included.
    no_match(ob::cert_id(
        &h.alg(),
        &h.hash(&name[2..]),
        &h.hash(&key),
        &[LEAF_SERIAL],
    ));
    no_match(ob::cert_id(
        &h.alg(),
        &h.hash(&cn("Another CA")),
        &h.hash(&key),
        &[LEAF_SERIAL],
    ));
    // The key hash covers the key bits: not the unused-bits octet, not the whole SubjectPublicKeyInfo.
    no_match(ob::cert_id(
        &h.alg(),
        &h.hash(&name),
        &h.hash(&[vec![0u8], key.clone()].concat()),
        &[LEAF_SERIAL],
    ));
    no_match(ob::cert_id(
        &h.alg(),
        &h.hash(&name),
        &h.hash(&spki(CA_KEY)),
        &[LEAF_SERIAL],
    ));
    no_match(ob::cert_id(
        &h.alg(),
        &h.hash(&name),
        &h.hash(&key_bits(OTHER_KEY)),
        &[LEAF_SERIAL],
    ));
    // Serial: another value, a longer encoding of the same number.
    no_match(ob::cert_id(
        &h.alg(),
        &h.hash(&name),
        &h.hash(&key),
        &[LEAF_SERIAL + 1],
    ));
    // The name and key hashes made with SHA-256 but labelled SHA-1 do not match.
    no_match(ob::cert_id(
        &H::Sha1.alg(),
        &H::Sha256.hash(&name),
        &H::Sha256.hash(&key),
        &[LEAF_SERIAL],
    ));
    // A hash algorithm certpath does not compare (MD5, an unknown OID) is no match, not an error.
    no_match(ob::cert_id(
        &ob::alg_null(ob::MD5),
        &mix(16, &name),
        &mix(16, &key),
        &[LEAF_SERIAL],
    ));
    no_match(ob::cert_id(
        &ob::alg(&[1, 2, 3, 4]),
        &mix(20, &name),
        &mix(20, &key),
        &[LEAF_SERIAL],
    ));
    // The serial is an INTEGER whose encoding must be minimal.
    let bad_serial = seq(&[
        &h.alg(),
        &common::octets(&h.hash(&name)),
        &common::octets(&h.hash(&key)),
        &tlv(0x02, &[0x00, 0x05]),
    ]);
    assert_eq!(refused(&w, &with_id(bad_serial)), Error::Malformed);
}

#[test]
fn a_provider_that_cannot_hash_is_reported_not_treated_as_a_match() {
    let w = world();
    let b = Case::issuer_signed().build();
    let t = table(&w, &b, CA_KEY);
    let none = Fake {
        sha1: false,
        sha256: false,
    };
    assert_eq!(
        check_response(&b.der, &expected(&w), &t, &none).unwrap_err(),
        Error::DigestUnsupported
    );
    // A provider that lies about the length is not trusted either.
    struct Short;
    impl DigestProvider for Short {
        fn digest(&self, _: &HashAlgorithm<'_>, _: &[u8], out: &mut [u8; 64]) -> Option<usize> {
            out[..4].fill(1);
            Some(4)
        }
    }
    assert_eq!(
        check_response(&b.der, &expected(&w), &t, &Short).unwrap_err(),
        Error::DigestUnsupported
    );
}

#[test]
fn the_single_response_for_the_certificate_is_the_one_used() {
    let w = world();
    let other_id = ob::cert_id(
        &H::Sha1.alg(),
        &H::Sha1.hash(&ca_name()),
        &H::Sha1.hash(&key_bits(CA_KEY)),
        &[LEAF_SERIAL + 1],
    );
    let (this, next) = (common::generalized(THIS), common::generalized(NEXT));
    let s = |id: &[u8], st: Vec<u8>| ob::single(id, &st, &this, Some(&next), None);
    let revoked = ob::revoked("20261105000000Z", None);
    // Another certificate's revoked entry does not touch this one; this one's entry is found anywhere in the list.
    let c = Case {
        singles: Some(vec![
            s(&other_id, revoked.clone()),
            s(&default_id(H::Sha1), ob::good()),
        ]),
        ..Case::issuer_signed()
    };
    assert_eq!(
        run(&w, &c).expect("accepted").record.status,
        OcspStatus::Good
    );
    let c = Case {
        singles: Some(vec![
            s(&default_id(H::Sha1), revoked.clone()),
            s(&other_id, ob::good()),
        ]),
        ..Case::issuer_signed()
    };
    assert_eq!(
        run(&w, &c).expect("accepted").record.status,
        OcspStatus::Revoked
    );
    // Only other certificates: no answer for this one.
    let c = Case {
        singles: Some(vec![s(&other_id, ob::good())]),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::NoMatchingResponse);
    // An empty list.
    let c = Case {
        singles: Some(vec![]),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::NoMatchingResponse);
    // The same certificate under SHA-1 and SHA-256 with the same answer (RFC 9919 3.2.1 paragraph 5) is one answer;
    // two different answers are refused.
    let c = Case {
        singles: Some(vec![
            s(&default_id(H::Sha1), ob::good()),
            s(&default_id(H::Sha256), ob::good()),
        ]),
        ..Case::issuer_signed()
    };
    assert!(run(&w, &c).is_ok());
    let c = Case {
        singles: Some(vec![
            s(&default_id(H::Sha1), ob::good()),
            s(&default_id(H::Sha256), revoked.clone()),
        ]),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::ConflictingResponses);
    let later = common::generalized("20261202000000Z");
    let c = Case {
        singles: Some(vec![
            s(&default_id(H::Sha1), ob::good()),
            ob::single(
                &default_id(H::Sha256),
                &ob::good(),
                &later,
                Some(&next),
                None,
            ),
        ]),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::ConflictingResponses);
    let c = Case {
        singles: Some(vec![
            s(&default_id(H::Sha1), ob::good()),
            ob::single(
                &default_id(H::Sha256),
                &ob::good(),
                &this,
                Some(&common::generalized("20261209000000Z")),
                None,
            ),
        ]),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::ConflictingResponses);
}

// ---------------------------------------------------------------------------------------------------------------
// The nonce.

fn with_nonce(nonce: &[u8]) -> Case {
    Case {
        resp_ext: Some(ob::extensions(&[ob::nonce_ext(nonce, false)])),
        ..Case::issuer_signed()
    }
}

#[test]
fn the_nonce_is_checked_by_the_policy_the_caller_chose() {
    let w = world();
    let n = [7u8; 32];
    let other = [8u8; 32];
    let plain = Case::issuer_signed();
    let present = with_nonce(&n);
    let go =
        |c: &Case, nonce: Nonce<'_>| check(&w, c, |e| e.nonce = nonce).map(|v| v.nonce_matched);
    // Not sent: whatever the response carries is ignored.
    assert_eq!(go(&plain, Nonce::NotSent), Ok(false));
    assert_eq!(go(&present, Nonce::NotSent), Ok(false));
    assert_eq!(go(&with_nonce(&other), Nonce::NotSent), Ok(false));
    // Sent, echoed.
    assert_eq!(go(&present, Nonce::Require(&n)), Ok(true));
    assert_eq!(go(&present, Nonce::Prefer(&n)), Ok(true));
    // Sent, a different one comes back: refused under both.
    for p in [Nonce::Require(&other), Nonce::Prefer(&other)] {
        assert_eq!(go(&present, p), Err(Error::Nonce(NonceFault::Mismatch)));
    }
    // Same length prefix, one octet different at the end.
    let mut near = n;
    near[31] ^= 1;
    assert_eq!(
        go(&present, Nonce::Require(&near)),
        Err(Error::Nonce(NonceFault::Mismatch))
    );
    // Sent, none comes back: refused when required, tolerated when preferred (the time check still applies).
    assert_eq!(
        go(&plain, Nonce::Require(&n)),
        Err(Error::Nonce(NonceFault::Missing))
    );
    assert_eq!(go(&plain, Nonce::Prefer(&n)), Ok(false));
    // A nonce is one of 1 to 128 octets (RFC 9654 2.1), in the response and in what the caller says it sent.
    assert!(NONCE_LENGTHS.contains(&1) && NONCE_LENGTHS.contains(&128));
    assert!(!NONCE_LENGTHS.contains(&0) && !NONCE_LENGTHS.contains(&129));
    for len in [1usize, 16, 32, 128] {
        let n = vec![3u8; len];
        assert_eq!(go(&with_nonce(&n), Nonce::Require(&n)), Ok(true), "{len}");
    }
    for len in [0usize, 129, 200] {
        let n = vec![3u8; len];
        assert_eq!(
            go(&with_nonce(&n), Nonce::Require(&[1; 16])),
            Err(Error::Nonce(NonceFault::Malformed)),
            "response nonce of {len}"
        );
        assert_eq!(
            go(&plain, Nonce::Require(&n)),
            Err(Error::Nonce(NonceFault::BadExpected)),
            "expected nonce of {len}"
        );
        assert_eq!(
            go(&plain, Nonce::Prefer(&n)),
            Err(Error::Nonce(NonceFault::BadExpected))
        );
    }
}

#[test]
fn a_nonce_extension_that_is_not_an_octet_string_is_malformed() {
    let w = world();
    let n = [7u8; 16];
    let go = |value: &[u8], critical: bool| {
        let c = Case {
            resp_ext: Some(ob::extensions(&[ext(ob::ID_NONCE, critical, value)])),
            ..Case::issuer_signed()
        };
        check(&w, &c, |e| e.nonce = Nonce::Require(&n)).map(|v| v.nonce_matched)
    };
    let malformed = Err(Error::Nonce(NonceFault::Malformed));
    // The nonce octets without the inner OCTET STRING, an INTEGER, trailing octets after the OCTET STRING.
    assert_eq!(go(&n, false), malformed);
    assert_eq!(go(&tlv(0x02, &n), false), malformed);
    assert_eq!(
        go(&[common::octets(&n), vec![0]].concat(), false),
        malformed
    );
    // A critical nonce is understood.
    assert_eq!(go(&common::octets(&n), true), Ok(true));
}

// ---------------------------------------------------------------------------------------------------------------
// Extensions.

#[test]
fn a_critical_extension_that_is_not_understood_is_refused() {
    let w = world();
    let unk = |critical: bool| ext(&[1, 2, 3, 4, 5], critical, &[5, 0]);
    let resp = |e: Vec<Vec<u8>>| Case {
        resp_ext: Some(ob::extensions(&e)),
        ..Case::issuer_signed()
    };
    let single = |e: Vec<Vec<u8>>| Case {
        single_ext: Some(ob::extensions(&e)),
        ..Case::issuer_signed()
    };
    assert!(run(&w, &resp(vec![unk(false)])).is_ok());
    assert!(run(&w, &single(vec![unk(false)])).is_ok());
    assert_eq!(
        refused(&w, &resp(vec![unk(true)])),
        Error::CriticalExtension
    );
    assert_eq!(
        refused(&w, &single(vec![unk(true)])),
        Error::CriticalExtension
    );
    // A critical CRL reference is a defined extension certpath does not process: refused rather than ignored.
    assert_eq!(
        refused(&w, &single(vec![ext(ob::ID_CRL, true, &[0x30, 0])])),
        Error::CriticalExtension
    );
    // The extended revoked definition, with its NULL value, is understood.
    let er = |critical: bool, value: &[u8]| ext(ob::ID_EXTENDED_REVOKE, critical, value);
    assert!(run(&w, &resp(vec![er(true, &[5, 0])])).is_ok());
    assert!(run(&w, &resp(vec![er(false, &[5, 0])])).is_ok());
    assert_eq!(
        refused(&w, &resp(vec![er(true, &[5, 1, 0])])),
        Error::Malformed
    );
}

#[test]
fn an_extension_list_is_well_formed() {
    let w = world();
    let n = ob::nonce_ext(&[1; 16], false);
    let resp = |list: Vec<u8>| Case {
        resp_ext: Some(list),
        ..Case::issuer_signed()
    };
    assert!(run(&w, &resp(ob::extensions(std::slice::from_ref(&n)))).is_ok());
    // An empty Extensions (SIZE (1..MAX)), the same extension twice, a critical flag spelled out as FALSE.
    assert_eq!(refused(&w, &resp(ob::extensions(&[]))), Error::Malformed);
    assert_eq!(
        refused(&w, &resp(ob::extensions(&[n.clone(), n.clone()]))),
        Error::Malformed
    );
    let false_flag = seq(&[
        &oid(ob::ID_NONCE),
        &tlv(0x01, &[0]),
        &common::octets(&[4, 1, 1]),
    ]);
    assert_eq!(
        refused(&w, &resp(ob::extensions(&[false_flag]))),
        Error::Malformed
    );
    let true_flag_wrong = seq(&[
        &oid(ob::ID_NONCE),
        &tlv(0x01, &[1]),
        &common::octets(&[4, 1, 1]),
    ]);
    assert_eq!(
        refused(&w, &resp(ob::extensions(&[true_flag_wrong]))),
        Error::Malformed
    );
    // Extensions not a sequence.
    assert_eq!(refused(&w, &resp(tlv(0x31, &n))), Error::Malformed);
}

// ---------------------------------------------------------------------------------------------------------------
// Bounds.

#[test]
fn lists_are_bounded() {
    let w = world();
    let this = common::generalized(THIS);
    let s = |serial: u8| {
        let id = ob::cert_id(
            &H::Sha1.alg(),
            &H::Sha1.hash(&ca_name()),
            &H::Sha1.hash(&key_bits(CA_KEY)),
            &[serial],
        );
        ob::single(
            &id,
            &ob::good(),
            &this,
            Some(&common::generalized(NEXT)),
            None,
        )
    };
    // 128 single responses are read, 129 are refused.
    let many = |n: u8| Case {
        singles: Some((0..n).map(|i| s(LEAF_SERIAL + i)).collect()),
        ..Case::issuer_signed()
    };
    assert!(run(&w, &many(128)).is_ok());
    assert_eq!(refused(&w, &many(129)), Error::Malformed);
    // 8 certificates are read, 9 are refused.
    let certs = |n: usize| Case {
        certs: (0..n).map(|_| w.resp.clone()).collect(),
        ..Case::issuer_signed()
    };
    assert!(run(&w, &certs(8)).is_ok());
    assert_eq!(refused(&w, &certs(9)), Error::Malformed);
    // 16 extensions are read, 17 are refused.
    let exts = |n: u64| Case {
        resp_ext: Some(ob::extensions(
            &(0..n)
                .map(|i| ext(&[1, 2, 3, 4, i + 10], false, &[5, 0]))
                .collect::<Vec<_>>(),
        )),
        ..Case::issuer_signed()
    };
    assert!(run(&w, &exts(16)).is_ok());
    assert_eq!(refused(&w, &exts(17)), Error::Malformed);
    // An empty certs list is malformed.
    let b = Case::issuer_signed().build();
    let sig = [vec![0u8], vec![0x55; 64]].concat();
    let empty = seq(&[
        &b.tbs,
        &ob::alg(&[1, 3, 101, 112]),
        &tlv(0x03, &sig),
        &tlv(0xa0, &seq(&[])),
    ]);
    let der = ob::ocsp_response(0, Some((ob::ID_BASIC, &empty)));
    let t = table(&w, &b, CA_KEY);
    assert_eq!(
        check_response(&der, &expected(&w), &t, &FAKE).unwrap_err(),
        Error::Malformed
    );
}

// ---------------------------------------------------------------------------------------------------------------
// The records feed the revocation code.

#[test]
fn the_record_is_what_the_revocation_code_consumes() {
    use certpath::{Assessment, CrlChecker, CrlSet, Inputs};
    let w = world();
    let anchor = anchor_of(&w.ca);
    let path: [&[u8]; 1] = [&w.leaf];
    for (status, want) in [
        (ob::good(), Assessment::NotRevoked),
        (
            ob::revoked("20261105000000Z", Some(1)),
            Assessment::Revoked(x509kit::crl::CrlReason::Unspecified),
        ),
    ] {
        let c = Case {
            cert_status: status,
            ..Case::issuer_signed()
        };
        let v = run(&w, &c).expect("accepted");
        let records = [v.record];
        let inputs = Inputs::new(now());
        let checker = CrlChecker::new(&path, anchor, &inputs, &common::AcceptAll, CrlSet::new(&[]))
            .with_ocsp(&records);
        let cert = CertView::read(&w.leaf, &Policy::STRICT).unwrap();
        assert_eq!(checker.assess(0, &cert, now()), want);
    }
    // An unknown answer is a record that decides nothing: the checker has no other source.
    let c = Case {
        cert_status: ob::unknown(),
        ..Case::issuer_signed()
    };
    let v = run(&w, &c).expect("accepted");
    let records = [v.record];
    let inputs = Inputs::new(now());
    let checker = CrlChecker::new(&path, anchor, &inputs, &common::AcceptAll, CrlSet::new(&[]))
        .with_ocsp(&records);
    let cert = CertView::read(&w.leaf, &Policy::STRICT).unwrap();
    assert!(matches!(
        checker.assess(0, &cert, now()),
        Assessment::Undetermined(_)
    ));
}

// ---------------------------------------------------------------------------------------------------------------
// Hostile input.

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// Run the check, trapping a panic. `None` is a panic.
fn trapped(
    w: &W,
    der: &[u8],
    t: &dyn SignatureVerifier,
) -> Option<Result<(OcspStatus, Signer), Error>> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        check_response(der, &expected(w), t, &FAKE).map(|v| (v.record.status, v.signer))
    }))
    .ok()
}

#[test]
fn hostile_responses_never_panic_and_never_change_a_signed_answer() {
    let w = world();
    for case in [
        Case::issuer_signed(),
        Case::delegated(&w),
        with_nonce(&[5; 16]),
    ] {
        let b = case.build();
        let t = table(&w, &b, case.sig_key);
        let original = trapped(&w, &b.der, &t)
            .expect("no panic")
            .expect("accepted");
        let start = b
            .der
            .windows(b.tbs.len())
            .position(|x| x == b.tbs.as_slice())
            .expect("the signed octets are in the response");
        let signed = start..start + b.tbs.len();
        // Every single-bit flip: no panic; inside the signed octets it is refused; elsewhere it either is refused or
        // yields the same answer.
        for i in 0..b.der.len() {
            for bit in 0..8 {
                let mut m = b.der.clone();
                m[i] ^= 1 << bit;
                let got = trapped(&w, &m, &t).unwrap_or_else(|| panic!("panic at {i}/{bit}"));
                if signed.contains(&i) {
                    assert!(
                        got.is_err(),
                        "a flip inside the signed octets at {i}/{bit} was accepted"
                    );
                } else if let Ok(v) = got {
                    assert_eq!(v, original, "flip {i}/{bit} changed the answer");
                }
            }
        }
        // Every truncation and every insertion.
        for n in 0..b.der.len() {
            let got = trapped(&w, &b.der[..n], &t).expect("no panic on truncation");
            assert!(got.is_err(), "a truncation to {n} was accepted");
        }
        for i in 0..=b.der.len() {
            let mut m = b.der.clone();
            m.insert(i, 0x30);
            assert!(trapped(&w, &m, &t).is_some(), "panic on insertion at {i}");
        }
        // Random garbage and random splices of the response with itself.
        let mut s = 0x1234_5678_9abc_def1_u64;
        for _ in 0..2000 {
            let len = usize::try_from(xorshift(&mut s) % 300).unwrap();
            let junk: Vec<u8> = (0..len)
                .map(|_| xorshift(&mut s).to_le_bytes()[0])
                .collect();
            assert!(trapped(&w, &junk, &t).expect("no panic").is_err());
            let a = usize::try_from(xorshift(&mut s)).unwrap() % b.der.len();
            let z = usize::try_from(xorshift(&mut s)).unwrap() % b.der.len();
            let mut m = b.der[..a].to_vec();
            m.extend_from_slice(&b.der[z..]);
            if m != b.der {
                let got = trapped(&w, &m, &t).expect("no panic on a splice");
                if let Ok(v) = got {
                    assert_eq!(v, original);
                }
            }
        }
    }
}

#[test]
fn deeply_nested_input_is_refused_without_overflowing_the_stack() {
    let w = world();
    let mut der = vec![0x05, 0x00];
    for _ in 0..5000 {
        der = tlv(0x30, &der);
    }
    assert_eq!(
        check_response(&der, &expected(&w), &Table::default(), &FAKE).unwrap_err(),
        Error::Malformed
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Responses built by Git's OpenSSL 3.5.6 (tests/data/ocsp, docs/notes/oracles.md).

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/ocsp/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The digests OpenSSL printed for these inputs (`tests/data/ocsp/requests.txt`, `oracle.txt`), keyed by what is
/// hashed here: the issuer name's DER and the key bits of the issuer certificate. Not computed by certpath, and not
/// computed by the test either.
struct OpenSslDigests {
    table: Vec<(bool, Vec<u8>, Vec<u8>)>,
}

impl OpenSslDigests {
    fn new() -> Self {
        let mut table = Vec::new();
        let mut add = |sha1: bool, input: Vec<u8>, hex_digest: &str| {
            table.push((sha1, input, hex(hex_digest)));
        };
        let view = |name: &str| {
            let der: &'static [u8] = Box::leak(data(name).into_boxed_slice());
            CertView::read(der, &Policy::STRICT).unwrap()
        };
        let name_der = |v: &CertView<'_>| tlv(0x30, v.issuer().content());
        let bits = |v: &CertView<'_>| v.spki().public_key.data().to_vec();
        let (ca, leaf) = (view("ca"), view("leaf-good"));
        add(
            true,
            name_der(&leaf),
            "BEAB471A6333BF885E44928A3BD1345823BC04F1",
        );
        add(true, bits(&ca), "CB0EF89907B5693C7A7F1E2CF9C68478BB05E862");
        add(
            false,
            name_der(&leaf),
            "7C87A2DFA8316813AF4CC10FC8ABA86FD72316133415734DA4E6F21E2A6933F6",
        );
        add(
            false,
            bits(&ca),
            "5A96FB5CED7DBE5D5604F3866F2D6CB76A31B6F8D9244305624D05ED226B0A14",
        );
        let (other, other_leaf) = (view("other"), view("other-leaf"));
        add(
            true,
            name_der(&other_leaf),
            "A9BB3C19E11F6F2CEE50E5F522FC1E173F1B3A5E",
        );
        add(
            true,
            bits(&other),
            "DF3EB61F7025CD66D8BEB8DADF092D425252B788",
        );
        let (rsa, rsa_leaf) = (view("rsaca"), view("rsaleaf"));
        add(
            true,
            name_der(&rsa_leaf),
            "F16FA7DD0550C778F83B43612FE91E3AB3C8D6AB",
        );
        add(true, bits(&rsa), "5145F5E3EBAE10FCEFF6376F35AE741ECA7EC9F2");
        // ResponderID byKey of r-del-good-bykey: the SHA-1 of the responder certificate's key bits.
        add(
            true,
            bits(&view("resp")),
            "F13810B006281B1D271B860D201AD76288835008",
        );
        Self { table }
    }
}

impl DigestProvider for OpenSslDigests {
    fn digest(
        &self,
        algorithm: &HashAlgorithm<'_>,
        data: &[u8],
        out: &mut [u8; 64],
    ) -> Option<usize> {
        let sha1 = match algorithm {
            HashAlgorithm::Sha1 => true,
            HashAlgorithm::Sha256 => false,
            _ => return None,
        };
        let (_, _, d) = self
            .table
            .iter()
            .find(|(s, input, _)| *s == sha1 && input == data)?;
        out[..d.len()].copy_from_slice(d);
        Some(d.len())
    }
}

/// 2026-12-06T00:00:00Z: after every response of the set was made (2026-12-05 06:30 UTC) and before the next updates.
fn real_now() -> i64 {
    unix(2026, 12, 6, 0, 0, 0)
}

struct Real {
    ca: &'static [u8],
    leaf: Vec<u8>,
    resp: Vec<u8>,
}

fn real(ca: &str, leaf: &str, resp: &str) -> Real {
    Real {
        ca: Box::leak(data(ca).into_boxed_slice()),
        leaf: data(leaf),
        resp: data(resp),
    }
}

fn real_check<'a>(
    r: &'a Real,
    verifier: &dyn SignatureVerifier,
    tweak: impl FnOnce(&mut Expected<'a>),
) -> Result<Verified<'a>, Error> {
    let ca = CertView::read(r.ca, &Policy::STRICT).unwrap();
    let mut e = Expected::new(&r.leaf, Issuer::from_certificate(&ca), real_now());
    tweak(&mut e);
    check_response(&r.resp, &e, verifier, &OpenSslDigests::new())
}

fn real_ok(ca: &str, leaf: &str, resp: &str) -> (OcspStatus, Signer) {
    let r = real(ca, leaf, resp);
    let v = real_check(&r, &common::AcceptAll, |_| {}).unwrap_or_else(|e| panic!("{resp}: {e:?}"));
    (v.record.status, v.signer)
}

#[test]
fn openssl_responses_parse_and_select_the_right_answer() {
    use OcspStatus::{Good, Revoked, Unknown};
    use Signer::{Delegated, Issuer};
    assert_eq!(real_ok("ca", "leaf-good", "r-ca-good"), (Good, Issuer));
    assert_eq!(real_ok("ca", "leaf-good", "r-del-good"), (Good, Delegated));
    assert_eq!(
        real_ok("ca", "leaf-good", "r-del-good-bykey"),
        (Good, Delegated)
    );
    assert_eq!(
        real_ok("ca", "leaf-good", "r-del-good-nononce"),
        (Good, Delegated)
    );
    assert_eq!(
        real_ok("ca", "leaf-good", "r-del-good-sha256"),
        (Good, Delegated)
    );
    assert_eq!(
        real_ok("ca", "leaf-revoked", "r-del-revoked"),
        (Revoked, Delegated)
    );
    assert_eq!(
        real_ok("ca", "leaf-unknown", "r-del-unknown"),
        (Unknown, Delegated)
    );
    assert_eq!(real_ok("ca", "leaf-good", "r-del-two"), (Good, Delegated));
    assert_eq!(
        real_ok("ca", "leaf-revoked", "r-del-two"),
        (Revoked, Delegated)
    );
    assert_eq!(real_ok("rsaca", "rsaleaf", "r-rsa-good"), (Good, Issuer));
    assert_eq!(
        real_ok("other", "other-leaf", "r-other-good"),
        (Good, Issuer)
    );
}

#[test]
fn openssl_times_are_read_as_generalized_time() {
    let r = real("ca", "leaf-good", "r-del-good");
    let v = real_check(&r, &common::AcceptAll, |_| {}).unwrap();
    // 2026-12-05T06:30:26Z, the oracle's "This Update", and seven days later (-ndays 7).
    assert_eq!(v.record.this_update, unix(2026, 12, 5, 6, 30, 26));
    assert_eq!(v.record.next_update, Some(unix(2026, 12, 12, 6, 30, 26)));
    assert_eq!(v.produced_at, unix(2026, 12, 5, 6, 30, 26));
    // No nextUpdate in this one (no -ndays given to the responder).
    let r = real("ca", "leaf-good", "r-del-good-nonext");
    assert_eq!(
        real_check(&r, &common::AcceptAll, |_| {}).unwrap_err(),
        Error::Freshness(Freshness::NoWindow)
    );
    let v = real_check(&r, &common::AcceptAll, |e| e.max_age = Some(86_400)).unwrap();
    assert_eq!(v.record.next_update, None);
    assert_eq!(v.record.this_update, unix(2026, 12, 5, 6, 30, 26));
}

#[test]
fn openssl_signatures_are_asked_of_the_right_key_over_the_right_octets() {
    for (resp, signer_cert) in [
        ("r-del-good", "resp"),
        ("r-ca-good", "ca"),
        ("r-del-good-bykey", "resp"),
    ] {
        let r = real("ca", "leaf-good", resp);
        let rec = Recording::default();
        real_check(&r, &rec, |_| {}).unwrap();
        let seen = rec.seen.borrow();
        let last = seen.last().unwrap();
        let signer = data(signer_cert);
        let key = CertView::read(&signer, &Policy::STRICT)
            .unwrap()
            .spki()
            .encoding
            .to_vec();
        assert_eq!(last.key_spki, key, "{resp}");
        // ecdsa-with-SHA256, and a signed block that is a SEQUENCE lying inside the response.
        assert_eq!(last.algorithm, hex("300a06082a8648ce3d040302"), "{resp}");
        assert_eq!(last.signed[0], 0x30);
        assert!(
            r.resp
                .windows(last.signed.len())
                .any(|w| w == last.signed.as_slice())
        );
        assert!(
            r.resp
                .windows(last.signature.len())
                .any(|w| w == last.signature.as_slice())
        );
        assert!(last.signature.len() >= 70);
    }
    let r = real("rsaca", "rsaleaf", "r-rsa-good");
    let rec = Recording::default();
    real_check(&r, &rec, |_| {}).unwrap();
    // sha256WithRSAEncryption with NULL parameters.
    assert_eq!(
        rec.seen.borrow().last().unwrap().algorithm,
        hex("300d06092a864886f70d01010b0500")
    );
}

#[test]
fn openssl_nonces_are_compared() {
    let r = real("ca", "leaf-good", "r-del-good");
    let n = hex("B85CCA5E2BBB1B5D40B326EF4CA4E8EA");
    let go = |r: &Real, p: Nonce<'_>| {
        real_check(r, &common::AcceptAll, |e| e.nonce = p).map(|v| v.nonce_matched)
    };
    assert_eq!(go(&r, Nonce::Require(&n)), Ok(true));
    assert_eq!(go(&r, Nonce::NotSent), Ok(false));
    let mut wrong = n.clone();
    wrong[0] ^= 0x80;
    assert_eq!(
        go(&r, Nonce::Require(&wrong)),
        Err(Error::Nonce(NonceFault::Mismatch))
    );
    // The response to a request without a nonce has none.
    let r = real("ca", "leaf-good", "r-del-good-nononce");
    assert_eq!(
        go(&r, Nonce::Require(&n)),
        Err(Error::Nonce(NonceFault::Missing))
    );
    assert_eq!(go(&r, Nonce::Prefer(&n)), Ok(false));
    // The SHA-256 CertID response carries the nonce of its own request.
    let r = real("ca", "leaf-good", "r-del-good-sha256");
    let n = hex("D5D97C03127187B4C7B43DFD3EDFD579");
    assert_eq!(go(&r, Nonce::Require(&n)), Ok(true));
}

#[test]
fn openssl_refuses_these_responders_and_so_does_certpath() {
    let why = |resp: &str| {
        let r = real("ca", "leaf-good", resp);
        real_check(&r, &common::AcceptAll, |_| {}).expect_err(resp)
    };
    // oracle.txt: "missing ocspsigning usage" for both.
    assert_eq!(
        why("r-del-badeku"),
        Error::ResponderNotAuthorized(NotAuthorized::NoOcspSigningUsage)
    );
    assert_eq!(
        why("r-del-noeku"),
        Error::ResponderNotAuthorized(NotAuthorized::NoOcspSigningUsage)
    );
    // oracle.txt: "certificate has expired".
    assert_eq!(
        why("r-del-expired"),
        Error::ResponderNotAuthorized(NotAuthorized::Validity)
    );
    // oracle.txt: "unable to get local issuer certificate": issued by another CA.
    assert_eq!(
        why("r-del-othercaresp"),
        Error::ResponderNotAuthorized(NotAuthorized::NotIssuedByIssuer)
    );
    // OpenSSL accepts a responder without ocsp-nocheck (it would check its revocation); certpath cannot, and says so.
    assert_eq!(
        why("r-del-nonocheck"),
        Error::ResponderNotAuthorized(NotAuthorized::RevocationUnchecked)
    );
    let r = real("ca", "leaf-good", "r-del-nonocheck");
    assert!(
        real_check(&r, &common::AcceptAll, |e| e.accept_unchecked_responder =
            true)
        .is_ok()
    );
    // A response about another certificate, another CA's response for its own leaf, a certificate the response
    // does not mention.
    let r = real("ca", "leaf-unknown", "r-del-good");
    assert_eq!(
        real_check(&r, &common::AcceptAll, |_| {}).unwrap_err(),
        Error::NoMatchingResponse
    );
    let r = real("ca", "other-leaf", "r-other-good");
    assert_eq!(
        real_check(&r, &common::AcceptAll, |_| {}).unwrap_err(),
        Error::IssuerMismatch
    );
    // The same serial (1001) under the other CA: the CertID (name and key hashes) tells them apart.
    let r = real("other", "other-leaf", "r-del-good");
    assert!(real_check(&r, &common::AcceptAll, |_| {}).is_err());
    let r = real("ca", "leaf-good", "r-other-good");
    assert!(real_check(&r, &common::AcceptAll, |_| {}).is_err());
}

#[test]
fn openssl_responses_stop_being_current() {
    let r = real("ca", "leaf-good", "r-del-good");
    assert_eq!(
        real_check(&r, &common::AcceptAll, |e| e.time =
            unix(2026, 12, 12, 6, 30, 27))
        .unwrap_err(),
        Error::Freshness(Freshness::Stale)
    );
    assert!(
        real_check(&r, &common::AcceptAll, |e| e.time =
            unix(2026, 12, 12, 6, 30, 26))
        .is_ok()
    );
    assert_eq!(
        real_check(&r, &common::AcceptAll, |e| e.time =
            unix(2026, 12, 5, 6, 30, 25))
        .unwrap_err(),
        Error::Freshness(Freshness::NotYetValid)
    );
}

#[test]
fn openssl_responses_drive_the_revocation_checker_end_to_end() {
    use certpath::{CrlChecker, CrlSet};
    use certpath::{Inputs, Reason, Step, validate};
    let ca: &'static [u8] = Box::leak(data("ca").into_boxed_slice());
    let anchor = anchor_of(ca);
    for (leaf, resp, revoked) in [
        ("leaf-good", "r-del-good", false),
        ("leaf-revoked", "r-del-revoked", true),
    ] {
        let r = real("ca", leaf, resp);
        let v = real_check(&r, &common::AcceptAll, |_| {}).unwrap();
        let records = [v.record];
        let path: [&[u8]; 1] = [&r.leaf];
        let inputs = Inputs::new(real_now());
        let checker = CrlChecker::new(&path, anchor, &inputs, &common::AcceptAll, CrlSet::new(&[]))
            .with_ocsp(&records);
        let out = validate(&path, &anchor, &inputs, &common::AcceptAll, &checker);
        if revoked {
            let e = out.expect_err("revoked by the OCSP answer");
            assert_eq!(e.step, Step::Revocation);
            assert_eq!(e.reason, Reason::Revoked);
        } else {
            assert!(out.is_ok(), "{out:?}");
        }
    }
}

#[test]
fn hostile_openssl_responses_never_panic_and_never_flip_the_answer() {
    for (leaf, resp, ca) in [
        ("leaf-revoked", "r-del-revoked", "ca"),
        ("leaf-good", "r-del-good-bykey", "ca"),
        ("rsaleaf", "r-rsa-good", "rsaca"),
    ] {
        let r = real(ca, leaf, resp);
        let rec = Recording::default();
        let original = real_check(&r, &rec, |_| {}).unwrap();
        let (status, signer) = (original.record.status, original.signer);
        // The table of what the original verification asked.
        let mut t = Table::default();
        for s in rec.seen.borrow().iter() {
            t.entries
                .insert(s.signed.clone(), (s.signature.clone(), s.key_spki.clone()));
        }
        let digests = OpenSslDigests::new();
        let issuer_cert = CertView::read(r.ca, &Policy::STRICT).unwrap();
        let e = Expected::new(&r.leaf, Issuer::from_certificate(&issuer_cert), real_now());
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for i in 0..r.resp.len() {
            for bit in 0..8 {
                let mut m = r.resp.clone();
                m[i] ^= 1 << bit;
                let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    check_response(&m, &e, &t, &digests).map(|v| (v.record.status, v.signer))
                }))
                .unwrap_or_else(|_| panic!("panic at {i}/{bit}"));
                if let Ok(v) = got {
                    assert_eq!(v, (status, signer), "{resp}: flip {i}/{bit}");
                }
            }
            let _ = xorshift(&mut state);
        }
        for n in 0..r.resp.len() {
            let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                check_response(&r.resp[..n], &e, &t, &digests).is_err()
            }))
            .expect("no panic");
            assert!(got, "{resp}: truncation to {n}");
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Corners found while mutating the code.

#[test]
fn the_issuer_name_hash_covers_names_of_every_encoded_length() {
    // The header of the Name is rebuilt for the hash: one length octet below 128 contents octets, then the long form.
    for len in (1..=140).chain(250..=270).chain(20_000..=20_003) {
        let text = "x".repeat(len);
        let ca_name = cn(&text);
        let mut leaf = Builder::new(&text, "Leaf", LEAF_KEY);
        leaf.serial = LEAF_SERIAL;
        let (ca, leaf) = (
            Builder::new(&text, &text, CA_KEY).ca(None).build(),
            leaf.build(),
        );
        let id = ob::cert_id(
            &H::Sha1.alg(),
            &H::Sha1.hash(&ca_name),
            &H::Sha1.hash(&key_bits(CA_KEY)),
            &[LEAF_SERIAL],
        );
        let c = Case {
            id,
            responder: ob::by_name(&ca_name),
            ..Case::issuer_signed()
        };
        let b = c.build();
        let mut t = Table::default();
        t.entries
            .insert(b.tbs.clone(), (b.sig.clone(), spki(CA_KEY)));
        let view = CertView::read(&ca, &Policy::STRICT).unwrap();
        let e = Expected::new(&leaf, Issuer::from_certificate(&view), now());
        let got = check_response(&b.der, &e, &t, &FAKE);
        assert!(got.is_ok(), "a name of {len} characters: {:?}", got.err());
    }
}

/// A `SubjectPublicKeyInfo` whose key bits have 4 unused bits.
fn spki_with_unused_bits() -> Vec<u8> {
    let mut bits = vec![4u8];
    bits.extend([0x10; 32]);
    seq(&[&seq(&[&oid(&[1, 3, 101, 112])]), &tlv(0x03, &bits)])
}

#[test]
fn keys_with_unused_bits_are_not_hashed() {
    let w = world();
    // An issuer whose key is not a whole number of octets: the CertID key hash is not defined for it.
    let mut ca = Builder::new("OCSP CA", "OCSP CA", CA_KEY).ca(None);
    ca.spki = spki_with_unused_bits();
    let ca = ca.build();
    let view = CertView::read(&ca, &Policy::STRICT).unwrap();
    let b = Case::issuer_signed().build();
    let mut t = Table::default();
    t.entries
        .insert(b.tbs.clone(), (b.sig.clone(), spki_with_unused_bits()));
    let e = Expected::new(&w.leaf, Issuer::from_certificate(&view), now());
    assert_eq!(
        check_response(&b.der, &e, &t, &FAKE).unwrap_err(),
        Error::Certificate
    );
    // A responder whose key is not a whole number of octets is not found by its key hash, whatever the hash is.
    let mut resp = responder_cert("OCSP Responder");
    resp.spki = spki_with_unused_bits();
    let resp = resp.build();
    let raw = [0x10u8; 32];
    for hash in [
        H::Sha1.hash(&raw),
        H::Sha1.hash(&[vec![4u8], raw.to_vec()].concat()),
    ] {
        let c = Case {
            responder: ob::by_key(&hash),
            certs: vec![resp.clone()],
            ..Case::delegated(&w)
        };
        let b = c.build();
        let mut t = Table::default();
        t.add(&w.leaf, &w.ca);
        t.add(&resp, &w.ca);
        t.entries
            .insert(b.tbs.clone(), (b.sig.clone(), spki_with_unused_bits()));
        assert_eq!(
            check_response(&b.der, &expected(&w), &t, &FAKE).unwrap_err(),
            Error::ResponderNotFound
        );
    }
}

#[test]
fn a_delegate_bearing_the_cas_name_is_told_apart_by_its_key() {
    let w = world();
    // Same subject as the CA, another key, issued by the CA with id-kp-OCSPSigning: a delegate, not the issuer.
    let twin = Builder::new("OCSP CA", "OCSP CA", RESP_KEY)
        .with(ocsp_signing_eku())
        .with(nocheck())
        .build();
    let c = Case {
        responder: ob::by_name(&ca_name()),
        sig_key: RESP_KEY,
        certs: vec![twin],
        ..Case::issuer_signed()
    };
    assert_eq!(run(&w, &c).expect("accepted").signer, Signer::Delegated);
    // The CA's key under another name is not "the issuer" either: it needs the delegation like any responder.
    let alias = Builder::new("OCSP CA", "CA Alias", CA_KEY).ca(None).build();
    let c = Case {
        responder: ob::by_name(&cn("CA Alias")),
        certs: vec![alias],
        ..Case::issuer_signed()
    };
    assert_eq!(
        refused(&w, &c),
        Error::ResponderNotAuthorized(NotAuthorized::NoOcspSigningUsage)
    );
}

#[test]
fn explicit_wrappers_hold_exactly_one_element() {
    let w = world();
    let name = ca_name();
    // [1] EXPLICIT Name holding two names, and holding nothing.
    for body in [[name.clone(), name.clone()].concat(), Vec::new()] {
        let c = Case {
            responder: tlv(0xa1, &body),
            ..Case::issuer_signed()
        };
        assert_eq!(refused(&w, &c), Error::Malformed);
    }
    // [2] EXPLICIT KeyHash as a bare octet string, which is the IMPLICIT form.
    let c = Case {
        responder: tlv(0xa2, &[1; 20]),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::Malformed);
    // [0] EXPLICIT nextUpdate and [1] EXPLICIT extensions with a second element.
    let g = common::generalized(NEXT);
    let c = Case {
        next: None,
        singles: Some(vec![seq(&[
            &default_id(H::Sha1),
            &ob::good(),
            &common::generalized(THIS),
            &tlv(0xa0, &[g.clone(), g].concat()),
        ])]),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::Malformed);
    // A SingleResponse with a trailing element, a CertID with one, a ResponseData with one.
    let tail = tlv(0x05, &[]);
    let c = Case {
        singles: Some(vec![seq(&[
            &default_id(H::Sha1),
            &ob::good(),
            &common::generalized(THIS),
            &tail,
        ])]),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::Malformed);
    let id = default_id(H::Sha1);
    let long_id = seq(&[&id[2..], &tail]);
    let c = Case {
        id: long_id,
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::Malformed);
    let c = Case {
        resp_ext: Some(tlv(0x30, &[])),
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::Malformed);
}

/// A response assembled from raw parts: the signed octets are registered under the CA key with a 64-octet signature.
fn raw_check(w: &W, response: &[u8], tbs: &[u8]) -> Result<OcspStatus, Error> {
    let mut t = Table::default();
    t.entries
        .insert(tbs.to_vec(), ([0x55; 64].to_vec(), spki(CA_KEY)));
    let leaf: &'static [u8] = Box::leak(w.leaf.clone().into_boxed_slice());
    let ca = CertView::read(&w.ca, &Policy::STRICT).unwrap();
    let e = Expected::new(leaf, Issuer::from_certificate(&ca), now());
    check_response(response, &e, &t, &FAKE).map(|v| v.record.status)
}

fn sig_value() -> Vec<u8> {
    [vec![0u8], vec![0x55; 64]].concat()
}

fn wrap_basic(basic: &[u8]) -> Vec<u8> {
    ob::ocsp_response(0, Some((ob::ID_BASIC, basic)))
}

/// `tbs` with `extra` appended inside its sequence.
fn with_tail(tbs: &[u8], extra: &[u8]) -> Vec<u8> {
    let header = if tbs[1] < 0x80 {
        2
    } else {
        2 + usize::from(tbs[1] & 0x7f)
    };
    tlv(0x30, &[&tbs[header..], extra].concat())
}

#[test]
fn tags_of_the_response_wrappers_are_checked() {
    let w = world();
    let b = Case::issuer_signed().build();
    let alg = ob::alg(&[1, 3, 101, 112]);
    let good = |basic: Vec<u8>| raw_check(&w, &wrap_basic(&basic), &b.tbs);
    assert!(good(seq(&[&b.tbs, &alg, &tlv(0x03, &sig_value())])).is_ok());
    // The status is an ENUMERATED, not an INTEGER.
    let st = seq(&[&tlv(0x02, &[6])]);
    assert_eq!(raw_check(&w, &st, &b.tbs).unwrap_err(), Error::Malformed);
    // The signature is a BIT STRING.
    assert_eq!(
        good(seq(&[&b.tbs, &alg, &tlv(0x04, &sig_value())])).unwrap_err(),
        Error::Malformed
    );
    // BER inside the response octets: an indefinite length.
    let mut ber = vec![0x30, 0x80];
    ber.extend_from_slice(&b.tbs);
    ber.extend_from_slice(&alg);
    ber.extend_from_slice(&tlv(0x03, &sig_value()));
    ber.extend([0, 0]);
    assert_eq!(good(ber).unwrap_err(), Error::Malformed);
    // responseBytes is [0], certs is [0], responseExtensions is [1].
    let rb = seq(&[
        &oid(ob::ID_BASIC),
        &common::octets(&seq(&[&b.tbs, &alg, &tlv(0x03, &sig_value())])),
    ]);
    let wrong_wrapper = seq(&[&tlv(0x0a, &[0]), &tlv(0xa1, &rb)]);
    assert_eq!(
        raw_check(&w, &wrong_wrapper, &b.tbs).unwrap_err(),
        Error::Malformed
    );
    let certs = seq(&[&w.ca]);
    assert_eq!(
        good(seq(&[
            &b.tbs,
            &alg,
            &tlv(0x03, &sig_value()),
            &tlv(0xa1, &certs)
        ]))
        .unwrap_err(),
        Error::Malformed
    );
    let tbs = with_tail(
        &b.tbs,
        &tlv(0xa2, &ob::extensions(&[ob::nonce_ext(&[1; 16], false)])),
    );
    assert_eq!(
        raw_check(
            &w,
            &wrap_basic(&seq(&[&tbs, &alg, &tlv(0x03, &sig_value())])),
            &tbs
        )
        .unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn times_must_be_generalized_time_by_tag() {
    let w = world();
    // The text is a valid GeneralizedTime but the tag is UTCTime's.
    let wrong = tlv(0x17, b"20261201000000Z");
    for case in [
        Case {
            this: wrong.clone(),
            ..Case::issuer_signed()
        },
        Case {
            next: Some(wrong.clone()),
            ..Case::issuer_signed()
        },
        Case {
            produced: wrong,
            ..Case::issuer_signed()
        },
    ] {
        assert_eq!(refused(&w, &case), Error::Malformed);
    }
}

#[test]
fn revoked_info_is_exactly_a_time_and_an_optional_tagged_reason() {
    let w = world();
    let time = common::generalized("20261105000000Z");
    let reason = tlv(0xa0, &tlv(0x0a, &[1]));
    let tail = tlv(0x05, &[]);
    let status = |body: &[u8]| Case {
        cert_status: tlv(0xa1, body),
        ..Case::issuer_signed()
    };
    assert!(run(&w, &status(&[time.clone(), reason.clone()].concat())).is_ok());
    // The reason under another tag; an element after the reason.
    assert_eq!(
        refused(
            &w,
            &status(&[time.clone(), tlv(0xa1, &tlv(0x0a, &[1]))].concat())
        ),
        Error::Malformed
    );
    assert_eq!(
        refused(&w, &status(&[time, reason, tail].concat())),
        Error::Malformed
    );
}

#[test]
fn certid_serial_is_an_integer_and_extensions_have_three_fields_at_most() {
    let w = world();
    let h = H::Sha1;
    let (name, key) = (ca_name(), key_bits(CA_KEY));
    let id = seq(&[
        &h.alg(),
        &common::octets(&h.hash(&name)),
        &common::octets(&h.hash(&key)),
        &tlv(0x04, &[LEAF_SERIAL]),
    ]);
    let c = Case {
        id,
        ..Case::issuer_signed()
    };
    assert_eq!(refused(&w, &c), Error::Malformed);
    // An extension with a fourth element, and one whose identifier is not an OBJECT IDENTIFIER.
    let value = common::octets(&[1; 16]);
    let long = seq(&[&oid(ob::ID_NONCE), &value, &tlv(0x05, &[])]);
    let bad_id = seq(&[&tlv(0x04, &oid(ob::ID_NONCE)[2..]), &value]);
    for e in [long, bad_id] {
        let c = Case {
            resp_ext: Some(ob::extensions(&[e])),
            ..Case::issuer_signed()
        };
        assert_eq!(refused(&w, &c), Error::Malformed);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The opt-in algorithm profile (`Expected::algorithm_profile`).

const ML_DSA_87: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 19];

#[test]
fn the_algorithm_profile_is_off_by_default_and_judges_the_response_signature() {
    use certpath::AlgorithmProfile;
    let w = world();
    // Default: an Ed25519 response is accepted.
    run(&w, &Case::issuer_signed()).expect("accepted");
    // Cnsa2: the response signature must be ML-DSA-87, whatever the key.
    let e = check(&w, &Case::issuer_signed(), |e| {
        e.algorithm_profile = AlgorithmProfile::Cnsa2;
    })
    .unwrap_err();
    assert_eq!(e, Error::AlgorithmNotAllowed);
    // Cnsa1: ECDSA with SHA-256 is not the suite's (SHA-384), ECDSA with SHA-384 passes the algorithm check and then
    // meets the issuer's Ed25519 key.
    let mut c = Case::issuer_signed();
    c.sig_alg = ob::alg(&[1, 2, 840, 10045, 4, 3, 2]);
    let e = check(&w, &c, |e| e.algorithm_profile = AlgorithmProfile::Cnsa1).unwrap_err();
    assert_eq!(e, Error::AlgorithmNotAllowed);
    c.sig_alg = ob::alg(&[1, 2, 840, 10045, 4, 3, 3]);
    let e = check(&w, &c, |e| e.algorithm_profile = AlgorithmProfile::Cnsa1).unwrap_err();
    assert_eq!(e, Error::KeyNotAllowed);
}

#[test]
fn the_algorithm_profile_judges_the_issuer_key_and_a_delegated_responders_certificate() {
    use certpath::AlgorithmProfile;
    let w = world();
    // An ML-DSA-87 response signed by an Ed25519 issuer key: the signature algorithm is allowed, the key is not.
    let mut c = Case::issuer_signed();
    c.sig_alg = ob::alg(ML_DSA_87);
    let e = check(&w, &c, |e| e.algorithm_profile = AlgorithmProfile::Cnsa2).unwrap_err();
    assert_eq!(e, Error::KeyNotAllowed);
    // Without the profile the same response is accepted.
    check(&w, &c, |_| {}).expect("accepted");
    // A delegated responder whose certificate is signed with Ed25519: the algorithm is refused.
    let mut d = Case::delegated(&w);
    d.sig_alg = ob::alg(ML_DSA_87);
    let e = check(&w, &d, |e| e.algorithm_profile = AlgorithmProfile::Cnsa2).unwrap_err();
    assert_eq!(e, Error::AlgorithmNotAllowed);
    // The same responder certificate signed with an ML-DSA-87 identifier: the algorithm passes, its Ed25519 key does not.
    let mut resp = responder_cert("OCSP Responder");
    resp.inner_alg = ob::alg(ML_DSA_87);
    resp.outer_alg = ob::alg(ML_DSA_87);
    let w2 = W {
        resp: resp.build(),
        ..world()
    };
    let mut d = Case::delegated(&w2);
    d.sig_alg = ob::alg(ML_DSA_87);
    let e = check(&w2, &d, |e| e.algorithm_profile = AlgorithmProfile::Cnsa2).unwrap_err();
    assert_eq!(e, Error::KeyNotAllowed);
}
