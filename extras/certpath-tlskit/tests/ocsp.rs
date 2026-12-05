//! OCSP responses built by Git's OpenSSL 3.5.6 (`tests/data/ocsp` of the core crate, `docs/notes/oracles.md`), checked
//! with real hashes (`tlskit` SHA-1 and SHA-256, whose output must equal what OpenSSL put in the response) and real
//! signatures (`tlskit::sigverify` through the adapter): the delegated responder's certificate, the leaf and the
//! response itself, ECDSA P-256 and RSA-2048.

use certpath::ocsp::{
    Error, Expected, Issuer, Nonce, NonceFault, NotAuthorized, Signer, check_response,
};
use certpath::{CertView, OcspStatus};
use certpath_tlskit::{TlskitDigests, TlskitVerifier};
use x509kit::Policy;

/// 2026-12-06T00:00:00Z, after every response was made (2026-12-05 06:30 UTC) and before any `nextUpdate`.
const NOW: i64 = 1_796_515_200;

fn data(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../tests/data/ocsp/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Clone, Copy)]
struct Opts<'a> {
    nonce: Nonce<'a>,
    accept_unchecked: bool,
    time: i64,
}

const DEFAULT: Opts<'static> = Opts {
    nonce: Nonce::NotSent,
    accept_unchecked: false,
    time: NOW,
};

fn check(
    ca: &str,
    leaf: &str,
    resp: &str,
    opts: Opts<'_>,
) -> Result<(OcspStatus, Signer, bool), Error> {
    let (ca, leaf, resp) = (data(ca), data(leaf), data(resp));
    let view = CertView::read(&ca, &Policy::STRICT).unwrap();
    let mut e = Expected::new(&leaf, Issuer::from_certificate(&view), opts.time);
    e.nonce = opts.nonce;
    e.accept_unchecked_responder = opts.accept_unchecked;
    check_response(&resp, &e, &TlskitVerifier::default(), &TlskitDigests)
        .map(|v| (v.record.status, v.signer, v.nonce_matched))
}

#[test]
fn real_signatures_and_hashes_accept_what_openssl_made() {
    use OcspStatus::{Good, Revoked, Unknown};
    use Signer::{Delegated, Issuer};
    let ok = |ca, leaf, resp| check(ca, leaf, resp, DEFAULT).map(|(s, g, _)| (s, g));
    // The CA signs itself, with ecdsa-with-SHA256.
    assert_eq!(ok("ca", "leaf-good", "r-ca-good"), Ok((Good, Issuer)));
    // A delegated responder: its certificate, the leaf and the response all verify; ByName and ByKey.
    assert_eq!(ok("ca", "leaf-good", "r-del-good"), Ok((Good, Delegated)));
    assert_eq!(
        ok("ca", "leaf-good", "r-del-good-bykey"),
        Ok((Good, Delegated))
    );
    // CertID with SHA-256.
    assert_eq!(
        ok("ca", "leaf-good", "r-del-good-sha256"),
        Ok((Good, Delegated))
    );
    assert_eq!(
        ok("ca", "leaf-revoked", "r-del-revoked"),
        Ok((Revoked, Delegated))
    );
    assert_eq!(
        ok("ca", "leaf-unknown", "r-del-unknown"),
        Ok((Unknown, Delegated))
    );
    assert_eq!(
        ok("ca", "leaf-revoked", "r-del-two"),
        Ok((Revoked, Delegated))
    );
    assert_eq!(ok("ca", "leaf-good", "r-del-two"), Ok((Good, Delegated)));
    // RSA-2048 CA and response, sha256WithRSAEncryption.
    assert_eq!(ok("rsaca", "rsaleaf", "r-rsa-good"), Ok((Good, Issuer)));
    assert_eq!(
        ok("other", "other-leaf", "r-other-good"),
        Ok((Good, Issuer))
    );
}

#[test]
fn a_corrupted_signature_or_a_wrong_key_is_refused() {
    let (ca, leaf, resp) = (data("ca"), data("leaf-good"), data("r-ca-good"));
    let view = CertView::read(&ca, &Policy::STRICT).unwrap();
    let e = Expected::new(&leaf, Issuer::from_certificate(&view), NOW);
    let verifier = TlskitVerifier::default();
    assert!(check_response(&resp, &e, &verifier, &TlskitDigests).is_ok());
    // The last octet of the response is inside the signature value.
    let mut bad = resp.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        check_response(&bad, &e, &verifier, &TlskitDigests).unwrap_err(),
        Error::SignatureRejected
    );
    // An octet of the signed data (the responder name's last byte).
    for i in 0..resp.len() {
        let mut m = resp.clone();
        m[i] ^= 0x01;
        let got = check_response(&m, &e, &verifier, &TlskitDigests);
        // Whatever the flip hits, the answer is never "accepted with another meaning".
        if let Ok(v) = got {
            assert_eq!(v.record.status, OcspStatus::Good, "flip at {i}");
        }
    }
    // The other CA's key does not verify this CA's response: the responder is not found (ByName differs).
    let other = data("other");
    let other_view = CertView::read(&other, &Policy::STRICT).unwrap();
    let e = Expected::new(&leaf, Issuer::from_certificate(&other_view), NOW);
    assert!(check_response(&resp, &e, &verifier, &TlskitDigests).is_err());
}

#[test]
fn the_delegation_is_refused_when_the_responder_is_not_authorised() {
    let why = |resp| check("ca", "leaf-good", resp, DEFAULT).unwrap_err();
    assert_eq!(
        why("r-del-badeku"),
        Error::ResponderNotAuthorized(NotAuthorized::NoOcspSigningUsage)
    );
    assert_eq!(
        why("r-del-noeku"),
        Error::ResponderNotAuthorized(NotAuthorized::NoOcspSigningUsage)
    );
    assert_eq!(
        why("r-del-expired"),
        Error::ResponderNotAuthorized(NotAuthorized::Validity)
    );
    assert_eq!(
        why("r-del-othercaresp"),
        Error::ResponderNotAuthorized(NotAuthorized::NotIssuedByIssuer)
    );
    assert_eq!(
        why("r-del-nonocheck"),
        Error::ResponderNotAuthorized(NotAuthorized::RevocationUnchecked)
    );
    assert!(
        check(
            "ca",
            "leaf-good",
            "r-del-nonocheck",
            Opts {
                accept_unchecked: true,
                ..DEFAULT
            }
        )
        .is_ok()
    );
}

#[test]
fn nonces_and_windows_on_real_responses() {
    let n = hex("B85CCA5E2BBB1B5D40B326EF4CA4E8EA");
    let go = |resp, p| {
        check(
            "ca",
            "leaf-good",
            resp,
            Opts {
                nonce: p,
                ..DEFAULT
            },
        )
        .map(|(_, _, m)| m)
    };
    assert_eq!(go("r-del-good", Nonce::Require(&n)), Ok(true));
    assert_eq!(
        go("r-del-good-nononce", Nonce::Require(&n)),
        Err(Error::Nonce(NonceFault::Missing))
    );
    assert_eq!(go("r-del-good-nononce", Nonce::Prefer(&n)), Ok(false));
    let mut wrong = n.clone();
    wrong[15] ^= 1;
    assert_eq!(
        go("r-del-good", Nonce::Require(&wrong)),
        Err(Error::Nonce(NonceFault::Mismatch))
    );
    // After nextUpdate (2026-12-12T06:30:26Z, 1_797_057_026) the answer is stale; at it, not.
    assert!(
        check(
            "ca",
            "leaf-good",
            "r-del-good",
            Opts {
                time: 1_797_057_026 + 1,
                ..DEFAULT
            }
        )
        .is_err()
    );
    assert!(
        check(
            "ca",
            "leaf-good",
            "r-del-good",
            Opts {
                time: 1_797_057_026,
                ..DEFAULT
            }
        )
        .is_ok()
    );
}
