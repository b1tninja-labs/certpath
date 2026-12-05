//! RFC 5280 appendix C.1 and C.2 with real signatures: RSA 1024 with SHA-1, through `tlskit::sigverify`.
//!
//! The strict adapter refuses SHA-1 (`Verdict::Unsupported`, so the path fails with `SignatureUnsupported`, not
//! `SignatureRejected`); with the legacy switch the appendix's own signatures verify, and a corrupted one does not.
//! The core crate's `conformance::rfc5280_appendix_c_minimal_path_validates` runs the same path with a stand-in.

use certpath::{AssumeNotRevoked, CertView, Inputs, Reason, Step, TrustAnchor, validate};
use certpath_tlskit::TlskitVerifier;
use x509kit::Policy;

/// 2005-01-01T00:00:00Z, inside the validity of both certificates (2004-09-15 to 2005-03-15 for C.2).
const T2005: i64 = 1_104_537_600;
const C2_NOT_AFTER: i64 = 1_110_887_301;

fn data(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../tests/data/rfc5280/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn run(
    path: &[&[u8]],
    anchor: &TrustAnchor<'_>,
    time: i64,
    v: TlskitVerifier,
) -> Result<(), (Step, usize, Reason)> {
    validate(path, anchor, &Inputs::new(time), &v, &AssumeNotRevoked)
        .map(|_| ())
        .map_err(|e| (e.step, e.index, e.reason))
}

#[test]
fn appendix_c_path_with_real_rsa_sha1_signatures() {
    let (c1, c2) = (data("c1"), data("c2"));
    let anchor = TrustAnchor::from_certificate(&CertView::read(&c1, &Policy::STRICT).unwrap());
    let strict = TlskitVerifier::default();
    let legacy = TlskitVerifier { allow_legacy: true };

    // The mapping itself: the signature algorithm of both certificates is named only under the legacy switch.
    for der in [&c1, &c2] {
        let oid = CertView::read(der, &Policy::STRICT)
            .unwrap()
            .signature_algorithm()
            .oid;
        assert!(certpath_tlskit::scheme_of(&oid, false).is_none());
        assert!(certpath_tlskit::scheme_of(&oid, true).is_some());
    }

    // Strict: sha1WithRSAEncryption is refused as unsupported, distinctly from a signature that does not verify.
    assert_eq!(
        run(&[&c2], &anchor, T2005, strict),
        Err((Step::Signature, 0, Reason::SignatureUnsupported))
    );
    assert_eq!(
        run(&[&c1], &anchor, T2005, strict),
        Err((Step::Signature, 0, Reason::SignatureUnsupported))
    );

    // Legacy switch on: the minimal path validates, C.1 validates on its own key, and the whole chain too.
    assert_eq!(run(&[&c2], &anchor, T2005, legacy), Ok(()));
    assert_eq!(run(&[&c1], &anchor, T2005, legacy), Ok(()));
    assert_eq!(run(&[&c1, &c2], &anchor, T2005, legacy), Ok(()));
    // Validity still applies after the signature.
    assert_eq!(
        run(&[&c2], &anchor, C2_NOT_AFTER + 1, legacy),
        Err((Step::Validity, 0, Reason::Expired))
    );

    // One flipped bit in the last octet of the signature value of C.2: the signature is rejected.
    let mut bad = c2.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert_eq!(
        run(&[&bad], &anchor, T2005, legacy),
        Err((Step::Signature, 0, Reason::SignatureRejected))
    );
    // One flipped bit in the serial number of C.2 (inside the signed part): rejected as well.
    let mut bad = c2.clone();
    bad[15] ^= 0x01;
    assert_eq!(
        run(&[&bad], &anchor, T2005, legacy),
        Err((Step::Signature, 0, Reason::SignatureRejected))
    );
    // C.2 is not signed by its own key: as its own anchor the issuer name would not match, and the key is not the
    // issuer's, so the signature fails first.
    let wrong = TrustAnchor::from_certificate(&CertView::read(&c2, &Policy::STRICT).unwrap());
    assert_eq!(
        run(&[&c2], &wrong, T2005, legacy),
        Err((Step::Signature, 0, Reason::SignatureRejected))
    );
}
