//! The NIST PKITS 1.0.1 harness: the section 4 cases of `tests/data/pkits_cases.tsv` that need no revocation data,
//! run through `certpath::validate`. Shared by the core crate (accept-everything verifier) and by
//! `extras/certpath-tlskit` (real signatures).
//!
//! The corpus is not in this repository (its terms are unread, and pkix keeps it out of its tree too). Extract
//! `PKITS_data.zip` (3 052 513 octets, sha256 592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665, the
//! pin of `D:/code/pkix/tools/fetch_pkits.py`) to a directory and set `CERTPATH_PKITS_DIR` to it. Without the
//! variable the tests print that they skipped; with `CERTPATH_PKITS_REQUIRED=1` a missing corpus fails them.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use certpath::{AssumeNotRevoked, CertView, Error, Inputs, SignatureVerifier, validate};

/// A time inside every PKITS certificate's validity that the date tests are written around: 2012-06-01T00:00:00Z.
pub const PKITS_TIME: i64 = 1_338_508_800;

/// Cases whose expected result is "invalid" because of a CRL (a revoked EE, or a CRL signed by a key the CA's
/// certificate does not permit): with no revocation data they validate, and the harness asserts exactly that. Found
/// empirically (every other expected-invalid case is refused for a non-CRL reason); the document's reason for each
/// was not read here.
pub const CRL_DRIVEN: [&str; 3] = ["4.5.2", "4.7.4", "4.7.5"];
/// Cases of section 4.5 whose recorded path is not trusted: pkix recorded the self-issued certificate as a member of
/// the path. With an accept-everything verifier 4.5.4 validates, but with real signatures 4.5.4 and 4.5.5 fail at the
/// end-entity certificate (its signature is not the preceding certificate's key), and 4.5.6 to 4.5.8 are refused
/// `NotCa` because the self-issued CRL-signing certificate is no CA. Whether PKITS means these certificates as path
/// members or only as CRL issuers was not read here (PKITS.pdf is not available through the tools), so the five are
/// not run. This is an open question for whoever reads the document.
pub const PATH_UNVERIFIED: [&str; 5] = ["4.5.4", "4.5.5", "4.5.6", "4.5.7", "4.5.8"];
/// Cases whose outcome depends on a signature check.
pub const SIGNATURE_DEPENDENT: [&str; 3] = ["4.1.2", "4.1.3", "4.1.6"];
/// DSA cases: no verifier here has DSA.
pub const DSA: [&str; 3] = ["4.1.4", "4.1.5", "4.1.6"];

pub struct Case {
    pub id: String,
    pub expect_valid: bool,
    pub stems: Vec<String>,
    pub title: String,
}

pub fn corpus() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("CERTPATH_PKITS_DIR") {
        return Some(PathBuf::from(d));
    }
    assert!(
        std::env::var_os("CERTPATH_PKITS_REQUIRED").is_none(),
        "CERTPATH_PKITS_REQUIRED is set but CERTPATH_PKITS_DIR is not"
    );
    eprintln!("skipped: CERTPATH_PKITS_DIR is not set (see tests/support/pkits.rs)");
    None
}

pub fn cases(tsv: &Path) -> Vec<Case> {
    std::fs::read_to_string(tsv)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            Case {
                id: f[0].to_owned(),
                expect_valid: f[1] == "V",
                stems: f[2].split(',').map(str::to_owned).collect(),
                title: f[3].to_owned(),
            }
        })
        .collect()
}

pub fn run_case(dir: &Path, case: &Case, verifier: &dyn SignatureVerifier) -> Result<(), Error> {
    let read = |stem: &str| {
        let p = dir.join("certs").join(format!("{stem}.crt"));
        std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    };
    let root = read("TrustAnchorRootCertificate");
    let certs: Vec<Vec<u8>> = case.stems.iter().map(|s| read(s)).collect();
    let path: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let view = CertView::read(&root, &x509kit::Policy::STRICT).unwrap();
    let anchor = certpath::TrustAnchor::from_certificate(&view);
    validate(
        &path,
        &anchor,
        &Inputs::new(PKITS_TIME),
        verifier,
        &AssumeNotRevoked,
    )
    .map(|_| ())
}

/// Run `selected` cases; returns `(id, expected valid, got)` for each.
pub fn run_all(
    dir: &Path,
    tsv: &Path,
    verifier: &dyn SignatureVerifier,
    skip: impl Fn(&str) -> bool,
) -> Vec<(Case, Result<(), Error>)> {
    cases(tsv)
        .into_iter()
        .filter(|c| !skip(&c.id))
        .map(|c| {
            let r = run_case(dir, &c, verifier);
            (c, r)
        })
        .collect()
}
