//! Conformance corpora. PKITS needs its extracted corpus (see `tests/support/pkits.rs`).
#[path = "support/limbo.rs"]
mod limbo;
#[path = "support/pkits.rs"]
mod pkits;

use pkits::{CRL_DRIVEN, DSA, PATH_UNVERIFIED, SIGNATURE_DEPENDENT};

/// A verifier that accepts every signature: with it the PKITS cases that do not depend on a signature check run
/// without any cryptography in the core crate; `extras/certpath-tlskit` runs the rest with real signatures.
struct AcceptAll;

impl certpath::SignatureVerifier for AcceptAll {
    fn verify(&self, _: &certpath::SignatureRequest<'_>) -> certpath::Verdict {
        certpath::Verdict::Accepted
    }
}

#[test]
fn pkits_non_revocation_cases() {
    let Some(dir) = pkits::corpus() else { return };
    let tsv = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/pkits_cases.tsv");
    let skip = |id: &str| {
        SIGNATURE_DEPENDENT.contains(&id) || DSA.contains(&id) || PATH_UNVERIFIED.contains(&id)
    };
    let results = pkits::run_all(&dir, std::path::Path::new(tsv), &AcceptAll, skip);
    let mut wrong = Vec::new();
    for (case, got) in &results {
        let crl_driven = CRL_DRIVEN.contains(&case.id.as_str());
        let expect_ok = case.expect_valid || crl_driven;
        if got.is_ok() != expect_ok {
            wrong.push(format!(
                "{} {}: expected {} got {:?}",
                case.id, case.title, expect_ok, got
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} PKITS cases differ:\n{}",
        wrong.len(),
        results.len(),
        wrong.join("\n")
    );
    assert_eq!(results.len(), EXPECTED_CASES);
}

const EXPECTED_CASES: usize = 47;

/// RFC 5280 appendix C.1 and C.2 as DER (`tests/data/rfc5280`, converted once from the annotated dumps, see
/// `docs/notes/conformance.md`).
fn appendix_c(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/data/rfc5280/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

// Seconds since the epoch of the validity instants the appendix states (UTCTime, GMT).
const C1_NOT_BEFORE: i64 = 1_083_335_134; // 2004-04-30 14:25:34
const C1_NOT_AFTER: i64 = 1_114_871_134; // 2005-04-30 14:25:34
const C2_NOT_BEFORE: i64 = 1_095_248_901; // 2004-09-15 11:48:21
const C2_NOT_AFTER: i64 = 1_110_887_301; // 2005-03-15 11:48:21
/// 2005-01-01T00:00:00Z, inside both validities.
const T2005: i64 = 1_104_537_600;

/// Decides by the recorded triple: accepts exactly the signature of C.2 over its `tbsCertificate` under the key of
/// C.1, standing in for the RSA check (which `extras/certpath-tlskit/tests/appendix_c.rs` runs for real).
#[derive(Clone)]
struct Pinned {
    signed: Vec<u8>,
    signature: Vec<u8>,
    key_spki: Vec<u8>,
}

impl certpath::SignatureVerifier for Pinned {
    fn verify(&self, r: &certpath::SignatureRequest<'_>) -> certpath::Verdict {
        if r.signed == self.signed
            && r.signature == self.signature
            && r.key.spki.encoding == self.key_spki
        {
            certpath::Verdict::Accepted
        } else {
            certpath::Verdict::Rejected
        }
    }
}

/// Records what it is asked and accepts.
#[derive(Default)]
struct Spy(std::cell::RefCell<Vec<[Vec<u8>; 4]>>);

impl certpath::SignatureVerifier for Spy {
    fn verify(&self, r: &certpath::SignatureRequest<'_>) -> certpath::Verdict {
        self.0.borrow_mut().push([
            r.signature_algorithm.encoding.to_vec(),
            r.signed.to_vec(),
            r.signature.to_vec(),
            r.key.spki.encoding.to_vec(),
        ]);
        certpath::Verdict::Accepted
    }
}

struct Fixed(certpath::Verdict);

impl certpath::SignatureVerifier for Fixed {
    fn verify(&self, _: &certpath::SignatureRequest<'_>) -> certpath::Verdict {
        self.0
    }
}

fn run<'a>(
    path: &[&'a [u8]],
    anchor: &certpath::TrustAnchor<'a>,
    t: i64,
    v: &dyn certpath::SignatureVerifier,
) -> Result<certpath::Output<'a>, certpath::Error> {
    certpath::validate(
        path,
        anchor,
        &certpath::Inputs::new(t),
        v,
        &certpath::AssumeNotRevoked,
    )
}

#[test]
fn rfc5280_appendix_c_minimal_path_validates() {
    use certpath::{CertView, Reason, Step, TrustAnchor};
    use certpath::{SignatureVerifier, Verdict};
    let (c1, c2) = (appendix_c("c1"), appendix_c("c2"));
    // The lengths the appendix states.
    assert_eq!((c1.len(), c2.len()), (578, 629));
    let policy = x509kit::Policy::STRICT;
    let v1 = CertView::read(&c1, &policy).expect("C.1 reads");
    let v2 = CertView::read(&c2, &policy).expect("C.2 reads");
    let anchor = TrustAnchor::from_certificate(&v1);
    let got = |r: Result<certpath::Output<'_>, certpath::Error>| {
        let e = r.unwrap_err();
        (e.step, e.index, e.reason)
    };
    let pinned = Pinned {
        signed: v2.tbs_der().to_vec(),
        signature: v2.signature().unwrap().to_vec(),
        key_spki: v1.spki().encoding.to_vec(),
    };
    // The minimal path: C.1 is the anchor, C.2 the target. Accept-all, then the pinned stand-in for RSA.
    for verifier in [&AcceptAll as &dyn SignatureVerifier, &pinned] {
        let out = run(&[&c2], &anchor, T2005, verifier).expect("the minimal path validates");
        assert_eq!(out.path_len, 1);
        assert_eq!(out.working_key.spki.encoding, v2.spki().encoding);
    }
    // What the verifier is handed: the sha1WithRSAEncryption identifier, the tbsCertificate octets of C.2, its 128
    // octet signature value and the key of C.1.
    let spy = Spy::default();
    run(&[&c2], &anchor, T2005, &spy).unwrap();
    let seen = spy.0.into_inner();
    assert_eq!(seen.len(), 1);
    let sha1_rsa = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00,
    ];
    assert_eq!(seen[0][0], sha1_rsa);
    assert_eq!(seen[0][1], v2.tbs_der());
    assert_eq!(seen[0][2].len(), 128);
    assert_eq!(seen[0][3], v1.spki().encoding);
    // The pinned verifier is not a rubber stamp: another signature, another key, or other signed octets fail at
    // the signature step of the target.
    let mut bad = pinned.clone();
    bad.signature[5] ^= 1;
    assert_eq!(
        got(run(&[&c2], &anchor, T2005, &bad)),
        (Step::Signature, 0, Reason::SignatureRejected)
    );
    let mut bad = pinned.clone();
    bad.key_spki[40] ^= 1;
    assert_eq!(
        got(run(&[&c2], &anchor, T2005, &bad)).2,
        Reason::SignatureRejected
    );
    // Validity (6.1.3 (a)(2)), to the second: C.2 is valid from 2004-09-15 11:48:21 to 2005-03-15 11:48:21 GMT.
    assert!(run(&[&c2], &anchor, C2_NOT_BEFORE, &AcceptAll).is_ok());
    assert!(run(&[&c2], &anchor, C2_NOT_AFTER, &AcceptAll).is_ok());
    assert_eq!(
        got(run(&[&c2], &anchor, C2_NOT_BEFORE - 1, &AcceptAll)),
        (Step::Validity, 0, Reason::NotYetValid)
    );
    assert_eq!(
        got(run(&[&c2], &anchor, C2_NOT_AFTER + 1, &AcceptAll)),
        (Step::Validity, 0, Reason::Expired)
    );
    // Between C.1's notBefore and C.2's the target is not yet valid; after C.2 and before C.1 has expired, C.2 is
    // the certificate that fails.
    assert_eq!(
        got(run(&[&c2], &anchor, C1_NOT_BEFORE + 86_400, &AcceptAll)).2,
        Reason::NotYetValid
    );
    assert_eq!(
        got(run(&[&c2], &anchor, C1_NOT_AFTER - 86_400, &AcceptAll)),
        (Step::Validity, 0, Reason::Expired)
    );
    // C.1 alone, anchored on itself: a self-signed target, valid from 2004-04-30 14:25:34 to 2005-04-30 14:25:34.
    assert!(run(&[&c1], &anchor, C1_NOT_BEFORE, &AcceptAll).is_ok());
    assert!(run(&[&c1], &anchor, C1_NOT_AFTER, &AcceptAll).is_ok());
    assert_eq!(
        got(run(&[&c1], &anchor, C1_NOT_BEFORE - 1, &AcceptAll)).2,
        Reason::NotYetValid
    );
    assert_eq!(
        got(run(&[&c1], &anchor, C1_NOT_AFTER + 1, &AcceptAll)).2,
        Reason::Expired
    );
    // The self-signed certificate as a self-issued intermediate under its own key (a CA by its basic constraints,
    // keyCertSign in its key usage), then C.2 below it.
    assert!(run(&[&c1, &c2], &anchor, T2005, &AcceptAll).is_ok());
    // C.2 is an end entity: no basicConstraints, so it cannot head a longer path (6.1.4 (k)).
    assert_eq!(
        got(run(&[&c2, &c1], &anchor, T2005, &AcceptAll)),
        (Step::BasicConstraints, 0, Reason::NotCa)
    );
    // The anchor decides the issuer name: with C.2 as the anchor, the issuer of C.2 is not the working issuer.
    let wrong = TrustAnchor::from_certificate(&v2);
    assert_eq!(
        got(run(&[&c2], &wrong, T2005, &AcceptAll)),
        (Step::IssuerName, 0, Reason::IssuerMismatch)
    );
    // The same certificate twice is refused before anything is read.
    assert_eq!(
        got(run(&[&c2, &c2], &anchor, T2005, &AcceptAll)).2,
        Reason::DuplicateCertificate
    );
    // Verifier outcomes map to distinct errors.
    assert_eq!(
        got(run(&[&c2], &anchor, T2005, &Fixed(Verdict::Unsupported))),
        (Step::Signature, 0, Reason::SignatureUnsupported)
    );
    assert_eq!(
        got(run(&[&c2], &anchor, T2005, &Fixed(Verdict::Rejected))),
        (Step::Signature, 0, Reason::SignatureRejected)
    );
}

/// Revocation cases of sections 4.4, 4.14 and 4.15 (66 of them) through `CrlChecker`, with an accept-everything
/// verifier; `extras/certpath-tlskit` runs the same 66 with real signatures.
#[test]
fn pkits_revocation_cases_via_caller_status() {
    let Some(dir) = pkits::corpus() else { return };
    let tsv = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/pkits_crl_cases.tsv"
    );
    let cases = pkits::crl_cases(std::path::Path::new(tsv));
    assert_eq!(cases.len(), 66);
    let mut wrong = Vec::new();
    for case in &cases {
        let got = pkits::run_crl_case(&dir, case, &AcceptAll);
        eprintln!("{} {} -> {:?}", case.id, case.title, got);
        if got.is_ok() != case.expect_valid {
            wrong.push(format!(
                "{} {}: expected valid={} got {:?}",
                case.id, case.title, case.expect_valid, got
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} PKITS revocation cases differ:
{}",
        wrong.len(),
        wrong.join(
            "
"
        )
    );
}

/// The testcases of `tests/data/limbo_cases.tsv` (an extract of x509-limbo, `docs/notes/conformance.md`) through
/// `validate` with an accept-everything verifier. Every answer that differs from limbo's expectation is recorded in
/// `tests/data/limbo_divergences.tsv` with its class, and the recorded set is exact: a new divergence, a repaired one
/// or a changed answer fails the test. `extras/certpath-tlskit` runs the same cases with real signatures.
#[test]
fn limbo_cases_in_scope() {
    let corpus = limbo::load(&limbo::data_dir());
    if !limbo::external() {
        assert_eq!(corpus.cases.len(), 677);
    }
    let results = limbo::run_all(&corpus, &AcceptAll);
    match limbo::check_record(&corpus, &results, 2) {
        Ok(n) => eprintln!("{n} recorded divergences, all seen"),
        Err(wrong) => panic!(
            "{} limbo cases differ from the record:\n{}",
            wrong.len(),
            wrong.join("\n")
        ),
    }
    // The path checks do the work, not the name check: of the cases limbo expects to fail, certpath itself refuses
    // most of them at a step of RFC 5280 6.1.
    let (mut failing, mut by_path, mut by_name, mut no_path) = (0, 0, 0, 0);
    for (i, got) in &results {
        if corpus.cases[*i].expect_ok {
            continue;
        }
        failing += 1;
        match got {
            limbo::Outcome::Rejected(r) if r.starts_with("Hostname") => by_name += 1,
            limbo::Outcome::Rejected(r) if r == "NoPath" => no_path += 1,
            limbo::Outcome::Rejected(_) => by_path += 1,
            limbo::Outcome::Accepted => {}
        }
    }
    eprintln!(
        "{} cases, {failing} expected to fail: {by_path} refused by a path step, {no_path} no path built, {by_name} by `hostname::verify` alone",
        corpus.cases.len()
    );
    assert!(by_path > 250, "{by_path}");
}

/// The x509-limbo testcases that check a host name (`tests/data/limbo_hostname_cases.tsv`, 25 `webpki::san` and
/// `webpki::cn` testcases with an expected DNS or IP peer name) run through `validate` and `hostname::verify`, and the
/// peer name of every testcase of both extracts that carries one is checked with `hostname::verify` too (the harness
/// has no name check of its own). Every answer that differs from limbo's expectation is a row of
/// `tests/data/limbo_divergences.tsv` with its class, and the recorded set is exact.
#[test]
fn limbo_hostname_cases_in_scope() {
    let dir = limbo::data_dir();
    let corpus = limbo::load_hostname(&dir);
    if !limbo::external() {
        assert_eq!(corpus.cases.len(), 25);
    }
    let results = limbo::run_all(&corpus, &AcceptAll);
    match limbo::check_record(&corpus, &results, 2) {
        Ok(n) => eprintln!("{n} recorded hostname divergences, all seen"),
        Err(wrong) => panic!(
            "{} limbo hostname cases differ from the record:\n{}",
            wrong.len(),
            wrong.join("\n")
        ),
    }

    // The name check alone, over the peer of every testcase with an expected peer name in both extracts: a case that
    // limbo expects to succeed must match its name (RFC 9525 6.3, 6.4), whatever the path says.
    let policy = x509kit::Policy::STRICT;
    let (mut named, mut matched, mut refused_by_name) = (0, 0, 0);
    for c in corpus
        .cases
        .iter()
        .chain(limbo::load(&dir).cases.iter())
        .filter(|c| c.peer_name != "-")
    {
        let der = corpus.certs[&c.peer].as_slice();
        let Ok(peer) = certpath::CertView::read(der, &policy) else {
            // An unreadable peer certificate (no path is built for it) cannot be a limbo success.
            assert!(!c.expect_ok, "{}", c.id);
            continue;
        };
        let verdict = limbo::name_check(&peer, &c.peer_name);
        named += 1;
        matched += usize::from(verdict.is_ok());
        if c.expect_ok {
            assert_eq!(verdict, Ok(()), "{}: limbo expects success", c.id);
        } else if verdict.is_err() {
            refused_by_name += 1;
        }
    }
    eprintln!(
        "{named} cases with a peer name: {matched} match, {refused_by_name} refused by the name alone"
    );
    assert!(named > 600 && refused_by_name > 100);
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: second reader review of section 6 1"]
fn second_reader_review_of_section_6_1() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}
