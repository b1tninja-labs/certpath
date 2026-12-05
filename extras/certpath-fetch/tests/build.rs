//! `fetch_and_build_and_check` end to end (`certpath_fetch::build`): a leaf alone is completed from its `caIssuers`
//! location, the path is built by `certpath::path_build` and validated with the revocation information of that path
//! fetched too; a fetched certificate is never an anchor; a decoy at a location is a dead end, not a trust decision.
//! Who signed whom is decided by a table (the certificates carry dummy signatures); the CRL cases use a verifier that
//! accepts every signature, because they are about what is fetched and used.
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty,
    clippy::large_types_passed_by_value
)]
mod support;

#[path = "../../../tests/common/mod.rs"]
mod common;
#[path = "../../../tests/support/crl_builder.rs"]
mod crl_builder;

use certpath::path_build::{Limits, NoPath};
use certpath::{CertView, Inputs, MissingInfo, Reason, SignatureVerifier, Step, TrustAnchor};
use certpath_fetch::build::{BuildChecked, BuildFailure, BuildOptions, fetch_and_build_and_check};
use certpath_fetch::check::Sources;
use certpath_fetch::crl::CrlCache;
use certpath_tlskit::TlskitDigests;
use common::{AcceptAll, Builder, T2027, Table, ext, oid, seq, tlv};
use crl_builder::{CrlBuilder, Dp, Entry, crl_dp_ext};
use support::Routed;
use x509kit::Policy;

const CA_ISSUERS: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 2];

fn aia(uris: &[&str]) -> Vec<u8> {
    let descs: Vec<Vec<u8>> = uris
        .iter()
        .map(|u| seq(&[&oid(CA_ISSUERS), &tlv(0x86, u.as_bytes())]))
        .collect();
    let refs: Vec<&[u8]> = descs.iter().map(Vec::as_slice).collect();
    ext(&[1, 3, 6, 1, 5, 5, 7, 1, 1], false, &seq(&refs))
}

/// A CA certificate; `aia_uris` and `crl` are the pointers it carries.
fn ca(issuer: &str, subject: &str, key: u8, aia_uris: &[&str], crl: Option<&str>) -> Vec<u8> {
    // keyCertSign and cRLSign: the CRL issuer's key usage (RFC 10007 4).
    let mut b = Builder::new(issuer, subject, key)
        .with(ext(
            common::ID_BASIC_CONSTRAINTS,
            true,
            &common::basic_constraints(true, None),
        ))
        .with(ext(common::ID_KEY_USAGE, true, &common::key_usage(&[5, 6])));
    if !aia_uris.is_empty() {
        b = b.with(aia(aia_uris));
    }
    if let Some(u) = crl {
        b = b.with(crl_dp_ext(&[Dp::uri(u)]));
    }
    b.build()
}

fn leaf(issuer: &str, subject: &str, key: u8, aia_uris: &[&str], crl: Option<&str>) -> Vec<u8> {
    let mut b = Builder::new(issuer, subject, key);
    if !aia_uris.is_empty() {
        b = b.with(aia(aia_uris));
    }
    if let Some(u) = crl {
        b = b.with(crl_dp_ext(&[Dp::uri(u)]));
    }
    b.build()
}

fn table(pairs: &[(&[u8], &[u8])]) -> Table {
    let mut t = Table::default();
    for (c, s) in pairs {
        t.add(c, s);
    }
    t
}

fn view(der: &[u8]) -> CertView<'_> {
    CertView::read(der, &Policy::STRICT).unwrap()
}

/// Soft failure, no CRL or OCSP asked for: these tests are about the path.
fn path_only() -> BuildOptions<'static> {
    let mut o = BuildOptions::default();
    o.fetch.sources = Sources::CrlOnly;
    o.fetch.missing = MissingInfo::SoftFail;
    o
}

fn run(
    s: &Routed,
    target: &[u8],
    pool: &[&[u8]],
    anchors: &[TrustAnchor<'_>],
    verifier: &dyn SignatureVerifier,
    options: &BuildOptions<'_>,
) -> BuildChecked {
    fetch_and_build_and_check(
        &s.client(),
        &mut CrlCache::default(),
        target,
        pool,
        anchors,
        &Inputs::new(T2027),
        verifier,
        &TlskitDigests,
        options,
    )
}

fn requested(s: &Routed) -> Vec<String> {
    s.server
        .requests()
        .iter()
        .map(|r| r.target.clone())
        .collect()
}

#[test]
fn a_leaf_alone_is_completed_from_its_ca_issuers_location_and_validates() {
    let s = Routed::start();
    let root = ca("Root", "Root", 1, &[], None);
    let int = ca("Root", "Int", 2, &[], None);
    let lf = leaf("Int", "Leaf", 3, &[&s.url("/int.cer")], None);
    s.serve("/int.cer", "application/pkix-cert", &int);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let tab = table(&[(&int, &root), (&lf, &int)]);
    let got = run(&s, &lf, &[], &anchors, &tab, &path_only());
    assert_eq!(got.result, Ok(()));
    assert_eq!(got.path, vec![int.clone(), lf.clone()]);
    assert_eq!(got.anchor, Some(0));
    assert_eq!(got.issuers.fetched, vec![int.clone()]);
    assert_eq!(got.attempts, 1);
    assert!(!got.exhausted);
    assert_eq!(requested(&s), ["/int.cer"]);

    // Without fetching issuers the same call has nothing to build with: the reason is the search's.
    let s2 = Routed::start();
    let lf2 = leaf("Int", "Leaf", 3, &[&s2.url("/int.cer")], None);
    s2.serve("/int.cer", "application/pkix-cert", &int);
    let mut opts = path_only();
    opts.fetch_issuers = false;
    let got = run(&s2, &lf2, &[], &anchors, &tab, &opts);
    assert_eq!(
        got.result,
        Err(BuildFailure::NoPath(NoPath::NoIssuer {
            position: 0,
            self_signed: false
        }))
    );
    assert!(got.path.is_empty());
    assert!(requested(&s2).is_empty());
    // The caller's own pool does the same job without a request.
    let tab2 = table(&[(&int, &root), (&lf2, &int)]);
    let got = run(&s2, &lf2, &[&int], &anchors, &tab2, &opts);
    assert_eq!(got.result, Ok(()));
}

#[test]
fn a_fetched_certificate_is_never_a_trust_anchor() {
    let s = Routed::start();
    // The attacker's root has the anchor's name and its own key; the leaf's location serves the chain to it.
    let evil_root = ca("Root", "Root", 66, &[], None);
    let int = ca("Root", "Int", 2, &[&s.url("/root.cer")], None);
    let lf = leaf("Int", "Leaf", 3, &[&s.url("/int.cer")], None);
    s.serve("/int.cer", "application/pkix-cert", &int);
    s.serve("/root.cer", "application/pkix-cert", &evil_root);
    // No anchor at all that names Root: the path ends at the fetched root and does not count.
    let other = ca("Other", "Other", 5, &[], None);
    let ov = view(&other);
    let anchors = [TrustAnchor::from_certificate(&ov)];
    // Everyone's signature is good as far as the table goes: the verdict is not about signatures.
    let tab = table(&[(&int, &evil_root), (&lf, &int), (&evil_root, &evil_root)]);
    let got = run(&s, &lf, &[], &anchors, &tab, &path_only());
    assert_eq!(
        got.result,
        Err(BuildFailure::NoPath(NoPath::NoIssuer {
            position: 2,
            self_signed: true
        }))
    );
    assert_eq!(got.issuers.fetched.len(), 2);
    // The real anchor has the same name and another key: the fetched certificate's key is never taken for it.
    let real_root = ca("Root", "Root", 1, &[], None);
    let rv = view(&real_root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let got = run(&s, &lf, &[], &anchors, &tab, &path_only());
    let Err(BuildFailure::Invalid(e)) = got.result else {
        panic!("a path validated: {:?}", got.result);
    };
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Signature, 0, Reason::SignatureRejected)
    );
}

#[test]
fn a_decoy_at_a_location_is_a_dead_end_and_the_next_issuer_is_tried() {
    let s = Routed::start();
    let root = ca("Root", "Root", 1, &[], None);
    let int = ca("Root", "Int", 2, &[], None);
    // The caller's pool holds an Int whose own issuer is unknown and whose location serves a certificate that is
    // itself a dead end; the right Int is behind it in the pool.
    let dead_end_int = ca("Missing", "Int", 7, &[&s.url("/missing.cer")], None);
    let missing = ca("Nowhere", "Missing", 8, &[], None);
    s.serve("/missing.cer", "application/pkix-cert", &missing);
    let lf = leaf("Int", "Leaf", 3, &[], None);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let tab = table(&[(&int, &root), (&lf, &int)]);
    let got = run(
        &s,
        &lf,
        &[&dead_end_int, &int],
        &anchors,
        &tab,
        &path_only(),
    );
    assert_eq!(got.result, Ok(()));
    assert_eq!(got.path, vec![int.clone(), lf.clone()]);
    assert_eq!(got.issuers.fetched, vec![missing]);
    // The dead end was walked (the Missing certificate is in the pool) and backed out of.
    assert_eq!(got.attempts, 1);
}

#[test]
fn the_wrong_certificate_at_the_location_validates_nothing() {
    let s = Routed::start();
    let root = ca("Root", "Root", 1, &[], None);
    let int = ca("Root", "Int", 2, &[], None);
    let decoy = ca("Root", "Int", 9, &[], None);
    let lf = leaf("Int", "Leaf", 3, &[&s.url("/int.cer")], None);
    s.serve("/int.cer", "application/pkix-cert", &decoy);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let tab = table(&[(&int, &root), (&lf, &int)]);
    let got = run(&s, &lf, &[], &anchors, &tab, &path_only());
    let Err(BuildFailure::Invalid(e)) = got.result else {
        panic!("a path validated: {:?}", got.result);
    };
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Signature, 0, Reason::SignatureRejected)
    );
    // The deepest failure's path is reported.
    assert_eq!(got.path, vec![decoy, lf]);
}

#[test]
fn the_search_budget_of_the_options_reaches_the_search() {
    let s = Routed::start();
    let root = ca("Root", "Root", 1, &[], None);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let lf = leaf("Int", "Leaf", 3, &[], None);
    // Three certificates for Int, none of which signed the leaf: three candidates, each failing.
    let ints: Vec<Vec<u8>> = (0..3u8)
        .map(|k| ca("Root", "Int", 10 + k, &[], None))
        .collect();
    let refs: Vec<&[u8]> = ints.iter().map(Vec::as_slice).collect();
    let mut tab = Table::default();
    for i in &ints {
        tab.add(i, &root);
    }
    let mut opts = path_only();
    opts.limits = Limits {
        max_attempts: 2,
        ..Limits::DEFAULT
    };
    let got = run(&s, &lf, &refs, &anchors, &tab, &opts);
    assert_eq!(got.attempts, 2);
    assert!(got.exhausted, "the budget ran out and the result says so");
    assert!(matches!(got.result, Err(BuildFailure::Invalid(_))));
    opts.limits = Limits::DEFAULT;
    let got = run(&s, &lf, &refs, &anchors, &tab, &opts);
    assert_eq!(got.attempts, 3);
    assert!(!got.exhausted);
}

#[test]
fn an_unreadable_target_is_an_error_and_nothing_is_fetched() {
    let s = Routed::start();
    let root = ca("Root", "Root", 1, &[], None);
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let got = run(
        &s,
        b"not a certificate",
        &[],
        &anchors,
        &AcceptAll,
        &path_only(),
    );
    let Err(BuildFailure::Invalid(e)) = got.result else {
        panic!("{:?}", got.result);
    };
    assert_eq!((e.step, e.reason), (Step::Reading, Reason::Unreadable));
    assert!(requested(&s).is_empty());
}

// ---------------------------------------------------------------------------------------------------------------
// With revocation: the CRLs of the path that was built are fetched, and the first path that validates wins.
// ---------------------------------------------------------------------------------------------------------------

struct World {
    s: Routed,
    root: Vec<u8>,
    int: Vec<u8>,
    lf: Vec<u8>,
}

fn world() -> World {
    let s = Routed::start();
    let root = ca("Root", "Root", 1, &[], None);
    let int = ca("Root", "Int", 2, &[], Some(&s.url("/root.crl")));
    let lf = leaf(
        "Int",
        "Leaf",
        3,
        &[&s.url("/int.cer")],
        Some(&s.url("/int.crl")),
    );
    s.serve("/int.cer", "application/pkix-cert", &int);
    s.serve(
        "/root.crl",
        "application/pkix-crl",
        &CrlBuilder::new(&common::cn("Root")).build(),
    );
    World { s, root, int, lf }
}

fn run_world(w: &World, mutate: impl FnOnce(&mut BuildOptions<'_>)) -> BuildChecked {
    let rv = view(&w.root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let mut opts = BuildOptions::default();
    opts.fetch.sources = Sources::CrlOnly;
    mutate(&mut opts);
    run(&w.s, &w.lf, &[], &anchors, &AcceptAll, &opts)
}

#[test]
fn the_issuer_of_an_indirect_crl_is_looked_up_among_the_certificates_known() {
    // The leaf names the signer (a certificate of the caller's pool) as the cRLIssuer of its distribution point, and
    // the intermediate comes from the caIssuers location: the pool, fetched certificates included, is where the CRL
    // issuer is looked for when `crl_issuers` is empty.
    let s = Routed::start();
    let root = ca("Root", "Root", 1, &[], None);
    let int = ca("Root", "Int", 2, &[], Some(&s.url("/root.crl")));
    let signer = ca("Root", "Signer", 5, &[], Some(&s.url("/root.crl")));
    let dp = Dp {
        name: Some(crl_builder::full_name(&[crl_builder::uri_name(
            &s.url("/signer.crl"),
        )])),
        reasons: None,
        crl_issuer: Some(vec![crl_builder::dir_name(&common::cn("Signer"))]),
    };
    let mut b = Builder::new("Int", "Leaf", 3)
        .with(aia(&[&s.url("/int.cer")]))
        .with(crl_dp_ext(&[dp]));
    b.serial = 7;
    let lf = b.build();
    s.serve("/int.cer", "application/pkix-cert", &int);
    s.serve(
        "/root.crl",
        "application/pkix-crl",
        &CrlBuilder::new(&common::cn("Root")).build(),
    );
    let indirect = crl_builder::Idp {
        indirect: true,
        ..crl_builder::Idp::default()
    };
    let signer_crl = |serial: u64| {
        CrlBuilder::new(&common::cn("Signer"))
            .idp(&indirect)
            .entry(Entry::new(serial).reason(1).issuer(&common::cn("Int")))
            .build()
    };
    let rv = view(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let mut opts = BuildOptions::default();
    opts.fetch.sources = Sources::CrlOnly;
    s.serve("/signer.crl", "application/pkix-crl", &signer_crl(99));
    let got = run(&s, &lf, &[&signer], &anchors, &AcceptAll, &opts);
    assert_eq!(got.result, Ok(()));
    assert_eq!(got.revocation.issuer_paths.len(), 1);
    s.serve("/signer.crl", "application/pkix-crl", &signer_crl(7));
    let got = run(&s, &lf, &[&signer], &anchors, &AcceptAll, &opts);
    let Err(BuildFailure::Invalid(e)) = got.result else {
        panic!("{:?}", got.result);
    };
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Revocation, 1, Reason::Revoked)
    );
    // Without the signer anywhere, the indirect CRL cannot be used and the path fails hard.
    let got = run(&s, &lf, &[], &anchors, &AcceptAll, &opts);
    let Err(BuildFailure::Invalid(e)) = got.result else {
        panic!("{:?}", got.result);
    };
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Revocation, 1, Reason::RevocationUnknown)
    );
}

#[test]
fn the_revocation_information_of_the_built_path_is_fetched_and_decides() {
    let w = world();
    w.s.serve(
        "/int.crl",
        "application/pkix-crl",
        &CrlBuilder::new(&common::cn("Int")).build(),
    );
    let got = run_world(&w, |_| {});
    assert_eq!(got.result, Ok(()));
    assert_eq!(got.path, vec![w.int.clone(), w.lf.clone()]);
    assert_eq!(got.revocation.crls.len(), 2);
    let mut seen = requested(&w.s);
    seen.sort();
    assert_eq!(seen, ["/int.cer", "/int.crl", "/root.crl"]);

    // The leaf is listed on its issuer's CRL: the path is invalid and says where.
    let w = world();
    w.s.serve(
        "/int.crl",
        "application/pkix-crl",
        &CrlBuilder::new(&common::cn("Int"))
            .entry(Entry::new(1).reason(1))
            .build(),
    );
    let got = run_world(&w, |_| {});
    let Err(BuildFailure::Invalid(e)) = got.result else {
        panic!("{:?}", got.result);
    };
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Revocation, 1, Reason::Revoked)
    );

    // No CRL for the leaf at all: hard failure by default, soft only on request, and never for a revocation.
    let w = world();
    let got = run_world(&w, |_| {});
    let Err(BuildFailure::Invalid(e)) = got.result else {
        panic!("{:?}", got.result);
    };
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Revocation, 1, Reason::RevocationUnknown)
    );
    let got = run_world(&w, |o| o.fetch.missing = MissingInfo::SoftFail);
    assert_eq!(got.result, Ok(()));
}
