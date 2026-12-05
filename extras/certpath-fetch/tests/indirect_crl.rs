//! Indirect CRLs through `fetch_and_check` (RFC 5280 5.2.5, 6.3.3 (b) and (f)): a distribution point that names a
//! `cRLIssuer`, or a CRL that asserts `indirectCRL`, is fetched from the point, classified, and handed to the checker
//! as a delegated CRL with a path from the anchor to the CRL issuer (built by `certpath::path_build` from
//! `FetchOptions::crl_issuers`), the revocation information of that path fetched as well; an indirect CRL whose issuer
//! cannot be found is withheld. Before this, every CRL went in as the CA's own and an indirect one was refused.
//!
//! Provenance: these CRLs are built with the repository's test writer (`tests/support/crl_builder.rs`), and labelled so:
//! OpenSSL's `ca -gencrl` can set `indirectCRL` through `crl_extensions` but cannot write the `certificateIssuer` entry
//! extension that attributes an entry to another CA's certificate, which is the case that matters
//! (`docs/notes/fetch.md`). Signatures are dummies accepted by `AcceptAll`: the tests are about what is fetched,
//! classified and handed over, and the core checks what it is handed (`tests/crl.rs` has the delegated CRL cases).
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

use certpath::{CertView, Inputs, MissingInfo, Reason, Step, TrustAnchor};
use certpath_fetch::check::{Event, FetchOptions, Fetched, Sources, fetch_and_check};
use certpath_fetch::crl::CrlCache;
use certpath_tlskit::TlskitDigests;
use common::{AcceptAll, Builder, T2027, basic_constraints, cn, ext, key_usage};
use crl_builder::{CrlBuilder, Dp, Entry, Idp, crl_dp_ext, dir_name, full_name, uri_name};
use support::Routed;
use x509kit::Policy;

const LEAF_SERIAL: u8 = 7;
const SIGNER_SERIAL: u8 = 5;

fn ca(issuer: &str, subject: &str, key: u8, serial: u8, usage: &[u8], crl: &str) -> Vec<u8> {
    let mut b = Builder::new(issuer, subject, key)
        .with(ext(
            common::ID_BASIC_CONSTRAINTS,
            true,
            &basic_constraints(true, None),
        ))
        .with(ext(common::ID_KEY_USAGE, true, &key_usage(usage)))
        .with(crl_dp_ext(&[Dp::uri(crl)]));
    b.serial = serial;
    b.build()
}

struct World {
    s: Routed,
    root: Vec<u8>,
    int: Vec<u8>,
    signer: Vec<u8>,
    leaf: Vec<u8>,
}

/// Root (the anchor) issues Int and Signer; Int issues the leaf, whose distribution point names `/signer.crl` and
/// Signer as its `cRLIssuer`. Int and Signer name `/root.crl`.
fn world_with(dp: impl FnOnce(&Routed) -> Dp, signer_usage: &[u8], signer_issuer: &str) -> World {
    let s = Routed::start();
    let root = Builder::new("Root", "Root", 1).ca(None).build();
    let int = ca("Root", "Int", 2, 2, &[5, 6], &s.url("/root.crl"));
    let signer = ca(
        signer_issuer,
        "Signer",
        3,
        SIGNER_SERIAL,
        signer_usage,
        &s.url("/root.crl"),
    );
    let mut b = Builder::new("Int", "Leaf", 4).with(crl_dp_ext(&[dp(&s)]));
    b.serial = LEAF_SERIAL;
    let leaf = b.build();
    s.serve(
        "/root.crl",
        "application/pkix-crl",
        &CrlBuilder::new(&cn("Root")).build(),
    );
    World {
        s,
        root,
        int,
        signer,
        leaf,
    }
}

fn signer_dp(s: &Routed) -> Dp {
    Dp {
        name: Some(full_name(&[uri_name(&s.url("/signer.crl"))])),
        reasons: None,
        crl_issuer: Some(vec![dir_name(&cn("Signer"))]),
    }
}

fn world() -> World {
    world_with(signer_dp, &[5, 6], "Root")
}

fn indirect() -> Idp {
    Idp {
        indirect: true,
        ..Idp::default()
    }
}

/// The signer's indirect CRL listing `serial` as an entry of the certificate issuer Int.
fn signer_crl(serial: u64) -> Vec<u8> {
    CrlBuilder::new(&cn("Signer"))
        .idp(&indirect())
        .entry(Entry::new(serial).reason(1).issuer(&cn("Int")))
        .build()
}

struct Run {
    outcome: Result<(), (Step, usize, Reason)>,
    fetched: Fetched,
}

fn check(w: &World, with_issuers: bool, tweak: impl FnOnce(&mut FetchOptions<'_>)) -> Run {
    let rv = CertView::read(&w.root, &Policy::STRICT).unwrap();
    let anchor = TrustAnchor::from_certificate(&rv);
    let path: [&[u8]; 2] = [&w.int, &w.leaf];
    let issuers: [&[u8]; 1] = [&w.signer];
    let mut options = FetchOptions {
        sources: Sources::CrlOnly,
        crl_issuers: if with_issuers { &issuers } else { &[] },
        ..FetchOptions::default()
    };
    tweak(&mut options);
    let checked = fetch_and_check(
        &w.s.client(),
        &mut CrlCache::default(),
        &path,
        &anchor,
        &Inputs::new(T2027),
        &AcceptAll,
        &TlskitDigests,
        &options,
    );
    Run {
        outcome: checked
            .result
            .map(|_| ())
            .map_err(|e| (e.step, e.index, e.reason)),
        fetched: checked.fetched,
    }
}

fn unknown() -> Result<(), (Step, usize, Reason)> {
    Err((Step::Revocation, 1, Reason::RevocationUnknown))
}

fn has(f: &Fetched, pred: impl Fn(&Event) -> bool) -> bool {
    f.events.iter().any(|(_, e)| pred(e))
}

#[test]
fn an_indirect_crl_is_fetched_from_the_point_and_used_through_its_issuers_path() {
    // The leaf (serial 7) is on the signer's CRL as a certificate of Int: revoked.
    let w = world();
    w.s.serve(
        "/signer.crl",
        "application/pkix-crl",
        &signer_crl(u64::from(LEAF_SERIAL)),
    );
    let run = check(&w, true, |_| {});
    assert_eq!(run.outcome, Err((Step::Revocation, 1, Reason::Revoked)));
    assert_eq!(run.fetched.crls.len(), 2);
    assert_eq!(run.fetched.issuer_paths.len(), 1);
    assert_eq!(
        run.fetched.issuer_paths[0].certificates,
        vec![w.signer.clone()]
    );
    assert_eq!(run.fetched.via_crl_issuer.len(), 1);
    assert!(run.fetched.refused_indirect.is_empty());
    assert!(has(&run.fetched, |e| matches!(
        e,
        Event::CrlIssuerPath { length: 1, .. }
    )));
    // The signer's own certificate has its revocation information fetched (6.3.3 (f)): the root's CRL, from the
    // cache the second time, so one request in all.
    let seen: Vec<String> =
        w.s.server
            .requests()
            .iter()
            .map(|r| r.target.clone())
            .collect();
    assert_eq!(seen.iter().filter(|t| *t == "/root.crl").count(), 1);
    assert_eq!(seen.iter().filter(|t| *t == "/signer.crl").count(), 1);
    assert!(has(&run.fetched, |e| matches!(
        e,
        Event::OnIssuerPath { position: 0, event, .. } if matches!(**event, Event::CrlObtained { cached: true, .. })
    )));

    // Another serial: not revoked, and the path validates.
    let w = world();
    w.s.serve("/signer.crl", "application/pkix-crl", &signer_crl(99));
    let run = check(&w, true, |_| {});
    assert_eq!(run.outcome, Ok(()));
}

#[test]
fn an_indirect_crl_whose_issuer_cannot_be_found_is_withheld_and_fails_hard() {
    let w = world();
    w.s.serve("/signer.crl", "application/pkix-crl", &signer_crl(99));
    // No certificate offered as a CRL issuer.
    let run = check(&w, false, |_| {});
    assert_eq!(run.outcome, unknown());
    assert!(has(&run.fetched, |e| matches!(
        e,
        Event::CrlIssuerUnknown { .. }
    )));
    assert_eq!(run.fetched.refused_indirect, vec![1]);
    assert!(run.fetched.issuer_paths.is_empty());
    // Soft failure is the caller's choice; with it the missing information does not fail the path (and a revocation
    // would still).
    let run = check(&w, false, |o| o.missing = MissingInfo::SoftFail);
    assert_eq!(run.outcome, Ok(()));
    let w2 = world();
    w2.s.serve(
        "/signer.crl",
        "application/pkix-crl",
        &signer_crl(u64::from(LEAF_SERIAL)),
    );
    let run = check(&w2, false, |o| o.missing = MissingInfo::SoftFail);
    assert_eq!(run.outcome, Ok(()), "withheld: nothing says revoked");
    let run = check(&w2, true, |o| o.missing = MissingInfo::SoftFail);
    assert_eq!(run.outcome, Err((Step::Revocation, 1, Reason::Revoked)));
}

#[test]
fn the_issuer_must_be_certified_from_the_anchor_for_crl_signing() {
    // A signer certificate issued by someone the anchor does not know: no path.
    let w = world_with(signer_dp, &[5, 6], "Stranger");
    w.s.serve(
        "/signer.crl",
        "application/pkix-crl",
        &signer_crl(u64::from(LEAF_SERIAL)),
    );
    let run = check(&w, true, |_| {});
    assert_eq!(run.outcome, unknown());
    assert!(has(&run.fetched, |e| matches!(
        e,
        Event::CrlIssuerUnknown { .. }
    )));
    // A signer that is no longer valid: the path to it chains by names and fails validation, so none is handed over.
    let w = world();
    let mut expired = Builder::new("Root", "Signer", 3)
        .with(ext(
            common::ID_BASIC_CONSTRAINTS,
            true,
            &basic_constraints(true, None),
        ))
        .with(ext(common::ID_KEY_USAGE, true, &key_usage(&[5, 6])))
        .with(crl_dp_ext(&[Dp::uri(&w.s.url("/root.crl"))]));
    expired.not_after = common::utc("260301000000Z");
    let expired = expired.build();
    w.s.serve(
        "/signer.crl",
        "application/pkix-crl",
        &signer_crl(u64::from(LEAF_SERIAL)),
    );
    let stale = World {
        signer: expired,
        ..w
    };
    let run = check(&stale, true, |_| {});
    assert_eq!(run.outcome, unknown());
    assert!(has(&run.fetched, |e| matches!(
        e,
        Event::CrlIssuerUnknown { .. }
    )));
    // A signer whose key usage lacks cRLSign (RFC 10007 4): the path exists, the checker refuses the CRL.
    let w = world_with(signer_dp, &[5], "Root");
    w.s.serve(
        "/signer.crl",
        "application/pkix-crl",
        &signer_crl(u64::from(LEAF_SERIAL)),
    );
    let run = check(&w, true, |_| {});
    assert_eq!(run.outcome, unknown());
    assert!(has(&run.fetched, |e| matches!(
        e,
        Event::CrlIssuerPath { .. }
    )));
}

#[test]
fn the_revocation_of_the_issuers_own_path_is_checked_too() {
    // The signer is on the root's CRL: its CRLs are not to be believed, so the leaf's status is unknown, not good.
    let w = world();
    w.s.serve("/signer.crl", "application/pkix-crl", &signer_crl(99));
    w.s.serve(
        "/root.crl",
        "application/pkix-crl",
        &CrlBuilder::new(&cn("Root"))
            .entry(Entry::new(u64::from(SIGNER_SERIAL)).reason(1))
            .build(),
    );
    let run = check(&w, true, |_| {});
    assert_eq!(run.outcome, unknown());
    assert_eq!(run.fetched.issuer_paths.len(), 1);
    // And the signer's CRL pointer that cannot be had: the same.
    let w = world();
    w.s.serve("/signer.crl", "application/pkix-crl", &signer_crl(99));
    w.s.serve_raw(
        "/root.crl",
        support::response("404 Not Found", &["Content-Type: text/plain"], b"no"),
    );
    let run = check(&w, true, |_| {});
    assert!(run.outcome.is_err());
}

#[test]
fn what_the_point_serves_must_be_an_indirect_crl_of_the_named_issuer() {
    // The server answers the signer's point with a CRL that does not assert indirectCRL: the scope rule of
    // 6.3.3 (b) (1) refuses it, and the leaf stays unknown.
    let w = world();
    let direct = CrlBuilder::new(&cn("Signer"))
        .entry(Entry::new(u64::from(LEAF_SERIAL)).issuer(&cn("Int")))
        .build();
    w.s.serve("/signer.crl", "application/pkix-crl", &direct);
    assert_eq!(check(&w, true, |_| {}).outcome, unknown());
    // The classification is the point's: it named a cRLIssuer, so an issuer path is built whatever the CRL says.
    let w = world();
    w.s.serve("/signer.crl", "application/pkix-crl", &direct);
    assert_eq!(check(&w, true, |_| {}).fetched.issuer_paths.len(), 1);
    // It answers with the root's own CRL (a CRL of another issuer than the point names): the root is the issuer of
    // Int, so it is classified as that CA's own CRL; it says nothing of the leaf, whose issuer is Int, and the point
    // that named another issuer gets nothing from it.
    let w = world();
    w.s.serve(
        "/signer.crl",
        "application/pkix-crl",
        &CrlBuilder::new(&cn("Root")).build(),
    );
    let run = check(&w, true, |_| {});
    assert_eq!(run.outcome, unknown());
    assert!(run.fetched.issuer_paths.is_empty());
    // It answers with junk, an HTML page, nothing.
    for body in [
        &b"<html>no</html>"[..],
        b"",
        &[0x30, 0x03, 0x02, 0x01, 0x01][..],
    ] {
        let w = world();
        w.s.serve("/signer.crl", "application/pkix-crl", body);
        let run = check(&w, true, |_| {});
        assert_eq!(run.outcome, unknown());
        assert!(has(&run.fetched, |e| matches!(e, Event::CrlFailed { .. })));
        assert!(run.fetched.issuer_paths.is_empty());
    }
}

#[test]
fn a_crl_that_asserts_indirect_crl_is_classified_though_its_point_names_no_crl_issuer() {
    // The leaf's point is a plain URI; the CRL served there is the signer's and says indirectCRL. It is classified
    // (its issuer is not the certificate issuer's, a path is built), and refused by the scope rule, because the
    // point does not name the signer as cRLIssuer (6.3.3 (b) (1)).
    let w = world_with(|s| Dp::uri(&s.url("/signer.crl")), &[5, 6], "Root");
    w.s.serve(
        "/signer.crl",
        "application/pkix-crl",
        &signer_crl(u64::from(LEAF_SERIAL)),
    );
    let run = check(&w, true, |_| {});
    assert_eq!(run.outcome, unknown());
    assert!(run.fetched.via_crl_issuer.is_empty());
    assert_eq!(run.fetched.issuer_paths.len(), 1);
    assert!(has(&run.fetched, |e| matches!(
        e,
        Event::CrlIssuerPath { .. }
    )));
}

#[test]
fn an_indirect_crl_of_the_certificate_issuer_is_the_cas_own() {
    // A CA may assert indirectCRL on its own CRL: issued by Int, it is the issuer's, goes in as such, and lists the
    // leaf under the CRL issuer's own name (the first entry has no certificateIssuer).
    let w = world_with(|s| Dp::uri(&s.url("/int.crl")), &[5, 6], "Root");
    let own = CrlBuilder::new(&cn("Int"))
        .idp(&indirect())
        .entry(Entry::new(u64::from(LEAF_SERIAL)).reason(1))
        .build();
    w.s.serve("/int.crl", "application/pkix-crl", &own);
    let run = check(&w, true, |_| {});
    assert_eq!(run.outcome, Err((Step::Revocation, 1, Reason::Revoked)));
    assert!(run.fetched.issuer_paths.is_empty());
    assert!(run.fetched.refused_indirect.is_empty());
    assert!(!has(&run.fetched, |e| matches!(
        e,
        Event::CrlIssuerPath { .. } | Event::CrlIssuerUnknown { .. }
    )));
}

#[test]
fn the_issuer_of_an_indirect_crl_may_be_a_certificate_of_the_path_itself() {
    // Root -> Int1 -> Int2 -> Leaf. The leaf's point names Int1 as its cRLIssuer (Int1 is not the leaf's issuer); Int1
    // is a certificate of the path, so no certificate has to be offered as a CRL issuer. Int2's own CRL is Int1's
    // plain one: the same CRL issuer, the CA's own for it.
    let s = Routed::start();
    let root = Builder::new("Root", "Root", 1).ca(None).build();
    let int1 = ca("Root", "Int1", 2, 2, &[5, 6], &s.url("/root.crl"));
    let int2 = ca("Int1", "Int2", 3, 3, &[5, 6], &s.url("/int1.crl"));
    let dp = Dp {
        name: Some(full_name(&[uri_name(&s.url("/int1-indirect.crl"))])),
        reasons: None,
        crl_issuer: Some(vec![dir_name(&cn("Int1"))]),
    };
    let mut b = Builder::new("Int2", "Leaf", 4).with(crl_dp_ext(&[dp]));
    b.serial = LEAF_SERIAL;
    let leaf = b.build();
    s.serve(
        "/root.crl",
        "application/pkix-crl",
        &CrlBuilder::new(&cn("Root")).build(),
    );
    s.serve(
        "/int1.crl",
        "application/pkix-crl",
        &CrlBuilder::new(&cn("Int1")).build(),
    );
    let listed = CrlBuilder::new(&cn("Int1"))
        .idp(&indirect())
        .entry(
            Entry::new(u64::from(LEAF_SERIAL))
                .reason(1)
                .issuer(&cn("Int2")),
        )
        .build();
    s.serve("/int1-indirect.crl", "application/pkix-crl", &listed);
    let rv = CertView::read(&root, &Policy::STRICT).unwrap();
    let anchor = TrustAnchor::from_certificate(&rv);
    let path: [&[u8]; 3] = [&int1, &int2, &leaf];
    let options = FetchOptions {
        sources: Sources::CrlOnly,
        ..FetchOptions::default()
    };
    let checked = fetch_and_check(
        &s.client(),
        &mut CrlCache::default(),
        &path,
        &anchor,
        &Inputs::new(T2027),
        &AcceptAll,
        &TlskitDigests,
        &options,
    );
    assert_eq!(
        checked
            .result
            .map(|_| ())
            .map_err(|e| (e.step, e.index, e.reason)),
        Err((Step::Revocation, 2, Reason::Revoked))
    );
    assert_eq!(checked.fetched.issuer_paths.len(), 1);
    assert_eq!(
        checked.fetched.issuer_paths[0].certificates,
        vec![int1.clone()]
    );
}

#[test]
fn a_crl_that_is_the_cas_own_for_one_certificate_and_another_issuers_for_a_second_is_not_withheld()
{
    // The root's CRL asserts indirectCRL and is fetched for Int (whose issuer it is: the CA's own) and for the leaf, whose
    // point names Root as cRLIssuer (whose issuer is Int: another's, and no certificate of the root is offered).
    let w = world_with(
        |s| Dp {
            name: Some(full_name(&[uri_name(&s.url("/root.crl"))])),
            reasons: None,
            crl_issuer: Some(vec![dir_name(&cn("Root"))]),
        },
        &[5, 6],
        "Root",
    );
    w.s.serve(
        "/root.crl",
        "application/pkix-crl",
        &CrlBuilder::new(&cn("Root")).idp(&indirect()).build(),
    );
    let run = check(&w, true, |_| {});
    assert!(has(&run.fetched, |e| matches!(
        e,
        Event::CrlIssuerUnknown { .. }
    )));
    assert!(
        run.fetched.refused_indirect.is_empty(),
        "it is still the CA's own for Int"
    );
    assert_eq!(run.fetched.origins.len(), 2);
}

#[test]
fn the_work_an_indirect_crl_can_cause_is_bounded() {
    // The signer's certificate names a point whose CRL is again indirect, naming the signer itself as issuer: the
    // nesting is two levels and the requests are counted.
    let w = world();
    w.s.serve("/signer.crl", "application/pkix-crl", &signer_crl(99));
    let _ = check(&w, true, |_| {});
    let n = w.s.server.requests().len();
    assert!(n <= 4, "{n} requests");
}
