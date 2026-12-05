//! The pointers a certificate and a CRL carry and the selection of CRLs from a pool of fetched ones
//! (`certpath::crl_select`, RFC 5280 4.2.1.13, 4.2.1.15, 5.2.4, 5.2.6, 6.3.3 (a)).
//!
//! Certificates and CRLs are built with the small DER writers of `tests/common` and `tests/support/crl_builder.rs`.
//! The selection reads no signature, so the CRLs carry dummy ones; the last test hands the selection to
//! `CrlChecker` (with a verifier that accepts everything) to show the two agree on what is missing.
#![allow(clippy::large_types_passed_by_value)]
mod common;
#[path = "support/crl_builder.rs"]
mod crl_builder;

use certpath::crl_select::{
    CrlKind, Error, Missing, Options, PointerSource, Selection, crl_pointers, pointers, select,
};
use certpath::{Assessment, Cause, CertView, CrlChecker, CrlInput, CrlSet, Inputs};
use common::{AcceptAll, Builder, T2027, anchor_from_parts, cn, ext, spki};
use crl_builder::{
    CrlBuilder, Dp, Entry, ID_CE_CRL_DISTRIBUTION_POINTS, Idp, crl_dp_ext, dir_name, freshest_ext,
    full_name, reason_flags, uri_name,
};
use x509kit::Policy;

const ROOT_KEY: u8 = 1;
const LEAF_KEY: u8 = 3;

/// A leaf issued by `Root` with the given extensions.
fn leaf(exts: Vec<Vec<u8>>) -> Vec<u8> {
    let mut b = Builder::new("Root", "Leaf", LEAF_KEY);
    b.serial = 7;
    for e in exts {
        b = b.with(e);
    }
    b.build()
}

fn view(der: &[u8]) -> CertView<'_> {
    CertView::read(der, &Policy::STRICT).expect("the certificate reads")
}

fn root_crl() -> CrlBuilder {
    CrlBuilder::new(&cn("Root"))
}

/// A leaf whose DP is the one URI `http://crl.example/root.crl`.
fn leaf_with_dp() -> Vec<u8> {
    leaf(vec![crl_dp_ext(&[Dp::uri("http://crl.example/root.crl")])])
}

fn pick(pool: &[Vec<u8>], cert: &[u8]) -> Selection {
    pick_with(pool, cert, &Options::default(), T2027)
}

fn pick_with(pool: &[Vec<u8>], cert: &[u8], options: &Options, time: i64) -> Selection {
    let refs: Vec<&[u8]> = pool.iter().map(Vec::as_slice).collect();
    select(&refs, &view(cert), time, options).expect("the selection is made")
}

#[test]
fn pointers_list_the_uris_of_the_distribution_points_and_the_freshest_crl() {
    // Point 0 has an http and an ldap URI (two routes to one CRL, 4.2.1.13 paragraph 3); point 1 is by reasons and a
    // cRLIssuer; point 2 names only a directory name: nothing to fetch.
    let dp0 = Dp {
        name: Some(full_name(&[
            uri_name("http://crl.example/a.crl"),
            uri_name("ldap://ldap.example/cn=CA,dc=example"),
        ])),
        ..Dp::default()
    };
    let dp1 = Dp {
        name: Some(full_name(&[uri_name("http://other.example/b.crl")])),
        reasons: Some(reason_flags(&[1])),
        crl_issuer: None,
    };
    let dp3 = Dp {
        name: Some(full_name(&[uri_name("http://other.example/c.crl")])),
        reasons: None,
        crl_issuer: Some(vec![dir_name(&cn("CRL Issuer"))]),
    };
    let dp2 = Dp {
        name: Some(full_name(&[dir_name(&cn("Directory"))])),
        ..Dp::default()
    };
    let fresh = Dp::uri("http://crl.example/a-delta.crl");
    let der = leaf(vec![
        crl_dp_ext(&[dp0, dp1, dp2, dp3]),
        freshest_ext(&[fresh]),
    ]);
    let p = pointers(&view(&der)).expect("pointers");
    let list: Vec<_> = p
        .uris
        .iter()
        .map(|u| {
            (
                u.uri,
                u.kind,
                u.source,
                u.distribution_point,
                u.limited_reasons,
                u.crl_issuer,
            )
        })
        .collect();
    assert_eq!(
        list,
        vec![
            (
                "http://crl.example/a.crl",
                CrlKind::Complete,
                PointerSource::CrlDistributionPoints,
                0,
                false,
                false
            ),
            (
                "ldap://ldap.example/cn=CA,dc=example",
                CrlKind::Complete,
                PointerSource::CrlDistributionPoints,
                0,
                false,
                false
            ),
            (
                "http://other.example/b.crl",
                CrlKind::Complete,
                PointerSource::CrlDistributionPoints,
                1,
                true,
                false
            ),
            (
                "http://other.example/c.crl",
                CrlKind::Complete,
                PointerSource::CrlDistributionPoints,
                3,
                false,
                true
            ),
            (
                "http://crl.example/a-delta.crl",
                CrlKind::Delta,
                PointerSource::CertificateFreshestCrl,
                0,
                false,
                false
            ),
        ]
    );
    assert_eq!(p.points_without_uri, 1);
    assert_eq!(p.of_kind(CrlKind::Delta).count(), 1);
    assert_eq!(
        p.of_point(PointerSource::CrlDistributionPoints, 0).count(),
        2
    );
    // A certificate with neither extension has no pointers; that is an answer, not an error.
    let none = leaf(vec![]);
    let p = pointers(&view(&none)).expect("pointers");
    assert_eq!(p.uris, Vec::new());
    assert_eq!(p.points_without_uri, 0);
}

#[test]
fn an_extension_that_cannot_be_read_is_never_read_as_no_pointers() {
    // An empty SEQUENCE is no CRLDistributionPoints (SIZE (1..MAX)); the same for the freshest CRL.
    for arcs in [
        ID_CE_CRL_DISTRIBUTION_POINTS,
        crl_builder::ID_CE_FRESHEST_CRL,
    ] {
        let der = leaf(vec![ext(arcs, false, &[0x30, 0x00])]);
        assert_eq!(pointers(&view(&der)), Err(Error::Unreadable));
    }
    // A pointer that is not an IA5String URI but a bad encoding of the whole extension.
    let der = leaf(vec![ext(
        ID_CE_CRL_DISTRIBUTION_POINTS,
        false,
        &[0x04, 0x01, 0x00],
    )]);
    assert_eq!(pointers(&view(&der)), Err(Error::Unreadable));
}

#[test]
fn a_complete_crls_freshest_crl_names_its_delta_crls_and_a_delta_names_none() {
    let fresh = Dp::uri("http://crl.example/delta.crl");
    let complete = root_crl()
        .ext(freshest_ext(std::slice::from_ref(&fresh)))
        .build();
    let p = crl_pointers(&complete, &Policy::STRICT).expect("pointers");
    assert_eq!(p.uris.len(), 1);
    assert_eq!(p.uris[0].uri, "http://crl.example/delta.crl");
    assert_eq!(p.uris[0].kind, CrlKind::Delta);
    assert_eq!(p.uris[0].source, PointerSource::CrlFreshestCrl);
    // 5.2.6 paragraph 2: only the distribution point field is meaningful; reasons and cRLIssuer are not read.
    let odd = Dp {
        reasons: Some(reason_flags(&[1])),
        crl_issuer: Some(vec![dir_name(&cn("X"))]),
        ..fresh.clone()
    };
    let complete = root_crl().ext(freshest_ext(&[odd])).build();
    let p = crl_pointers(&complete, &Policy::STRICT).expect("pointers");
    assert!(!p.uris[0].limited_reasons && !p.uris[0].crl_issuer);
    // 5.2.6 paragraph 1: the extension MUST NOT be in a delta CRL, so a delta CRL has no pointers.
    let delta = root_crl().delta(2, 1).ext(freshest_ext(&[fresh])).build();
    assert_eq!(
        crl_pointers(&delta, &Policy::STRICT)
            .expect("pointers")
            .uris,
        Vec::new()
    );
    // No extension, no pointers; bytes that are no CRL are an error, never "no pointers".
    assert_eq!(
        crl_pointers(&root_crl().build(), &Policy::STRICT)
            .expect("pointers")
            .uris,
        Vec::new()
    );
    assert_eq!(
        crl_pointers(&[0x30, 0x03, 0x02, 0x01, 0x00], &Policy::STRICT),
        Err(Error::Unreadable)
    );
}

#[test]
fn the_complete_crl_is_chosen_by_issuer_and_scope() {
    let cert = leaf_with_dp();
    let wrong_issuer = CrlBuilder::new(&cn("Other")).build();
    let ca_only = root_crl()
        .idp(&Idp {
            only_ca: true,
            ..Idp::default()
        })
        .build();
    let attrs_only = root_crl()
        .idp(&Idp {
            only_attr: true,
            ..Idp::default()
        })
        .build();
    let other_dp_name = root_crl()
        .idp(&Idp {
            name: Some(full_name(&[uri_name("http://elsewhere.example/x.crl")])),
            ..Idp::default()
        })
        .build();
    let good = root_crl().number(4).build();
    let same_dp_name = root_crl()
        .number(3)
        .idp(&Idp {
            name: Some(full_name(&[uri_name("http://crl.example/root.crl")])),
            ..Idp::default()
        })
        .build();
    // None of the first four is in scope for a leaf (a different issuer; a CRL of CA certificates only; of
    // attribute certificates; of another distribution point).
    for crl in [&wrong_issuer, &ca_only, &attrs_only, &other_dp_name] {
        let s = pick(std::slice::from_ref(crl), &cert);
        assert_eq!(s.points[0].complete, None);
        assert_eq!(s.points[0].missing, vec![Missing::CompleteCrl]);
    }
    // Among the CRLs in scope the higher number wins, wherever it sits in the pool.
    let pool = vec![
        wrong_issuer,
        same_dp_name.clone(),
        ca_only,
        good.clone(),
        other_dp_name,
    ];
    let s = pick(&pool, &cert);
    assert_eq!(s.points.len(), 1);
    assert_eq!(s.points[0].distribution_point, Some(0));
    assert_eq!(s.points[0].complete, Some(3));
    assert!(s.is_complete());
    assert_eq!(s.used(), vec![3]);
    // The one whose IDP names the certificate's point is in scope too.
    let s = pick(&[same_dp_name], &cert);
    assert_eq!(s.points[0].complete, Some(0));
}

#[test]
fn pool_entries_that_are_not_crls_are_ignored_and_reported() {
    let cert = leaf_with_dp();
    let good = root_crl().build();
    // A critical extension this crate does not process makes a CRL unusable for every certificate (5.2 paragraph 1).
    let critical_unknown = root_crl()
        .ext(ext(&[1, 2, 3, 4], true, &[0x05, 0x00]))
        .build();
    let pool = vec![
        b"-----BEGIN X509 CRL-----".to_vec(),
        critical_unknown,
        good,
        Vec::new(),
    ];
    let s = pick(&pool, &cert);
    assert_eq!(s.ignored, vec![0, 1, 3]);
    assert_eq!(s.points[0].complete, Some(2));
}

#[test]
fn a_missing_not_yet_issued_or_expired_complete_crl_is_reported_by_kind() {
    let cert = leaf_with_dp();
    // Nothing at all.
    let s = pick(&[], &cert);
    assert!(!s.is_complete());
    assert_eq!(
        s.missing().collect::<Vec<_>>(),
        vec![(Some(0), Missing::CompleteCrl)]
    );
    // thisUpdate after the validation time: it says nothing about then.
    let future = root_crl()
        .times("270201000000Z", Some("270301000000Z"))
        .build();
    assert_eq!(
        pick(&[future], &cert).points[0].missing,
        vec![Missing::CompleteCrl]
    );
    // No nextUpdate (5.1.2.5 leaves it unspecified; certpath does not use such a CRL).
    let open_ended = root_crl().times("261101000000Z", None).build();
    assert_eq!(
        pick(&[open_ended], &cert).points[0].missing,
        vec![Missing::CompleteCrl]
    );
    // nextUpdate passed: a newer complete CRL is to be fetched, and the stale one is still the one found.
    let stale = root_crl()
        .times("261101000000Z", Some("261201000000Z"))
        .build();
    let s = pick(&[stale], &cert);
    assert_eq!(s.points[0].complete, Some(0));
    assert_eq!(s.points[0].missing, vec![Missing::CompleteCrlExpired]);
    // The boundary instants are inclusive, as in `CrlChecker` (6.3.3 (a)): at nextUpdate the CRL is current.
    let edge = root_crl()
        .times("261101000000Z", Some("270101000000Z"))
        .build();
    assert!(
        pick_with(
            std::slice::from_ref(&edge),
            &cert,
            &Options::default(),
            T2027
        )
        .is_complete()
    );
    assert_eq!(
        pick_with(&[edge], &cert, &Options::default(), T2027 + 1).points[0].missing,
        vec![Missing::CompleteCrlExpired]
    );
}

#[test]
fn a_current_complete_crl_beats_an_expired_one_of_a_higher_number() {
    let cert = leaf_with_dp();
    let stale_high = root_crl()
        .number(9)
        .times("261101000000Z", Some("261201000000Z"))
        .build();
    let current_low = root_crl().number(2).build();
    for pool in [
        vec![stale_high.clone(), current_low.clone()],
        vec![current_low.clone(), stale_high.clone()],
    ] {
        let s = pick(&pool, &cert);
        let chosen = &pool[s.points[0].complete.expect("chosen")];
        assert_eq!(chosen, &current_low);
        assert!(s.is_complete());
    }
    // With no CRL number the later thisUpdate decides between two current CRLs.
    let mut older = root_crl().times("261101000000Z", Some("271101000000Z"));
    older
        .exts
        .retain(|e| e.len() != crl_builder::crl_number(1).len());
    let newer = root_crl().times("261201000000Z", Some("271101000000Z"));
    let (a, b) = (older.number(5).build(), newer.number(5).build());
    let s = pick(&[a, b], &cert);
    assert_eq!(s.points[0].complete, Some(1));
}

#[test]
fn a_delta_is_asked_for_only_when_the_certificate_or_the_crl_names_a_freshest_crl() {
    let fresh = Dp::uri("http://crl.example/delta.crl");
    let complete = root_crl().number(1).build();
    let delta = root_crl().delta(2, 1).build();
    // Neither names one: no delta is chosen or asked for, even with one in the pool.
    let plain = leaf_with_dp();
    let s = pick(&[complete.clone(), delta.clone()], &plain);
    assert_eq!(s.points[0].delta, None);
    assert!(s.is_complete());
    // The certificate names one: the delta CRL is wanted.
    let with_freshest = leaf(vec![
        crl_dp_ext(&[Dp::uri("http://crl.example/root.crl")]),
        freshest_ext(std::slice::from_ref(&fresh)),
    ]);
    let s = pick(std::slice::from_ref(&complete), &with_freshest);
    assert_eq!(s.points[0].complete, Some(0));
    assert_eq!(s.points[0].missing, vec![Missing::DeltaCrl]);
    let s = pick(&[complete.clone(), delta.clone()], &with_freshest);
    assert_eq!(
        (s.points[0].complete, s.points[0].delta),
        (Some(0), Some(1))
    );
    assert!(s.is_complete());
    assert_eq!(s.used(), vec![0, 1]);
    // The complete CRL names one (6.3.3 (a) (2): "either the certificate or the CRL").
    let complete_with_freshest = root_crl().number(1).ext(freshest_ext(&[fresh])).build();
    let s = pick(std::slice::from_ref(&complete_with_freshest), &plain);
    assert_eq!(s.points[0].missing, vec![Missing::DeltaCrl]);
    let s = pick(&[complete_with_freshest.clone(), delta.clone()], &plain);
    assert_eq!(s.points[0].delta, Some(1));
    // use-deltas false (6.3.1 (b)): no delta is chosen or asked for.
    let off = Options {
        use_deltas: false,
        ..Options::default()
    };
    let s = pick_with(&[complete_with_freshest, delta], &plain, &off, T2027);
    assert_eq!(s.points[0].delta, None);
    assert!(s.is_complete());
}

#[test]
fn a_delta_must_combine_with_the_complete_crl_by_the_rules_of_5_2_4() {
    let fresh = Dp::uri("http://crl.example/delta.crl");
    let cert = leaf(vec![
        crl_dp_ext(&[Dp::uri("http://crl.example/root.crl")]),
        freshest_ext(&[fresh]),
    ]);
    let complete = root_crl().number(5).build();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        // (c) the complete CRL number is at least BaseCRLNumber: 6 is above 5.
        (
            "base above the complete number",
            root_crl().delta(8, 6).build(),
        ),
        // (d) the complete CRL number is below the delta's: 5 is not below 5.
        (
            "delta number not above the complete number",
            root_crl().delta(5, 4).build(),
        ),
        (
            "another issuer",
            CrlBuilder::new(&cn("Other")).delta(6, 5).build(),
        ),
        (
            "another authority key identifier",
            root_crl().aki(9).delta(6, 5).build(),
        ),
        (
            "another issuing distribution point",
            root_crl()
                .delta(6, 5)
                .idp(&Idp {
                    only_user: true,
                    ..Idp::default()
                })
                .build(),
        ),
    ];
    for (what, delta) in cases {
        let s = pick(&[complete.clone(), delta], &cert);
        assert_eq!(s.points[0].delta, None, "{what}");
        assert_eq!(s.points[0].missing, vec![Missing::DeltaCrl], "{what}");
    }
    // The delta that does combine: the base may be below the complete number (c), the number above it (d).
    for ok in [root_crl().delta(6, 5), root_crl().delta(9, 2)] {
        let s = pick(&[complete.clone(), ok.build()], &cert);
        assert_eq!(s.points[0].delta, Some(1));
    }
    // A delta issued after the validation time says nothing about then.
    let future = root_crl()
        .delta(6, 5)
        .times("270201000000Z", Some("270301000000Z"))
        .build();
    let s = pick(&[complete.clone(), future], &cert);
    assert_eq!(s.points[0].delta, None);
    assert_eq!(s.points[0].missing, vec![Missing::DeltaCrl]);
    // A delta that combines but has expired is reported as such, and not used.
    let expired = root_crl()
        .delta(6, 5)
        .times("261101000000Z", Some("261201000000Z"))
        .build();
    let s = pick(&[complete.clone(), expired.clone()], &cert);
    assert_eq!(s.points[0].delta, None);
    assert_eq!(s.points[0].missing, vec![Missing::DeltaCrlExpired]);
    // A current one beside it settles it; of two current ones the later thisUpdate wins (5.2.4 paragraph 23).
    let early = root_crl()
        .delta(6, 5)
        .times("261201000000Z", Some("271101000000Z"))
        .build();
    let late = root_crl()
        .delta(7, 5)
        .times("261215000000Z", Some("271101000000Z"))
        .build();
    for pool in [
        vec![
            complete.clone(),
            early.clone(),
            late.clone(),
            expired.clone(),
        ],
        vec![
            late.clone(),
            expired.clone(),
            complete.clone(),
            early.clone(),
        ],
    ] {
        let s = pick(&pool, &cert);
        assert_eq!(pool[s.points[0].delta.expect("delta")], late);
        assert!(s.is_complete());
    }
    // A delta CRL is never taken for a complete one.
    let s = pick(&[root_crl().delta(6, 5).build()], &cert);
    assert_eq!(s.points[0].complete, None);
    assert_eq!(s.points[0].missing, vec![Missing::CompleteCrl]);
}

#[test]
fn an_expired_complete_crl_stands_only_with_a_current_delta() {
    let fresh = Dp::uri("http://crl.example/delta.crl");
    let cert = leaf(vec![
        crl_dp_ext(&[Dp::uri("http://crl.example/root.crl")]),
        freshest_ext(&[fresh]),
    ]);
    let stale = root_crl()
        .number(5)
        .times("261101000000Z", Some("261201000000Z"))
        .build();
    // 6.3.3 (a) (1) (i): the current delta brings it up to date.
    let delta = root_crl().delta(6, 5).build();
    let s = pick(&[stale.clone(), delta], &cert);
    assert_eq!(
        (s.points[0].complete, s.points[0].delta),
        (Some(0), Some(1))
    );
    assert!(s.is_complete());
    // Without one: a newer complete CRL (ii) and the delta (i) are both to be fetched, in that order.
    let s = pick(&[stale], &cert);
    assert_eq!(
        s.points[0].missing,
        vec![Missing::CompleteCrlExpired, Missing::DeltaCrl]
    );
}

#[test]
fn every_distribution_point_has_its_own_selection_and_its_own_missing() {
    let name_a = full_name(&[uri_name("http://crl.example/a.crl")]);
    let name_b = full_name(&[uri_name("http://crl.example/b.crl")]);
    let cert = leaf(vec![crl_dp_ext(&[
        Dp {
            name: Some(name_a.clone()),
            ..Dp::default()
        },
        Dp {
            name: Some(name_b),
            ..Dp::default()
        },
    ])]);
    // The CRL of point A carries an IDP naming A (6.3.3 (b) (2) (i)); nothing names B.
    let crl_a = root_crl()
        .idp(&Idp {
            name: Some(name_a),
            ..Idp::default()
        })
        .build();
    let s = pick(&[crl_a], &cert);
    assert_eq!(s.points.len(), 2);
    assert_eq!(s.points[0].distribution_point, Some(0));
    assert_eq!(s.points[0].complete, Some(0));
    assert_eq!(s.points[1].distribution_point, Some(1));
    assert_eq!(s.points[1].complete, None);
    assert_eq!(
        s.missing().collect::<Vec<_>>(),
        vec![(Some(1), Missing::CompleteCrl)]
    );
    assert!(!s.is_complete());
}

#[test]
fn a_certificate_without_distribution_points_is_matched_against_the_assumed_one() {
    let cert = leaf(vec![]);
    let s = pick(&[], &cert);
    assert_eq!(s.points.len(), 1);
    assert_eq!(s.points[0].distribution_point, None);
    assert_eq!(s.points[0].missing, vec![Missing::CompleteCrl]);
    // 6.3.3 paragraph 35: a CRL of the certificate issuer, whose IDP (if any) names the issuer.
    let by_issuer = root_crl()
        .idp(&Idp {
            name: Some(full_name(&[dir_name(&cn("Root"))])),
            ..Idp::default()
        })
        .build();
    let elsewhere = root_crl()
        .idp(&Idp {
            name: Some(full_name(&[uri_name("http://crl.example/root.crl")])),
            ..Idp::default()
        })
        .build();
    let s = pick(std::slice::from_ref(&elsewhere), &cert);
    assert_eq!(s.points[0].complete, None);
    let s = pick(&[elsewhere, by_issuer, root_crl().number(0).build()], &cert);
    assert!(s.points[0].complete.is_some());
    assert!(s.is_complete());
}

#[test]
fn crls_that_cover_only_some_reasons_or_list_remove_from_crl_are_judged_as_the_checker_judges_them()
{
    let cert = leaf_with_dp();
    // removeFromCRL in a complete CRL makes it unusable (5.3.1 paragraph 2), so it is no candidate.
    let bad = root_crl().entry(Entry::new(7).reason(8)).build();
    assert_eq!(pick(&[bad], &cert).points[0].complete, None);
    // A CRL for some reasons is in scope (it is the reasons mask that is then short, which is the checker's).
    let some = root_crl()
        .idp(&Idp {
            only_some_reasons: Some(reason_flags(&[1])),
            ..Idp::default()
        })
        .build();
    assert_eq!(pick(&[some], &cert).points[0].complete, Some(0));
}

/// What `CrlChecker` says about the leaf (path of one certificate, issued by the anchor `Root`) over `crls`.
fn checker_says(cert: &[u8], crls: &[&[u8]]) -> Assessment {
    let (n, k) = (cn("Root"), spki(ROOT_KEY));
    let anchor = anchor_from_parts(&n, &k);
    let path: [&[u8]; 1] = [cert];
    let inputs = Inputs::new(T2027);
    let list: Vec<CrlInput<'_>> = crls.iter().map(|d| CrlInput::by_ca(d)).collect();
    let checker = CrlChecker::new(&path, anchor, &inputs, &AcceptAll, CrlSet::new(&list));
    checker.assess(0, &view(cert), T2027)
}

#[test]
fn what_the_selection_says_is_missing_is_what_the_checker_cannot_decide_without() {
    let fresh = Dp::uri("http://crl.example/delta.crl");
    let cert = leaf(vec![
        crl_dp_ext(&[Dp::uri("http://crl.example/root.crl")]),
        freshest_ext(&[fresh]),
    ]);
    let complete = root_crl().number(5).build();
    let delta = root_crl().delta(6, 5).build();
    // Nothing: both say nothing applies.
    let s = pick(&[], &cert);
    assert_eq!(s.points[0].missing, vec![Missing::CompleteCrl]);
    assert_eq!(
        checker_says(&cert, &[]),
        Assessment::Undetermined(Cause::NoApplicableCrl)
    );
    // The complete CRL alone: the delta is missing, and the checker needs it too.
    let s = pick(std::slice::from_ref(&complete), &cert);
    assert_eq!(s.points[0].missing, vec![Missing::DeltaCrl]);
    assert_eq!(
        checker_says(&cert, &[&complete]),
        Assessment::Undetermined(Cause::DeltaRequired)
    );
    // Both: nothing is missing and the checker decides.
    let s = pick(&[complete.clone(), delta.clone()], &cert);
    assert!(s.is_complete());
    assert_eq!(
        checker_says(&cert, &[&complete, &delta]),
        Assessment::NotRevoked
    );
    // The same pool with the leaf listed on the delta: the selection chose that delta, and the checker revokes.
    let listing = root_crl()
        .delta(6, 5)
        .entry(Entry::new(7).reason(1))
        .build();
    let s = pick(&[complete.clone(), listing.clone()], &cert);
    assert_eq!(s.points[0].delta, Some(1));
    assert!(matches!(
        checker_says(&cert, &[&complete, &listing]),
        Assessment::Revoked(_)
    ));
    // The CRLs the selection used are enough for the checker to give the same answer as the whole pool.
    let pool = vec![complete, listing, root_crl().number(2).build()];
    let refs: Vec<&[u8]> = pool.iter().map(Vec::as_slice).collect();
    let used: Vec<&[u8]> = pick(&pool, &cert)
        .used()
        .into_iter()
        .map(|i| refs[i])
        .collect();
    assert_eq!(checker_says(&cert, &used), checker_says(&cert, &refs));
}
