//! Path building (`certpath::path_build`): RFC 4158 as a depth-first search with backtracking, loop detection,
//! key identifiers as hints, the work budget, and the typed reasons. Certificates are built with the shared DER
//! writer; a `Table` verifier says who really signed whom, so that a certificate with the right name and the wrong
//! key is a dead end that only the validation can tell.

#![allow(
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::useless_vec,
    clippy::assertions_on_result_states
)]
mod common;

use certpath::path_build::{self, Candidate, Limits, NoPath};
use certpath::{AssumeNotRevoked, CertView, Error, Inputs, Reason, Step, TrustAnchor, validate};
use common::{Builder, T2027, Table, ext, octets, seq, tlv, utc};
use x509kit::Policy;

/// The found path, or a panic that names the reason and does not dump certificates.
fn ok<'a, T>(
    r: Result<path_build::Found<'a, T>, path_build::NotFound<'a, T>>,
) -> path_build::Found<'a, T> {
    match r {
        Ok(f) => f,
        Err(nf) => panic!("no path: {:?} after {} attempts", nf.reason, nf.attempts),
    }
}

fn err<'a, T>(
    r: Result<path_build::Found<'a, T>, path_build::NotFound<'a, T>>,
) -> path_build::NotFound<'a, T> {
    match r {
        Ok(_) => panic!("a path was found"),
        Err(nf) => nf,
    }
}

fn v(der: &[u8]) -> CertView<'_> {
    CertView::read(der, &Policy::STRICT).unwrap()
}

/// A CA certificate `issuer -> subject` over the key `key`, with a serial that tells re-issues apart.
fn ca(issuer: &str, subject: &str, key: u8, serial: u8) -> Vec<u8> {
    let mut b = Builder::new(issuer, subject, key).ca(None);
    b.serial = serial;
    b.build()
}

fn leaf(issuer: &str, subject: &str, key: u8) -> Vec<u8> {
    Builder::new(issuer, subject, key).build()
}

fn table(pairs: &[(&[u8], &[u8])]) -> Table {
    let mut t = Table::default();
    for (cert, signer) in pairs {
        t.add(cert, signer);
    }
    t
}

fn ski(id: &[u8]) -> Vec<u8> {
    ext(&[2, 5, 29, 14], false, &octets(id))
}

fn aki(id: &[u8]) -> Vec<u8> {
    ext(&[2, 5, 29, 35], false, &seq(&[&tlv(0x80, id)]))
}

/// Run the search with `validate` as `try_path`, recording the order the candidates were tried in (the DER of the
/// first certificate of each, which is the one the anchor issued).
fn search<'a>(
    target: &'a [u8],
    pool: &'a [Vec<u8>],
    anchors: &[TrustAnchor<'a>],
    verifier: &Table,
    limits: &Limits,
) -> (
    Result<path_build::Found<'a, ()>, path_build::NotFound<'a, ()>>,
    Vec<Vec<Vec<u8>>>,
) {
    let views: Vec<CertView<'a>> = pool.iter().map(|d| v(d)).collect();
    let inputs = Inputs::new(T2027);
    let mut tried: Vec<Vec<Vec<u8>>> = Vec::new();
    let r = path_build::find(
        &v(target),
        &views,
        anchors,
        &inputs,
        limits,
        |c: &Candidate<'a>| {
            let path = c.path();
            tried.push(path.iter().map(|d| d.to_vec()).collect());
            let r = validate(
                &path,
                &anchors[c.anchor],
                &inputs,
                verifier,
                &AssumeNotRevoked,
            );
            (r.map(|_| ()), ())
        },
    );
    (r, tried)
}

#[test]
fn a_plain_chain_is_built_from_the_pool_in_the_order_validate_takes() {
    let root = ca("Root", "Root", 1, 1);
    let int = ca("Root", "Int", 2, 1);
    let t = leaf("Int", "T", 3);
    let tab = table(&[(&int, &root), (&t, &int)]);
    let pool = vec![int.clone()];
    let rv = v(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let (r, tried) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    let found = ok(r);
    assert_eq!(found.candidate.anchor, 0);
    assert_eq!(found.candidate.path(), vec![int.as_slice(), t.as_slice()]);
    assert_eq!(found.attempts, 1);
    assert_eq!(tried.len(), 1);
}

#[test]
fn a_dead_end_is_backed_out_of_to_the_other_issuer_of_the_same_name() {
    // RFC 4158 5.1, figure 14: C has two certificates, one issued by Y (which leads to Z, which nothing certifies) and
    // one issued by the anchor. The pool lists the dead end first.
    let ta = ca("TA", "TA", 1, 1);
    let c_by_y = ca("Y", "C", 5, 1);
    let y_by_z = ca("Z", "Y", 6, 1);
    let z_self = ca("Z", "Z", 7, 1);
    let c_by_ta = ca("TA", "C", 5, 2);
    let t = leaf("C", "Target", 9);
    let tab = table(&[(&c_by_ta, &ta), (&t, &c_by_ta)]);
    let pool = vec![c_by_y, y_by_z, z_self, c_by_ta.clone()];
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let (r, _) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    let found = ok(r);
    assert_eq!(
        found.candidate.path(),
        vec![c_by_ta.as_slice(), t.as_slice()]
    );
    // The dead branch was entered (C by Y, Y, Z) before the right one.
    assert_eq!(found.steps, 4);
}

#[test]
fn a_loop_is_never_followed_and_the_path_behind_it_is_found() {
    // RFC 4158 5.2, figure 15: Target(B), B(Y), Y(Z), Z(B), B(Y), ... never finds Target, B(A), A(TA).
    let ta = ca("TA", "TA", 1, 1);
    let a = ca("TA", "A", 2, 1);
    let b_by_a = ca("A", "B", 3, 1);
    let b_by_y = ca("Y", "B", 3, 2);
    let y = ca("Z", "Y", 4, 1);
    let z = ca("B", "Z", 5, 1);
    let t = leaf("B", "Target", 9);
    let tab = table(&[(&a, &ta), (&b_by_a, &a), (&t, &b_by_a)]);
    // The loop first in the pool.
    let pool = vec![b_by_y, y, z, b_by_a.clone(), a.clone()];
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let (r, _) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    let found = ok(r);
    assert_eq!(
        found.candidate.path(),
        vec![a.as_slice(), b_by_a.as_slice(), t.as_slice()]
    );
    // B(Y), Y, Z entered, and Z's issuer B is refused (the same certificate, then the same name and key); then B(A), A.
    assert_eq!(found.steps, 5);
}

#[test]
fn the_same_subject_and_key_twice_is_a_loop_even_in_another_certificate() {
    // `b_again` is a re-issue of B (same name, same key, other serial) issued by B2: behind B2 it is the loop again.
    let ta = ca("TA", "TA", 1, 1);
    let b = ca("B2", "B", 3, 1);
    let b2 = ca("B", "B2", 4, 1);
    let b_again = ca("B2", "B", 3, 2);
    let t = leaf("B", "Target", 9);
    let pool = vec![b, b2, b_again];
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let (r, _) = search(&t, &pool, &anchors, &Table::default(), &Limits::DEFAULT);
    let nf = err(r);
    // Entered: B, B2 (B's issuer; B2's issuers B and B again are both refused: the same certificate, the same name and
    // key), then B again, B2: two steps in each of two branches, a dead end at position 2.
    assert_eq!(nf.steps, 4);
    assert_eq!(
        nf.reason,
        NoPath::NoIssuer {
            position: 2,
            self_signed: false
        }
    );
}

#[test]
fn key_identifiers_order_the_candidates_and_never_eliminate_one() {
    let ta = ca("TA", "TA", 1, 1);
    // Three certificates for the name I, three keys; the target names the one with SKI 02.
    let mk = |key: u8, id: &[u8]| {
        let mut b = Builder::new("TA", "I", key).ca(None).with(ski(id));
        b.serial = key;
        b.build()
    };
    let i1 = mk(11, &[1]);
    let i2 = mk(12, &[2]);
    let i3 = mk(13, &[3]);
    let t = Builder::new("I", "T", 9).with(aki(&[2])).build();
    let tab = table(&[(&i2, &ta), (&t, &i2)]);
    let pool = vec![i1.clone(), i2.clone(), i3];
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let (r, tried) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    let found = ok(r);
    assert_eq!(found.candidate.path()[0], i2.as_slice());
    // The match was tried first, so only one attempt was made.
    assert_eq!(tried.len(), 1);

    // A mismatch is the last choice, not a refusal: the only candidate has another identifier and signs the target.
    let only = vec![i1.clone()];
    let tab = table(&[(&i1, &ta), (&t, &i1)]);
    let (r, _) = search(&t, &only, &anchors, &tab, &Limits::DEFAULT);
    assert_eq!(ok(r).candidate.path()[0], i1.as_slice());

    // With the identifier of the target absent, the pool order stands.
    let t2 = leaf("I", "T2", 9);
    let tab = table(&[(&i1, &ta), (&t2, &i1)]);
    let pool = vec![i1.clone(), i2];
    let (r, tried) = search(&t2, &pool, &anchors, &tab, &Limits::DEFAULT);
    assert_eq!(ok(r).candidate.path()[0], i1.as_slice());
    assert_eq!(tried.len(), 1);
}

#[test]
fn the_serial_of_the_authority_cert_issuer_form_is_only_a_hint() {
    let ta = ca("TA", "TA", 1, 1);
    let mut b1 = Builder::new("TA", "I", 11).ca(None);
    b1.serial = 5;
    let i1 = b1.build();
    let mut b2 = Builder::new("TA", "I", 12).ca(None);
    b2.serial = 6;
    let i2 = b2.build();
    // authorityCertSerialNumber [2] 06, with no key identifier.
    let a = ext(
        &[2, 5, 29, 35],
        false,
        &seq(&[&tlv(0xa1, &tlv(0xa4, &common::cn("TA"))), &tlv(0x82, &[6])]),
    );
    let t = Builder::new("I", "T", 9).with(a).build();
    let tab = table(&[(&i2, &ta), (&t, &i2)]);
    let pool = vec![i1, i2.clone()];
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let (r, tried) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    assert_eq!(ok(r).candidate.path()[0], i2.as_slice());
    assert_eq!(tried.len(), 1);
}

#[test]
fn an_anchor_is_tried_before_an_intermediate_of_the_same_name() {
    // A cross-certificate for the anchor's name sits in the pool: the shorter path through the anchor goes first.
    let ta = ca("TA", "TA", 1, 1);
    let other = ca("Other", "Other", 2, 1);
    let cross = ca("Other", "TA", 1, 2);
    let t = leaf("TA", "T", 9);
    let tab = table(&[(&t, &ta)]);
    let pool = vec![cross, other];
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let (r, tried) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    let found = ok(r);
    assert_eq!(found.candidate.path(), vec![t.as_slice()]);
    assert_eq!(found.steps, 0);
    assert_eq!(tried.len(), 1);
}

#[test]
fn a_pool_certificate_is_never_an_anchor() {
    // The self-signed root is in the pool and not among the anchors: the path ends there, in a dead end, and says so.
    let root = ca("Root", "Root", 1, 1);
    let int = ca("Root", "Int", 2, 1);
    let t = leaf("Int", "T", 3);
    let other = ca("Other", "Other", 4, 1);
    let tab = Table::default();
    let pool = vec![int, root];
    let ov = v(&other);
    let anchors = [TrustAnchor::from_certificate(&ov)];
    let (r, tried) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    let nf = err(r);
    assert_eq!(tried.len(), 0);
    assert_eq!(nf.attempts, 0);
    assert_eq!(
        nf.reason,
        NoPath::NoIssuer {
            position: 2,
            self_signed: true
        }
    );
}

#[test]
fn a_missing_issuer_is_reported_at_the_deepest_position_that_was_reached() {
    let root = ca("Root", "Root", 1, 1);
    let int = ca("Missing", "Int", 2, 1);
    let t = leaf("Int", "T", 3);
    let tab = Table::default();
    let pool = vec![int];
    let rv = v(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let (r, _) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    assert_eq!(
        err(r).reason,
        NoPath::NoIssuer {
            position: 1,
            self_signed: false
        }
    );
    // No pool at all: the target itself has no issuer.
    let (r, _) = search(&t, &[], &anchors, &tab, &Limits::DEFAULT);
    assert_eq!(
        err(r).reason,
        NoPath::NoIssuer {
            position: 0,
            self_signed: false
        }
    );
}

#[test]
fn the_target_that_is_an_anchor_has_no_path() {
    let root = ca("Root", "Root", 1, 1);
    let rv = v(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let (r, _) = search(&root, &[], &anchors, &Table::default(), &Limits::DEFAULT);
    assert_eq!(err(r).reason, NoPath::TargetIsAnchor);
}

#[test]
fn the_deepest_failure_is_kept_whatever_order_the_candidates_came_in() {
    // Two certificates for I. The first has a key usage without keyCertSign (fails at index 0 of its path), the
    // second is a fine CA, but the target was signed by the first's key (fails at index 1 of its path).
    let ta = ca("TA", "TA", 1, 1);
    let bad = Builder::new("TA", "I", 11)
        .with(ext(
            common::ID_BASIC_CONSTRAINTS,
            true,
            &common::basic_constraints(true, None),
        ))
        .with(ext(common::ID_KEY_USAGE, true, &common::key_usage(&[0])))
        .build();
    let good = ca("TA", "I", 12, 2);
    let t = leaf("I", "T", 9);
    let tab = table(&[(&bad, &ta), (&good, &ta), (&t, &bad)]);
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    for pool in [
        vec![bad.clone(), good.clone()],
        vec![good.clone(), bad.clone()],
    ] {
        let (r, tried) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
        let nf = err(r);
        assert_eq!(tried.len(), 2);
        assert_eq!(nf.reason, NoPath::AllFailed);
        assert!(!nf.exhausted);
        let best = nf.best.unwrap();
        assert_eq!(
            best.error,
            Error {
                step: Step::Signature,
                index: 1,
                reason: Reason::SignatureRejected
            }
        );
        assert_eq!(best.candidate.path()[0], good.as_slice());
    }
}

#[test]
fn the_first_of_equally_deep_failures_is_kept() {
    // Two issuers of the same name, neither signed the target: both fail at index 1; the first tried stays.
    let ta = ca("TA", "TA", 1, 1);
    let i1 = ca("TA", "I", 11, 1);
    let i2 = ca("TA", "I", 12, 2);
    let t = leaf("I", "T", 9);
    let tab = table(&[(&i1, &ta), (&i2, &ta)]);
    let pool = vec![i1.clone(), i2];
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let (r, _) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    let best = err(r).best.unwrap();
    assert_eq!(best.candidate.path()[0], i1.as_slice());
}

#[test]
fn the_depth_limit_is_the_lower_of_the_limits_and_the_inputs() {
    // Root <- c1 <- c2 <- c3 <- target: a path of 4 certificates.
    let root = ca("Root", "Root", 1, 1);
    let c1 = ca("Root", "c1", 2, 1);
    let c2 = ca("c1", "c2", 3, 1);
    let c3 = ca("c2", "c3", 4, 1);
    let t = leaf("c3", "T", 9);
    let tab = table(&[(&c1, &root), (&c2, &c1), (&c3, &c2), (&t, &c3)]);
    let pool = vec![c1.clone(), c2.clone(), c3.clone()];
    let rv = v(&root);
    let anchors = [TrustAnchor::from_certificate(&rv)];
    let ok = Limits {
        max_depth: 4,
        ..Limits::DEFAULT
    };
    assert!(search(&t, &pool, &anchors, &tab, &ok).0.is_ok());
    let short = Limits {
        max_depth: 3,
        ..Limits::DEFAULT
    };
    let (r, tried) = search(&t, &pool, &anchors, &tab, &short);
    assert_eq!(err(r).reason, NoPath::TooLong);
    assert_eq!(tried.len(), 0);
    // The caller's own bound on the path (Inputs::max_path_len) applies as well.
    let views: Vec<CertView<'_>> = pool.iter().map(|d| v(d)).collect();
    let mut inputs = Inputs::new(T2027);
    inputs.max_path_len = 3;
    let r = path_build::find(&v(&t), &views, &anchors, &inputs, &Limits::DEFAULT, |_| {
        (Ok::<(), Error>(()), ())
    });
    assert_eq!(err(r).reason, NoPath::TooLong);
    inputs.max_path_len = 4;
    let r = path_build::find(&v(&t), &views, &anchors, &inputs, &Limits::DEFAULT, |_| {
        (Ok::<(), Error>(()), ())
    });
    assert!(r.is_ok());
}

#[test]
fn the_default_depth_is_32_certificates() {
    assert_eq!(Limits::DEFAULT.max_depth, 32);
    assert_eq!(Limits::DEFAULT.max_attempts, 64);
    assert_eq!(Limits::DEFAULT.max_steps, 4096);
    assert_eq!(Limits::default(), Limits::DEFAULT);
    // A chain of 32 is built (it must not be Inputs::max_path_len that cuts it: that is 32 as well), 33 is not.
    for (n, ok) in [(32usize, true), (33, false)] {
        let mut ders: Vec<Vec<u8>> = Vec::new();
        let mut issuer = "Root".to_string();
        ders.push(ca("Root", "Root", 1, 1));
        for i in 1..n {
            let name = format!("c{i}");
            ders.push(ca(&issuer, &name, u8::try_from(i + 1).unwrap(), 1));
            issuer = name;
        }
        let t = leaf(&issuer, "T", 200);
        let pool: Vec<Vec<u8>> = ders[1..].to_vec();
        let rv = v(&ders[0]);
        let anchors = [TrustAnchor::from_certificate(&rv)];
        let views: Vec<CertView<'_>> = pool.iter().map(|d| v(d)).collect();
        let mut inputs = Inputs::new(T2027);
        inputs.max_path_len = 64;
        let r = path_build::find(&v(&t), &views, &anchors, &inputs, &Limits::DEFAULT, |_| {
            (Ok::<(), Error>(()), ())
        });
        assert_eq!(r.is_ok(), ok, "{n} certificates in the path");
        if let Ok(f) = r {
            assert_eq!(f.candidate.certificates.len(), 32);
        }
    }
}

/// `n` certificates named I (one key each) between the target and the anchor, all signed by the anchor key but
/// none by the target's issuer: every candidate path fails.
fn many_issuers(n: u8) -> (Vec<u8>, Vec<u8>, Vec<Vec<u8>>, Table) {
    let ta = ca("TA", "TA", 1, 1);
    let t = leaf("I", "T", 9);
    let mut pool = Vec::new();
    let mut tab = Table::default();
    for k in 0..n {
        let c = ca("TA", "I", 20 + k, k + 1);
        tab.add(&c, &ta);
        pool.push(c);
    }
    (ta, t, pool, tab)
}

#[test]
fn the_number_of_candidate_paths_is_bounded_and_the_bound_is_reported() {
    let (ta, t, pool, tab) = many_issuers(5);
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let limits = Limits {
        max_attempts: 3,
        ..Limits::DEFAULT
    };
    let (r, tried) = search(&t, &pool, &anchors, &tab, &limits);
    let nf = err(r);
    assert_eq!(tried.len(), 3);
    assert_eq!(nf.attempts, 3);
    assert!(nf.exhausted, "a search cut by its budget says so");
    assert_eq!(nf.reason, NoPath::AllFailed);
    // Exactly as many as the budget allows is not exhausted when nothing is left.
    let limits = Limits {
        max_attempts: 5,
        ..Limits::DEFAULT
    };
    let (r, tried) = search(&t, &pool, &anchors, &tab, &limits);
    let nf = err(r);
    assert_eq!(tried.len(), 5);
    assert!(!nf.exhausted);
}

#[test]
fn the_number_of_certificates_entered_is_bounded_and_the_bound_is_reported() {
    // A fan: the target's issuer name has five certificates, none leads anywhere.
    let ta = ca("TA", "TA", 1, 1);
    let t = leaf("I", "T", 9);
    let pool: Vec<Vec<u8>> = (0..5u8).map(|k| ca("Nobody", "I", 20 + k, k + 1)).collect();
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let limits = Limits {
        max_steps: 2,
        ..Limits::DEFAULT
    };
    let (r, _) = search(&t, &pool, &anchors, &Table::default(), &limits);
    let nf = err(r);
    assert_eq!(nf.steps, 2);
    assert!(nf.exhausted);
    assert_eq!(nf.reason, NoPath::Exhausted);
    let (r, _) = search(
        &t,
        &pool,
        &anchors,
        &Table::default(),
        &Limits {
            max_steps: 5,
            ..Limits::DEFAULT
        },
    );
    let nf = err(r);
    assert_eq!(nf.steps, 5);
    assert!(!nf.exhausted);
    assert_eq!(
        nf.reason,
        NoPath::NoIssuer {
            position: 1,
            self_signed: false
        }
    );
}

#[test]
fn certificates_valid_at_the_time_and_cas_are_tried_before_the_others() {
    let ta = ca("TA", "TA", 1, 1);
    // Same name, three kinds: expired, not a CA, a fine CA. The pool lists the fine one last.
    let mut expired = Builder::new("TA", "I", 11).ca(None);
    expired.not_before = utc("200101000000Z");
    expired.not_after = utc("210101000000Z");
    expired.serial = 1;
    let expired = expired.build();
    let mut not_ca = Builder::new("TA", "I", 12);
    not_ca.serial = 2;
    let not_ca = not_ca.build();
    let fine = ca("TA", "I", 13, 3);
    let t = leaf("I", "T", 9);
    let tab = table(&[(&fine, &ta), (&t, &fine)]);
    let pool = vec![expired, not_ca, fine.clone()];
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let (r, tried) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    assert_eq!(ok(r).candidate.path()[0], fine.as_slice());
    assert_eq!(tried.len(), 1);
    // Validity first, then the CA hint: a valid certificate that is no CA is tried before an expired CA, and of two
    // valid ones the CA comes first. (Order of attempts is what is pinned: neither of the first two can validate.)
    let (_, tried) = search(
        &t,
        &[pool[0].clone(), pool[1].clone()],
        &anchors,
        &Table::default(),
        &Limits::DEFAULT,
    );
    assert_eq!(tried[0][0], pool[1]);
    let (_, tried) = search(
        &t,
        &[pool[1].clone(), fine.clone()],
        &anchors,
        &Table::default(),
        &Limits::DEFAULT,
    );
    assert_eq!(tried[0][0], fine);
}

#[test]
fn the_pool_may_hold_the_target_duplicates_and_the_anchors_certificate() {
    let ta = ca("TA", "TA", 1, 1);
    let int = ca("TA", "Int", 2, 1);
    let t = leaf("Int", "T", 3);
    let tab = table(&[(&int, &ta), (&t, &int)]);
    let pool = vec![t.clone(), int.clone(), ta.clone(), int.clone(), t.clone()];
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let inputs = Inputs::new(T2027);
    let views: Vec<CertView<'_>> = pool.iter().map(|d| v(d)).collect();
    let (all, exhausted) =
        path_build::candidates(&v(&t), &views, &anchors, &inputs, &Limits::DEFAULT);
    assert!(!exhausted);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].path(), vec![int.as_slice(), t.as_slice()]);
    let (r, _) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    assert_eq!(ok(r).steps, 1);
}

#[test]
fn candidates_lists_every_path_to_every_anchor_in_the_order_they_would_be_tried() {
    // Two anchors with the same name (a key rollover) and two intermediates: four paths.
    let ta1 = ca("TA", "TA", 1, 1);
    let ta2 = ca("TA", "TA", 2, 1);
    let i1 = ca("TA", "I", 11, 1);
    let i2 = ca("TA", "I", 12, 2);
    let t = leaf("I", "T", 9);
    let pool = vec![i1.clone(), i2.clone()];
    let v1 = v(&ta1);
    let v2 = v(&ta2);
    let anchors = [
        TrustAnchor::from_certificate(&v1),
        TrustAnchor::from_certificate(&v2),
    ];
    let inputs = Inputs::new(T2027);
    let views: Vec<CertView<'_>> = pool.iter().map(|d| v(d)).collect();
    let (all, exhausted) =
        path_build::candidates(&v(&t), &views, &anchors, &inputs, &Limits::DEFAULT);
    assert!(!exhausted);
    let shape: Vec<(usize, &[u8])> = all.iter().map(|c| (c.anchor, c.path()[0])).collect();
    assert_eq!(
        shape,
        vec![
            (0, i1.as_slice()),
            (1, i1.as_slice()),
            (0, i2.as_slice()),
            (1, i2.as_slice())
        ]
    );
    let (few, exhausted) = path_build::candidates(
        &v(&t),
        &views,
        &anchors,
        &inputs,
        &Limits {
            max_attempts: 2,
            ..Limits::DEFAULT
        },
    );
    assert_eq!(few.len(), 2);
    assert!(exhausted);
}

#[test]
fn the_anchor_that_signed_is_the_one_returned_when_there_are_two_of_one_name() {
    let ta1 = ca("TA", "TA", 1, 1);
    let ta2 = ca("TA", "TA", 2, 1);
    let t = leaf("TA", "T", 9);
    let tab = table(&[(&t, &ta2)]);
    let v1 = v(&ta1);
    let v2 = v(&ta2);
    let anchors = [
        TrustAnchor::from_certificate(&v1),
        TrustAnchor::from_certificate(&v2),
    ];
    let (r, tried) = search(&t, &[], &anchors, &tab, &Limits::DEFAULT);
    let found = ok(r);
    assert_eq!(found.candidate.anchor, 1);
    assert_eq!(found.attempts, 2);
    assert_eq!(tried.len(), 2);
}

#[test]
fn a_hostile_pool_of_diamonds_costs_a_bounded_search() {
    // Fourteen levels of two certificates with the same names: 2^14 distinct paths, none reaching an anchor.
    let ta = ca("TA", "TA", 1, 1);
    let mut pool: Vec<Vec<u8>> = Vec::new();
    for level in 0..14u8 {
        for k in 0..2u8 {
            let issuer = if level == 13 {
                "Nobody".to_string()
            } else {
                format!("L{}", level + 1)
            };
            pool.push(ca(&issuer, &format!("L{level}"), 20 + level * 2 + k, k + 1));
        }
    }
    let t = leaf("L0", "T", 9);
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let (r, tried) = search(&t, &pool, &anchors, &Table::default(), &Limits::DEFAULT);
    let nf = err(r);
    assert_eq!(tried.len(), 0);
    assert!(nf.exhausted);
    assert_eq!(nf.reason, NoPath::Exhausted);
    assert_eq!(nf.steps, 4096);
}

#[test]
fn the_deepest_dead_end_is_reported_and_the_first_of_equally_deep_ones() {
    let ta = ca("TA", "TA", 1, 1);
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let t = leaf("I", "T", 9);
    // Two branches below the target: I certified by "Gone1" (a dead end at position 1) and I certified by J, J by
    // "Gone2" (a dead end at position 2). The deepest is reported whichever the pool lists first.
    let shallow = ca("Gone1", "I", 11, 1);
    let i_by_j = ca("J", "I", 12, 2);
    let j = ca("Gone2", "J", 13, 1);
    for pool in [
        vec![shallow.clone(), i_by_j.clone(), j.clone()],
        vec![i_by_j.clone(), j.clone(), shallow.clone()],
    ] {
        let (r, _) = search(&t, &pool, &anchors, &Table::default(), &Limits::DEFAULT);
        assert_eq!(
            err(r).reason,
            NoPath::NoIssuer {
                position: 2,
                self_signed: false
            }
        );
    }
    // Equally deep: a certificate of J certified by "Gone" and a self-issued one with the same key (the same name and
    // key is a loop, so neither leads on): the first dead end stays.
    let a = ca("J", "I", 14, 1);
    let j_gone = ca("Gone", "J", 15, 1);
    let j_self = ca("J", "J", 15, 2);
    let first = vec![a.clone(), j_gone.clone(), j_self.clone()];
    let (r, _) = search(&t, &first, &anchors, &Table::default(), &Limits::DEFAULT);
    assert_eq!(
        err(r).reason,
        NoPath::NoIssuer {
            position: 2,
            self_signed: false
        }
    );
    let second = vec![a, j_self, j_gone];
    let (r, _) = search(&t, &second, &anchors, &Table::default(), &Limits::DEFAULT);
    assert_eq!(
        err(r).reason,
        NoPath::NoIssuer {
            position: 2,
            self_signed: true
        }
    );
}

#[test]
fn the_same_name_with_another_key_is_a_rollover_and_not_a_loop() {
    // CA's new key was certified by CA's old key (RFC 4158 5.2 asks for the pair, not the name): the path has the name
    // CA twice.
    let ta = ca("TA", "TA", 1, 1);
    let old = ca("TA", "CA", 2, 1);
    let new = ca("CA", "CA", 3, 2);
    let t = leaf("CA", "T", 9);
    let tab = table(&[(&old, &ta), (&new, &old), (&t, &new)]);
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let pool = vec![new.clone(), old.clone()];
    let (r, _) = search(&t, &pool, &anchors, &tab, &Limits::DEFAULT);
    let found = ok(r);
    assert_eq!(
        found.candidate.path(),
        vec![old.as_slice(), new.as_slice(), t.as_slice()]
    );
}

#[test]
fn an_anchor_whose_key_identifier_differs_is_still_tried() {
    // Identifiers are hints (RFC 4158 5.3): the anchor's SKI is not the one the target names, and it signed the target.
    let ski = ext(&[2, 5, 29, 14], false, &octets(&[1]));
    let ta = Builder::new("TA", "TA", 1).ca(None).with(ski).build();
    let t = Builder::new("TA", "T", 9).with(aki(&[2])).build();
    let tab = table(&[(&t, &ta)]);
    let tav = v(&ta);
    let anchors = [TrustAnchor::from_certificate(&tav)];
    let (r, _) = search(&t, &[], &anchors, &tab, &Limits::DEFAULT);
    assert_eq!(ok(r).candidate.path(), vec![t.as_slice()]);
}
