//! Revocation status as caller data, RFC 5280 6.1.3 (a) (3).
mod common;
#[path = "support/crl_builder.rs"]
mod crl_builder;

use std::cell::RefCell;

use certpath::{CertView, Inputs, Reason, RevocationStatus, Status, Step, validate};
use common::{AcceptAll, Builder, T2027, anchor_from_parts, anchor_of, cn, ext, fixture, spki};

struct Scripted {
    answers: Vec<Status>,
    asked: RefCell<Vec<(usize, i64, Vec<u8>)>>,
}

impl RevocationStatus for Scripted {
    fn status(&self, index: usize, certificate: &CertView<'_>, time: i64) -> Status {
        self.asked
            .borrow_mut()
            .push((index, time, certificate.der().to_vec()));
        self.answers[index]
    }
}

#[test]
fn caller_status_is_consulted_per_certificate() {
    let root = fixture("root");
    let (int, leaf) = (fixture("int-ca"), fixture("leaf"));
    let anchor = anchor_of(&root);
    let run_with = |answers: Vec<Status>| {
        let s = Scripted {
            answers,
            asked: RefCell::default(),
        };
        let r = validate(&[&int, &leaf], &anchor, &Inputs::new(T2027), &AcceptAll, &s);
        (r.map(|_| ()), s.asked.into_inner())
    };
    // Asked once for each certificate, in path order, with the validation time and the certificate itself.
    let (r, asked) = run_with(vec![Status::NotRevoked, Status::NotRevoked]);
    assert!(r.is_ok());
    assert_eq!(asked.len(), 2);
    assert_eq!((asked[0].0, asked[0].1, &asked[0].2), (0, T2027, &int));
    assert_eq!((asked[1].0, asked[1].1, &asked[1].2), (1, T2027, &leaf));
    // Revoked fails the path at that certificate; the remaining certificates are not asked.
    let (r, asked) = run_with(vec![Status::Revoked, Status::NotRevoked]);
    let e = r.unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Revocation, 0, Reason::Revoked)
    );
    assert_eq!(asked.len(), 1);
    let (r, _) = run_with(vec![Status::NotRevoked, Status::Revoked]);
    assert_eq!(r.unwrap_err().index, 1);
    // Unknown is a failure of its own, distinct from Revoked.
    let (r, _) = run_with(vec![Status::NotRevoked, Status::Unknown]);
    let e = r.unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Revocation, 1, Reason::RevocationUnknown)
    );
    assert_ne!(Reason::Revoked, Reason::RevocationUnknown);
}

fn chain_with_leaf_exts(leaf_exts: Vec<Vec<u8>>, int_exts: Vec<Vec<u8>>) -> (Vec<u8>, Vec<u8>) {
    let mut int = Builder::new("Root", "Int", 2).ca(None);
    for e in int_exts {
        int = int.with(e);
    }
    let mut leaf = Builder::new("Int", "Leaf", 3);
    for e in leaf_exts {
        leaf = leaf.with(e);
    }
    (int.build(), leaf.build())
}

/// Run `validate` over Int and Leaf with answers per index; returns the result and the indices asked.
fn run_scripted(
    int: &[u8],
    leaf: &[u8],
    answers: Vec<Status>,
) -> (Result<(), certpath::Error>, Vec<usize>) {
    let (n, k) = (cn("Root"), spki(1));
    let anchor = anchor_from_parts(&n, &k);
    let s = Scripted {
        answers,
        asked: RefCell::default(),
    };
    let r = validate(&[int, leaf], &anchor, &Inputs::new(T2027), &AcceptAll, &s);
    (
        r.map(|_| ()),
        s.asked.into_inner().into_iter().map(|a| a.0).collect(),
    )
}

#[test]
fn norevavail_and_ocsp_nocheck_skip_the_status_check() {
    use crl_builder::{ID_CE_NO_REV_AVAIL, ID_OCSP_NOCHECK, null_value};
    let revoked = vec![Status::NotRevoked, Status::Revoked];
    for arcs in [ID_CE_NO_REV_AVAIL, ID_OCSP_NOCHECK] {
        // The leaf carries the extension with the NULL value: the lookup is not asked about it, so a
        // "revoked" answer for it is never seen and the path validates.
        let (int, leaf) = chain_with_leaf_exts(vec![ext(arcs, false, &null_value())], vec![]);
        let (r, asked) = run_scripted(&int, &leaf, revoked.clone());
        assert!(r.is_ok(), "{arcs:?}: {r:?}");
        assert_eq!(asked, vec![0], "{arcs:?}");
        // The same leaf without the extension is asked and fails.
        let (int, plain) = chain_with_leaf_exts(vec![], vec![]);
        let (r, asked) = run_scripted(&int, &plain, revoked.clone());
        assert_eq!(r.unwrap_err().reason, Reason::Revoked);
        assert_eq!(asked, vec![0, 1]);
        // A value other than NULL is not the extension: checked as usual.
        let (int, bad) = chain_with_leaf_exts(vec![ext(arcs, false, &[0x05, 0x01, 0x00])], vec![]);
        let (r, asked) = run_scripted(&int, &bad, revoked.clone());
        assert_eq!(r.unwrap_err().reason, Reason::Revoked, "{arcs:?}");
        assert_eq!(asked, vec![0, 1]);
        // A CA certificate must not carry noRevAvail (RFC 9608 2): the skip is not honoured for one.
        let (int, leaf) = chain_with_leaf_exts(vec![], vec![ext(arcs, false, &null_value())]);
        let (r, asked) = run_scripted(&int, &leaf, vec![Status::Revoked, Status::NotRevoked]);
        assert_eq!(r.unwrap_err().index, 0, "{arcs:?}");
        assert_eq!(asked, vec![0]);
    }
}

#[test]
fn ocsp_record_is_current_inside_its_window() {
    use certpath::{OcspRecord, OcspStatus};
    let rec = |this_update, next_update, max_age| OcspRecord {
        certificate: &[],
        status: OcspStatus::Good,
        this_update,
        next_update,
        max_age,
    };
    let t = 1000;
    // thisUpdate and nextUpdate bound the interval, inclusive at both ends.
    assert_eq!(rec(t, Some(t), None).status_at(t), OcspStatus::Good);
    assert_eq!(rec(t - 5, Some(t + 5), None).status_at(t), OcspStatus::Good);
    assert_eq!(
        rec(t + 1, Some(t + 5), None).status_at(t),
        OcspStatus::Unknown
    );
    assert_eq!(
        rec(t - 5, Some(t - 1), None).status_at(t),
        OcspStatus::Unknown
    );
    // Without nextUpdate the caller's window decides, and without one the answer is not used.
    assert_eq!(rec(t - 10, None, Some(10)).status_at(t), OcspStatus::Good);
    assert_eq!(
        rec(t - 11, None, Some(10)).status_at(t),
        OcspStatus::Unknown
    );
    assert_eq!(rec(t - 1, None, None).status_at(t), OcspStatus::Unknown);
    assert_eq!(rec(t + 1, None, Some(10)).status_at(t), OcspStatus::Unknown);
    // nextUpdate takes precedence over the window.
    assert_eq!(
        rec(t - 50, Some(t + 1), Some(10)).status_at(t),
        OcspStatus::Good
    );
    // The status itself passes through while current.
    let revoked = OcspRecord {
        status: OcspStatus::Revoked,
        ..rec(t, Some(t), None)
    };
    assert_eq!(revoked.status_at(t), OcspStatus::Revoked);
    assert_eq!(revoked.status_at(t + 1), OcspStatus::Unknown);
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: ocsp response parsing and verification"]
fn ocsp_responses_are_parsed_and_verified() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}
