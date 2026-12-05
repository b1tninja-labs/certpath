//! Revocation status as caller data, RFC 5280 6.1.3 (a) (3).
mod common;

use std::cell::RefCell;

use certpath::{CertView, Inputs, Reason, RevocationStatus, Status, Step, validate};
use common::{AcceptAll, T2027, anchor_of, fixture};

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

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: norevavail and ocsp nocheck skip the status check"]
fn norevavail_and_ocsp_nocheck_skip_the_status_check() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}
