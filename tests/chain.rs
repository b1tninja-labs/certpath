//! Issuer chaining, RFC 5280 6.1.3 (a) (4) and 6.1.4 (c).
#![allow(clippy::many_single_char_names)]
mod common;

use certpath::{Reason, Step};
use common::{AcceptAll, Builder, CN, PRINTABLE, T2027, UTF8, anchor_of, attr, name, run};

fn with_names(issuer: Vec<u8>, subject: Vec<u8>, fill: u8) -> Vec<u8> {
    let mut b = Builder::new("x", "y", fill).ca(None);
    b.issuer = issuer;
    b.subject = subject;
    b.build()
}

#[test]
fn issuer_must_equal_the_working_issuer_name() {
    let anchor_der = with_names(
        name(&[attr(CN, PRINTABLE, "Elsewhere")]),
        name(&[attr(CN, PRINTABLE, "Test CA")]),
        1,
    );
    let anchor = anchor_of(&anchor_der);
    // The first certificate's issuer equals the anchor's name by the 7.1 match (type, case and spaces differ).
    let a = with_names(
        name(&[attr(CN, UTF8, "  TEST  ca ")]),
        name(&[attr(CN, PRINTABLE, "Intermediate")]),
        2,
    );
    // The second chains to the first certificate's subject, which becomes the working issuer name.
    let b = with_names(
        name(&[attr(CN, UTF8, "INTERMEDIATE")]),
        name(&[attr(CN, PRINTABLE, "Leaf")]),
        3,
    );
    assert!(run(&[&a, &b], &anchor, T2027, &AcceptAll).is_ok());
    // A second certificate that still names the anchor does not chain: the working name moved on.
    let c = with_names(
        name(&[attr(CN, PRINTABLE, "Test CA")]),
        name(&[attr(CN, PRINTABLE, "Leaf")]),
        3,
    );
    let e = run(&[&a, &c], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::IssuerName, 1, Reason::IssuerMismatch)
    );
    // A first certificate that does not name the anchor.
    let d = with_names(
        name(&[attr(CN, PRINTABLE, "Test CA 2")]),
        name(&[attr(CN, PRINTABLE, "Intermediate")]),
        2,
    );
    let e = run(&[&d, &b], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::IssuerName, 0, Reason::IssuerMismatch)
    );
    // A UTF8String with non-ASCII text is prepared (RFC 4518) and decided: here a mismatch.
    let decided = with_names(
        name(&[attr(CN, UTF8, "T\u{e9}st")]),
        name(&[attr(CN, PRINTABLE, "Intermediate")]),
        2,
    );
    let e = run(&[&decided], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.reason),
        (Step::IssuerName, Reason::IssuerMismatch)
    );
    // A name outside the supported comparison subset (a TeletexString) is a distinct failure, never a match or a
    // mismatch.
    let u = with_names(
        name(&[attr(CN, 0x14, "T\u{e9}st")]),
        name(&[attr(CN, PRINTABLE, "Intermediate")]),
        2,
    );
    let e = run(&[&u], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.reason),
        (Step::IssuerName, Reason::NameComparisonUnsupported)
    );
}
