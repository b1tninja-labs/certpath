//! The validity period against the caller's time, and the time forms RFC 5280 4.1.2.5 allows.
mod common;

use certpath::validity::{self, Outside};
use certpath::{CertView, Reason, Step};
use common::{AcceptAll, Builder, T2027, anchor_of, generalized, run, utc};
use x509kit::{Policy, Time, TimeKind, Validity};

fn t(unix: i64) -> Time<'static> {
    Time {
        kind: TimeKind::Utc,
        content: b"",
        unix,
    }
}

#[test]
fn period_is_inclusive_at_both_ends() {
    let v = Validity {
        not_before: t(1000),
        not_after: t(2000),
    };
    assert_eq!(validity::check(&v, 999), Err(Outside::NotYetValid));
    assert_eq!(validity::check(&v, 1000), Ok(()));
    assert_eq!(validity::check(&v, 1500), Ok(()));
    assert_eq!(validity::check(&v, 2000), Ok(()));
    assert_eq!(validity::check(&v, 2001), Err(Outside::Expired));
    // The same through the entry point, on certificates built with those exact instants (2027-01-01T00:00:00Z is
    // the notBefore, T2027 + 3600 the notAfter).
    let anchor_der = Builder::new("R", "Anchor", 1).build();
    let anchor = anchor_of(&anchor_der);
    let mut b = Builder::new("Anchor", "Leaf", 2);
    b.not_before = utc("270101000000Z");
    b.not_after = utc("270101010000Z");
    let der = b.build();
    let at = |time| run(&[&der], &anchor, time, &AcceptAll);
    assert_eq!(at(T2027 - 1).unwrap_err().reason, Reason::NotYetValid);
    assert!(at(T2027).is_ok());
    assert!(at(T2027 + 3600).is_ok());
    let e = at(T2027 + 3601).unwrap_err();
    assert_eq!((e.step, e.reason), (Step::Validity, Reason::Expired));
}

#[test]
fn utc_and_generalized_time_are_read_per_the_profile() {
    let unix = |nb: Vec<u8>| {
        let mut b = Builder::new("A", "B", 1);
        b.not_before = nb;
        let der = b.build();
        CertView::read(&der, &Policy::STRICT).map(|v| v.validity().not_before.unix)
    };
    // YY at or above 50 is 19YY, below 50 is 20YY (RFC 5280 4.1.2.5.1, read 2026-12-04).
    assert_eq!(unix(utc("500101000000Z")), Ok(-631_152_000)); // 1950-01-01
    assert_eq!(unix(utc("491231235959Z")), Ok(2_524_607_999)); // 2049-12-31T23:59:59Z
    assert_eq!(unix(utc("000101000000Z")), Ok(946_684_800)); // 2000-01-01
    assert_eq!(unix(generalized("20500101000000Z")), Ok(2_524_608_000));
    assert_eq!(unix(generalized("19500101000000Z")), Ok(-631_152_000));
    // Offsets, a missing seconds field, fractions and a missing Z are refused at read.
    for bad in [
        utc("2601010000Z"),
        utc("260101000000+0100"),
        utc("260101000000"),
        generalized("20260101000000.5Z"),
        generalized("20260101000000+0100"),
    ] {
        assert!(unix(bad.clone()).is_err(), "{bad:?}");
    }
}

#[test]
fn the_no_well_defined_expiration_date_is_ordinary() {
    let anchor_der = Builder::new("R", "Anchor", 1).build();
    let anchor = anchor_of(&anchor_der);
    let mut b = Builder::new("Anchor", "Leaf", 2);
    b.not_after = generalized("99991231235959Z");
    let der = b.build();
    assert!(run(&[&der], &anchor, T2027, &AcceptAll).is_ok());
    assert!(run(&[&der], &anchor, 253_402_300_799, &AcceptAll).is_ok()); // the instant itself
    assert_eq!(
        run(&[&der], &anchor, 253_402_300_800, &AcceptAll)
            .unwrap_err()
            .reason,
        Reason::Expired
    );
}
