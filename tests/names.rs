//! Distinguished name comparison, RFC 5280 7.1 and 7.3, in the ASCII subset the crate supports (owner decision D3).
#![allow(clippy::many_single_char_names)]
mod common;

use certpath::names::{self, NameError};
use common::{CN, DC, IA5, ORG, PRINTABLE, UTF8, attr, name, set};
use x509kit::{Name, Policy};

fn n(der: &[u8]) -> Name<'_> {
    Name::decode(der, &Policy::STRICT).unwrap()
}

fn cn_of(tag: u8, text: &str) -> Vec<u8> {
    name(&[attr(CN, tag, text)])
}

#[test]
fn ascii_attribute_values_are_prepared() {
    let p = |s: &str| names::prepare_ascii(s).map(|v| String::from_utf8(v).unwrap());
    // RFC 4518 2.6.1 paragraph 3: "foo<SPACE>bar<SPACE><SPACE>" prepares to "<SPACE>foo<SPACE><SPACE>bar<SPACE>".
    assert_eq!(p("foo bar  ").as_deref(), Some(" foo  bar "));
    // No non-space character: exactly two spaces (also for the empty string and after mapping controls to space).
    assert_eq!(p("").as_deref(), Some("  "));
    assert_eq!(p("   ").as_deref(), Some("  "));
    assert_eq!(p("\t\r\n").as_deref(), Some("  "));
    // Map (RFC 4518 2.2): case fold (RFC 3454 B.2), TAB to SPACE, other controls to nothing.
    assert_eq!(p("Test CA").as_deref(), Some(" test  ca "));
    assert_eq!(p("a\tb").as_deref(), Some(" a  b "));
    assert_eq!(p("a\u{1}b\u{7f}").as_deref(), Some(" ab "));
    // Runs of spaces inside become exactly two; leading and trailing runs become one.
    assert_eq!(p("  a   b  ").as_deref(), Some(" a  b "));
    // Not ASCII: the tables are not here, so there is no answer, not a wrong one.
    assert_eq!(p("caf\u{e9}"), None);
    // Compared as stored values of any DirectoryString type: UTF8String against PrintableString, case and spaces.
    let a = cn_of(UTF8, "Test  CA");
    let b = cn_of(PRINTABLE, " test ca");
    assert_eq!(names::dn_matches(n(&a), n(&b)), Ok(true));
    // A non-ASCII value that is not byte-identical is unsupported (never a silent mismatch or match) ...
    let c = cn_of(UTF8, "Caf\u{e9}");
    let d = cn_of(UTF8, "CAF\u{c9}");
    assert_eq!(names::dn_matches(n(&c), n(&d)), Err(NameError::Unsupported));
    // ... and also against ASCII (a non-ASCII character can fold or normalise to an ASCII one).
    let e = cn_of(UTF8, "Cafe");
    assert_eq!(names::dn_matches(n(&c), n(&e)), Err(NameError::Unsupported));
    // Identical encodings match whatever they hold.
    assert_eq!(names::dn_matches(n(&c), n(&c)), Ok(true));
}

#[test]
fn dn_matches_by_rdn_count_order_and_attributes() {
    let ab = name(&[attr(ORG, PRINTABLE, "Acme"), attr(CN, PRINTABLE, "Root")]);
    let ba = name(&[attr(CN, PRINTABLE, "Root"), attr(ORG, PRINTABLE, "Acme")]);
    let a_only = name(&[attr(ORG, PRINTABLE, "Acme")]);
    // Same RDNs in the same order, with case and space differences.
    let ab_case = name(&[attr(ORG, UTF8, "ACME"), attr(CN, PRINTABLE, " root ")]);
    assert_eq!(names::dn_matches(n(&ab), n(&ab_case)), Ok(true));
    // The order of RDNs matters (RFC 5280 7.1).
    assert_eq!(names::dn_matches(n(&ab), n(&ba)), Ok(false));
    // The count matters.
    assert_eq!(names::dn_matches(n(&ab), n(&a_only)), Ok(false));
    // The attribute type matters: the same value under another type does not match.
    let other_type = name(&[attr(CN, PRINTABLE, "Acme"), attr(CN, PRINTABLE, "Root")]);
    assert_eq!(names::dn_matches(n(&ab), n(&other_type)), Ok(false));
    // A different value does not match, even by one character.
    let near = name(&[attr(ORG, PRINTABLE, "Acmf"), attr(CN, PRINTABLE, "Root")]);
    assert_eq!(names::dn_matches(n(&ab), n(&near)), Ok(false));
    // A multi-valued RDN matches when each attribute has a match and the counts are equal.
    let multi = |cn: &str, org: &str| {
        common::seq(&[&set(&[
            &attr(CN, PRINTABLE, cn),
            &attr(ORG, PRINTABLE, org),
        ])])
    };
    assert_eq!(
        names::dn_matches(n(&multi("A", "B")), n(&multi("a", " b"))),
        Ok(true)
    );
    assert_eq!(
        names::dn_matches(n(&multi("A", "B")), n(&multi("a", "c"))),
        Ok(false)
    );
    let single = common::seq(&[&set(&[&attr(CN, PRINTABLE, "A")])]);
    assert_eq!(
        names::dn_matches(n(&multi("A", "B")), n(&single)),
        Ok(false)
    );
    // The counts must be equal in both directions: every attribute of the smaller RDN is in the larger one.
    assert_eq!(
        names::dn_matches(n(&single), n(&multi("A", "B"))),
        Ok(false)
    );
}

#[test]
fn self_issued_is_decided_by_dn_match() {
    let subject = cn_of(PRINTABLE, "Key Rollover CA");
    let same_by_rule = cn_of(UTF8, "key  rollover ca");
    let different = cn_of(PRINTABLE, "Key Rollover CA 2");
    assert_eq!(names::self_issued(n(&subject), n(&same_by_rule)), Ok(true));
    assert_eq!(names::self_issued(n(&subject), n(&different)), Ok(false));
    // Not a byte comparison: these encodings differ but are the same name.
    assert_ne!(subject, same_by_rule);
}

#[test]
fn domain_component_compares_case_insensitively() {
    let dc = |tag: u8, label: &str| name(&[attr(DC, tag, label), attr(CN, PRINTABLE, "x")]);
    // RFC 5280 7.3: case-insensitive exact match of the label: internal spaces are not compressed.
    assert_eq!(
        names::dn_matches(n(&dc(IA5, "Example")), n(&dc(IA5, "EXAMPLE"))),
        Ok(true)
    );
    assert_eq!(
        names::dn_matches(n(&dc(IA5, "a b")), n(&dc(IA5, "a  b"))),
        Ok(false)
    );
    // Whereas a DirectoryString attribute compresses them.
    assert_eq!(
        names::dn_matches(n(&cn_of(PRINTABLE, "a b")), n(&cn_of(PRINTABLE, "a  b"))),
        Ok(true)
    );
    // Leading and trailing spaces are significant in a label.
    assert_eq!(
        names::dn_matches(n(&dc(IA5, " a")), n(&dc(IA5, "a"))),
        Ok(false)
    );
    // Non-ASCII labels (a U-label) are not converted: unsupported unless identical.
    assert_eq!(
        names::dn_matches(n(&dc(UTF8, "b\u{fc}cher")), n(&dc(UTF8, "B\u{dc}CHER"))),
        Err(NameError::Unsupported)
    );
}

#[test]
fn dn_within_subtree_ignores_trailing_rdns() {
    let base = name(&[attr(ORG, PRINTABLE, "Acme")]);
    let deeper = name(&[attr(ORG, PRINTABLE, "ACME"), attr(CN, PRINTABLE, "Host")]);
    let elsewhere = name(&[attr(ORG, PRINTABLE, "Other"), attr(CN, PRINTABLE, "Host")]);
    assert_eq!(names::dn_within(n(&deeper), n(&base)), Ok(true));
    assert_eq!(names::dn_within(n(&base), n(&base)), Ok(true));
    // A DN with fewer RDNs than the subtree is not within it.
    assert_eq!(names::dn_within(n(&base), n(&deeper)), Ok(false));
    assert_eq!(names::dn_within(n(&elsewhere), n(&base)), Ok(false));
    // Only trailing RDNs are ignored: the match is on the leading ones.
    let trailing_match = name(&[attr(CN, PRINTABLE, "Host"), attr(ORG, PRINTABLE, "Acme")]);
    assert_eq!(names::dn_within(n(&trailing_match), n(&base)), Ok(false));
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: attribute values are prepared as stored values"]
fn attribute_values_are_prepared_as_stored_values() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: stringprep tables have a recorded origin"]
fn stringprep_tables_have_a_recorded_origin() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: dns name compares case insensitively by label"]
fn dns_name_compares_case_insensitively_by_label() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: rfc822 name compares local exactly and host by ascii case"]
fn rfc822_name_compares_local_exactly_and_host_by_ascii_case() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: uri host is extracted for constraints"]
fn uri_host_is_extracted_for_constraints() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: ip address equality and cidr containment"]
fn ip_address_equality_and_cidr_containment() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}
