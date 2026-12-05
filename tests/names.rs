//! Distinguished name comparison, RFC 5280 7.1 and 7.3, in the ASCII subset the crate supports (owner decision D3).
#![allow(clippy::many_single_char_names)]
mod common;

use certpath::names::{self, NameError};
use common::{CN, DC, IA5, ORG, PRINTABLE, UTF8, attr, name, set};

/// `TeletexString`: a string type RFC 5280 7.1 makes optional and this crate does not transcode.
const TELETEX: u8 = 0x14;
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
    // A value in a string type this crate does not transcode is unsupported when the encodings differ (never a silent
    // mismatch or match), also against ASCII (a non-ASCII character can fold or normalise to an ASCII one) ...
    let c = cn_of(TELETEX, "Caf\u{e9}");
    let d = cn_of(TELETEX, "CAF\u{c9}");
    assert_eq!(names::dn_matches(n(&c), n(&d)), Err(NameError::Unsupported));
    let e = cn_of(UTF8, "Cafe");
    assert_eq!(names::dn_matches(n(&c), n(&e)), Err(NameError::Unsupported));
    // ... and an ASCII-only IA5String is prepared as before, a UTF8String holding non-ASCII text is prepared by the
    // full six steps (`attribute_values_are_prepared_as_stored_values`).
    assert_eq!(
        names::dn_matches(n(&cn_of(IA5, "Test CA")), n(&cn_of(UTF8, "TEST  ca"))),
        Ok(true)
    );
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
    // A non-ASCII label is a U-label and is held as an A-label (RFC 9549 2.4, `names::idna`): it equals its A-label,
    // whatever the case of that, and an upper-case U-label is no IDNA2008 label (no mapping): malformed, not a mismatch.
    assert_eq!(
        names::dn_matches(n(&dc(UTF8, "b\u{fc}cher")), n(&dc(IA5, "XN--bcher-kva"))),
        Ok(true)
    );
    assert_eq!(
        names::dn_matches(n(&dc(UTF8, "b\u{fc}cher")), n(&dc(UTF8, "B\u{dc}CHER"))),
        Err(NameError::Malformed)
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

#[test]
fn attribute_values_are_prepared_as_stored_values() {
    use names::prep::{PrepError, prepare};
    let eq = |x: &[u8], y: &[u8]| names::dn_matches(n(x), n(y));
    let u = |s: &str| cn_of(UTF8, s);
    // RFC 4518 2.6.1 paragraph 3, through the public preparation.
    assert_eq!(prepare("foo bar  "), Ok(" foo  bar ".into()));
    assert_eq!(prepare(" \t "), Ok("  ".into()));
    // Step 2 (map) with B.2 folding, step 3 (NFKC): a composed letter against a letter and a combining mark.
    assert_eq!(eq(&u("Caf\u{e9}"), &u("CAFE\u{301}")), Ok(true));
    assert_eq!(eq(&u("Caf\u{e9}"), &u("Cafe")), Ok(false));
    // B.2 maps U+00DF to two letters; U+1E9E CAPITAL SHARP S is unassigned in Unicode 3.2.
    assert_eq!(eq(&u("Stra\u{df}e"), &u("STRASSE")), Ok(true));
    assert_eq!(eq(&u("\u{1e9e}"), &u("ss")), Err(NameError::Prohibited));
    // NFKC: fullwidth letters, a ligature, the Kelvin sign (also a B.2 entry), a Hangul syllable and its jamo.
    assert_eq!(
        eq(&u("\u{ff34}\u{ff45}\u{ff53}\u{ff54}"), &u("test")),
        Ok(true)
    );
    assert_eq!(eq(&u("o\u{fb03}ce"), &u("office")), Ok(true));
    assert_eq!(eq(&u("\u{212a}elvin"), &u("kelvin")), Ok(true));
    assert_eq!(eq(&u("\u{1112}\u{1161}\u{11ab}"), &u("\u{d55c}")), Ok(true));
    // Step 2: mapped to nothing (soft hyphen, zero width space, a variation selector), separators to SPACE.
    assert_eq!(eq(&u("te\u{ad}s\u{200b}t\u{fe0f}"), &u("test")), Ok(true));
    assert_eq!(eq(&u("a\u{a0}b"), &u("a b")), Ok(true));
    assert_eq!(eq(&u("a\u{2003}\u{3000}b"), &u("a  b")), Ok(true));
    // Step 6: leading, trailing and inner space handling, across string types.
    assert_eq!(
        eq(&cn_of(PRINTABLE, "  Test   CA "), &u("test ca")),
        Ok(true)
    );
    assert_eq!(eq(&cn_of(PRINTABLE, "ab"), &u("a b")), Ok(false));
    // Step 4: a prohibited code point (private use, unassigned, a non-character, U+FFFD) makes the comparison
    // Undefined when the encodings differ, whichever side holds it ...
    for bad in ["\u{e000}", "\u{221}", "\u{fffe}", "\u{fffd}", "\u{f0000}"] {
        let v = u(&format!("x{bad}"));
        assert_eq!(eq(&v, &u("x")), Err(NameError::Prohibited), "{bad:?}");
        assert_eq!(eq(&u("x"), &v), Err(NameError::Prohibited), "{bad:?}");
        assert_eq!(prepare(&format!("x{bad}")), Err(PrepError::Prohibited));
    }
    // ... while identical encodings keep matching, as before the tables existed (module documentation).
    assert_eq!(eq(&u("x\u{e000}"), &u("x\u{e000}")), Ok(true));
    // Step 5: bidirectional characters are ignored, so a right-to-left letter is an ordinary character.
    assert_eq!(eq(&u("\u{5d0}\u{5d1}"), &u("\u{5d0}\u{5d1}")), Ok(true));
    assert_eq!(eq(&u("\u{5d0}a"), &u("a\u{5d0}")), Ok(false));
    // Whole names: the RDN count and order rules are unchanged, and a subtree match uses the same comparison.
    let full = name(&[attr(ORG, UTF8, "Caf\u{e9}"), attr(CN, UTF8, "Root")]);
    let same = name(&[attr(ORG, PRINTABLE, "x"), attr(CN, UTF8, "ROOT")]);
    assert_eq!(eq(&full, &same), Ok(false));
    let same = name(&[attr(ORG, UTF8, "CAFE\u{301}"), attr(CN, UTF8, "ROOT")]);
    assert_eq!(eq(&full, &same), Ok(true));
    let org = name(&[attr(ORG, UTF8, "CAF\u{c9}")]);
    assert_eq!(names::dn_within(n(&full), n(&org)), Ok(true));
    assert_eq!(names::self_issued(n(&full), n(&same)), Ok(true));
    // A value in a type this crate does not transcode stays unsupported unless the encodings are identical.
    assert_eq!(
        eq(&cn_of(TELETEX, "\u{e9}"), &u("\u{e9}")),
        Err(NameError::Unsupported)
    );
    // domainComponent is a label comparison on A-labels (RFC 5280 7.3, RFC 9549 2.4): a U-label that is not valid
    // IDNA2008 (here an upper-case one) is malformed.
    let dc = |s: &str| name(&[attr(DC, UTF8, s)]);
    assert_eq!(eq(&dc("\u{e4}"), &dc("\u{c4}")), Err(NameError::Malformed));
}

#[test]
fn stringprep_tables_have_a_recorded_origin() {
    let data = include_str!("../src/names/unidata.rs");
    let header: Vec<&str> = data.lines().take_while(|l| l.starts_with("//!")).collect();
    let header = header.join("\n");
    assert!(header.contains("Generated by `tools/gen_unidata.py`"));
    let sha = |line: &str| {
        let h = line.split_whitespace().last().unwrap();
        assert!(
            h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()),
            "{line}"
        );
    };
    // The named Unicode release, each input file with its URL and SHA-256, and the two RFC texts.
    for file in [
        "UnicodeData-3.2.0.txt",
        "CompositionExclusions-3.2.0.txt",
        "DerivedNormalizationProps-3.2.0.txt",
    ] {
        let line = header
            .lines()
            .find(|l| l.contains(&format!("https://www.unicode.org/Public/3.2-Update/{file}")))
            .unwrap_or_else(|| panic!("{file} not recorded"));
        sha(line);
    }
    for rfc in ["RFC 3454 (", "RFC 4518 ("] {
        sha(header.lines().find(|l| l.contains(rfc)).unwrap());
    }
    assert!(data.contains("pub const UNICODE_VERSION: &str = \"3.2.0\";"));
    assert_eq!(names::prep::UNICODE_VERSION, "3.2.0");
    // The generator and its notes exist (the table checksum itself is checked by the unit tests of `names::prep`).
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(root.join("tools/gen_unidata.py").is_file());
    let notes = std::fs::read_to_string(root.join("docs/notes/names.md")).unwrap();
    assert!(notes.contains("gen_unidata.py") && notes.contains("3.2.0"));
}

#[test]
fn dns_name_compares_case_insensitively_by_label() {
    use certpath::name_constraints::{MatchError, dns_names_equal, dns_within};
    // RFC 9549 2.3: equality is a case-insensitive exact match on the entire name.
    assert!(dns_names_equal("Www.Example.COM", "www.example.com"));
    assert!(!dns_names_equal("www.example.com", "example.com"));
    assert!(!dns_names_equal("www.example.com", "www.example.com."));
    // Subtrees: label by label, any number of labels added on the left (RFC 5280 4.2.1.10 paragraph 8).
    assert_eq!(
        dns_within("www.host.example.com", "host.example.com"),
        Ok(true)
    );
    assert_eq!(dns_within("host.example.com", "HOST.example.com"), Ok(true));
    assert_eq!(
        dns_within("host1.example.com", "host.example.com"),
        Ok(false)
    );
    assert_eq!(
        dns_within("ahost.example.com", "host.example.com"),
        Ok(false)
    );
    assert_eq!(dns_within("example.com", "host.example.com"), Ok(false));
    // The empty constraint is the root: every name is within it.
    assert_eq!(dns_within("a.b", ""), Ok(true));
    // A label is whole or not at all: a prefix of a label is not a label.
    assert_eq!(dns_within("xample.com", "example.com"), Ok(false));
    // Octets outside the supported alphabet, empty labels and an empty name are malformed, a leading period in the
    // constraint is unsupported; no U-label is converted (the A-label form is the stored form).
    assert_eq!(dns_within("", "example.com"), Err(MatchError::Malformed));
    assert_eq!(dns_within("a..com", "com"), Err(MatchError::Malformed));
    assert_eq!(dns_within("a.com.", "com"), Err(MatchError::Malformed));
    assert_eq!(
        dns_within("b\u{fc}cher.example", "example"),
        Err(MatchError::Malformed)
    );
    assert_eq!(
        dns_within("a.example.com", ".example.com"),
        Err(MatchError::Unsupported)
    );
    assert_eq!(
        dns_within("a.example.com", "exa mple.com"),
        Err(MatchError::Malformed)
    );
    // The A-label form compares as ASCII text.
    assert_eq!(
        dns_within("www.xn--bcher-kva.example", "xn--bcher-kva.example"),
        Ok(true)
    );
    assert_eq!(
        dns_within("www.xn--bcher-kva.example", "XN--BCHER-KVA.example"),
        Ok(true)
    );
}

#[test]
fn rfc822_name_compares_local_exactly_and_host_by_ascii_case() {
    use certpath::name_constraints::{MatchError, rfc822_host, rfc822_names_equal, rfc822_within};
    // RFC 9549 2.5 (replacing RFC 5280 7.5): the local part is an exact match, the host a case-insensitive ASCII match.
    assert_eq!(
        rfc822_names_equal("user@example.com", "user@EXAMPLE.Com"),
        Ok(true)
    );
    assert_eq!(
        rfc822_names_equal("User@example.com", "user@example.com"),
        Ok(false)
    );
    assert_eq!(
        rfc822_names_equal("user@example.com", "user@example.org"),
        Ok(false)
    );
    // A quoted local part may carry an at sign; an unquoted one is not a Mailbox (RFC 5321 4.1.2).
    assert_eq!(
        rfc822_names_equal("\"a@b\"@example.com", "\"a@b\"@example.com"),
        Ok(true)
    );
    assert_eq!(
        rfc822_names_equal("\"a@b\"@example.com", "b@example.com"),
        Ok(false)
    );
    assert_eq!(
        rfc822_names_equal("a@b@example.com", "a@b@example.com"),
        Err(MatchError::Malformed)
    );
    assert_eq!(
        rfc822_names_equal("user", "user@example.com"),
        Err(MatchError::Malformed)
    );
    // The host is what follows the local part.
    assert_eq!(rfc822_host("\"a@b\"@example.com"), Ok("example.com"));
    assert_eq!(rfc822_host("a@b@example.com"), Err(MatchError::Malformed));
    assert_eq!(rfc822_host("user@[192.0.2.1]"), Ok("[192.0.2.1]"));
    assert_eq!(rfc822_host("@example.com"), Err(MatchError::Malformed));
    assert_eq!(rfc822_host("user@"), Err(MatchError::Malformed));
    assert_eq!(rfc822_host("user@a..b"), Err(MatchError::Malformed));
    // Constraint forms: the host, the domain (leading period), and no particular mailbox (RFC 9549 2.2).
    assert_eq!(rfc822_within("u@example.com", "example.com"), Ok(true));
    assert_eq!(rfc822_within("u@a.example.com", "example.com"), Ok(false));
    assert_eq!(rfc822_within("u@a.example.com", ".example.com"), Ok(true));
    assert_eq!(rfc822_within("u@example.com", ".example.com"), Ok(false));
    assert_eq!(
        rfc822_within("u@example.com", "u@example.com"),
        Err(MatchError::Unsupported)
    );
    assert_eq!(
        rfc822_within("u@example.com", ""),
        Err(MatchError::Unsupported)
    );
    assert_eq!(
        rfc822_within("u@example.com", "."),
        Err(MatchError::Malformed)
    );
}

#[test]
fn uri_host_is_extracted_for_constraints() {
    use certpath::name_constraints::{MatchError, uri_host, uri_within};
    let bad = Err(MatchError::NotConstrainable);
    // RFC 3986 3.2: the host follows an optional userinfo and precedes an optional port, within the authority.
    assert_eq!(uri_host("http://example.com/path"), Ok("example.com"));
    assert_eq!(uri_host("http://example.com"), Ok("example.com"));
    assert_eq!(
        uri_host("foo://example.com:8042/over/there?name=ferret#nose"),
        Ok("example.com")
    );
    assert_eq!(
        uri_host("https://user:pw@Host.Example.COM:443?q"),
        Ok("Host.Example.COM")
    );
    assert_eq!(uri_host("a+b-c.d://h.example#f"), Ok("h.example"));
    assert_eq!(uri_host("http://h.example:/x"), Ok("h.example"));
    // No authority, an IP address, a name that is not a fully qualified domain name: not constrainable.
    assert_eq!(uri_host("mailto:u@example.com"), bad);
    assert_eq!(uri_host("urn:a:b"), bad);
    assert_eq!(uri_host("file:///etc/passwd"), bad);
    assert_eq!(uri_host("//example.com/x"), bad);
    assert_eq!(uri_host("example.com"), bad);
    assert_eq!(uri_host("http://192.0.2.1/"), bad);
    assert_eq!(uri_host("http://[::1]:80/"), bad);
    assert_eq!(uri_host("http://[v1.x]/"), bad);
    assert_eq!(uri_host("http://example.com./"), bad);
    assert_eq!(uri_host("http://exa%6dple.com/"), bad);
    assert_eq!(uri_host("http://u@v@example.com/"), bad);
    assert_eq!(uri_host("http://example.com:port/"), bad);
    assert_eq!(uri_host("http://a b.example/"), bad);
    assert_eq!(uri_host("ht tp://example.com/"), bad);
    // The constraint is applied to the host only.
    assert_eq!(
        uri_within("http://www.example.com/x", ".example.com"),
        Ok(true)
    );
    assert_eq!(
        uri_within("http://example.com/x", ".example.com"),
        Ok(false)
    );
    assert_eq!(
        uri_within("http://example.com/www.example.com", "www.example.com"),
        Ok(false)
    );
    assert_eq!(
        uri_within("http://192.0.2.1/", "example.com"),
        Err(MatchError::NotConstrainable)
    );
    assert_eq!(
        uri_within("http://example.com/", ""),
        Err(MatchError::Unsupported)
    );
}

#[test]
fn ip_address_equality_and_cidr_containment() {
    use certpath::name_constraints::{MatchError, ip_addresses_equal, ip_within};
    // Equality: octet for octet, four or sixteen of them.
    assert!(ip_addresses_equal(&[192, 0, 2, 1], &[192, 0, 2, 1]));
    assert!(!ip_addresses_equal(&[192, 0, 2, 1], &[192, 0, 2, 2]));
    assert!(!ip_addresses_equal(&[192, 0, 2, 1], &[0; 16]));
    assert!(ip_addresses_equal(&[7; 16], &[7; 16]));
    assert!(!ip_addresses_equal(&[1, 2, 3], &[1, 2, 3]));
    // RFC 5280 4.2.1.10 paragraph 12: C0 00 02 00 FF FF FF 00 is 192.0.2.0/24.
    let c24 = [0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00];
    assert_eq!(ip_within(&[192, 0, 2, 77], &c24), Ok(true));
    assert_eq!(ip_within(&[192, 0, 3, 77], &c24), Ok(false));
    // Partial octets: /25 and /31.
    let c25 = [10, 0, 0, 128, 255, 255, 255, 128];
    assert_eq!(ip_within(&[10, 0, 0, 200], &c25), Ok(true));
    assert_eq!(ip_within(&[10, 0, 0, 100], &c25), Ok(false));
    // A base with bits outside the mask is judged by the mask.
    let loose = [10, 0, 0, 5, 255, 255, 255, 0];
    assert_eq!(ip_within(&[10, 0, 0, 200], &loose), Ok(true));
    // Families never mix: an IPv4 address is not within an IPv6 constraint and the reverse.
    let mut c6 = vec![0x20, 0x01, 0x0d, 0xb8];
    c6.extend([0u8; 12]);
    c6.extend([0xff; 4]);
    c6.extend([0u8; 12]);
    let mut a6 = [0u8; 16];
    a6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    a6[15] = 9;
    assert_eq!(ip_within(&a6, &c6), Ok(true));
    a6[3] = 0xb9;
    assert_eq!(ip_within(&a6, &c6), Ok(false));
    assert_eq!(ip_within(&[32, 1, 13, 184], &c6), Ok(false));
    assert_eq!(ip_within(&a6, &c24), Ok(false));
    // Lengths and masks: an address of 5 octets, a constraint of 7 or 16, a mask with a hole are errors.
    assert_eq!(
        ip_within(&[1, 2, 3, 4, 5], &c24),
        Err(MatchError::Malformed)
    );
    assert_eq!(
        ip_within(&[1, 2, 3, 4], &c24[..7]),
        Err(MatchError::Malformed)
    );
    assert_eq!(
        ip_within(&[1, 2, 3, 4], &[0; 16]),
        Err(MatchError::Malformed)
    );
    assert_eq!(
        ip_within(&[10, 0, 0, 1], &[10, 0, 0, 0, 255, 0, 255, 0]),
        Err(MatchError::Malformed)
    );
    assert_eq!(
        ip_within(&[10, 0, 0, 1], &[10, 0, 0, 0, 0, 255, 255, 255]),
        Err(MatchError::Malformed)
    );
}
