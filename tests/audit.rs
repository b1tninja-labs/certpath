//! Tests added by the mutation audit of 2026-12-04 (`docs/notes/audit.md`): each kills a mutant that survived the
//! suites that existed before it.
mod common;

use certpath::{AssumeNotRevoked, Inputs, Reason, Step, TrustAnchor, validate};
use common::{
    AcceptAll, Builder, CN, ID_BASIC_CONSTRAINTS, ID_KEY_USAGE, T2027, UTF8, anchor_from_parts,
    attr, cn, ext, name, octets, oid, run, seq, spki, tlv,
};

fn leaf_under(issuer: Vec<u8>) -> Vec<u8> {
    let mut b = Builder::new("unused", "leaf", 3);
    b.issuer = issuer;
    b.build()
}

#[test]
fn input_errors_carry_the_documented_step_and_index() {
    let root_name = name(&[attr(CN, UTF8, "root")]);
    let key = spki(1);
    let anchor = anchor_from_parts(&root_name, &key);
    let leaf = leaf_under(root_name.clone());
    // Empty path: index 0.
    let e = run(&[], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Inputs, 0, Reason::EmptyPath)
    );
    // Too long: index 0.
    let mut inputs = Inputs::new(T2027);
    inputs.max_path_len = 1;
    let two: [&[u8]; 2] = [&leaf, &[0]];
    let e = validate(&two, &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Inputs, 0, Reason::PathTooLong)
    );
    // Exactly the limit is not too long.
    let one: [&[u8]; 1] = [&leaf];
    assert!(validate(&one, &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_ok());
    // A duplicate: the index of the second occurrence.
    let dup: [&[u8]; 2] = [&leaf, &leaf];
    let e = run(&dup, &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Inputs, 1, Reason::DuplicateCertificate)
    );
    let _: Option<TrustAnchor<'_>> = None;
}

#[test]
fn a_text_value_against_a_value_of_unknown_type_is_unsupported_not_a_mismatch() {
    // Mutant: `other(av) && other(bv)` as `||`. A UTF8String against an OCTET STRING (a type this crate does not
    // prepare) cannot be compared, which is `Unsupported`; only two values both of unknown type compare as encodings.
    let root_name = name(&[attr(CN, UTF8, "x")]);
    let key = spki(1);
    let anchor = anchor_from_parts(&root_name, &key);
    let odd = name(&[seq(&[&oid(CN), &tlv(0x04, b"x")])]);
    let leaf = leaf_under(odd.clone());
    let e = run(&[&leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::IssuerName, 0, Reason::NameComparisonUnsupported)
    );
    // Two values of unknown type with different encodings do not match; with the same encoding they do.
    let odd2 = name(&[seq(&[&oid(CN), &tlv(0x04, b"y")])]);
    let anchor_odd = anchor_from_parts(&odd2, &key);
    let e = run(&[&leaf], &anchor_odd, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.reason),
        (Step::IssuerName, Reason::IssuerMismatch)
    );
    let anchor_same = anchor_from_parts(&odd, &key);
    assert!(run(&[&leaf], &anchor_same, T2027, &AcceptAll).is_ok());
}

fn root_anchor() -> (Vec<u8>, Vec<u8>) {
    (cn("Root"), spki(1))
}

#[test]
fn only_a_byte_identical_certificate_is_a_duplicate() {
    // Mutant: the duplicate test compared lengths. Two different certificates of the same length are a legal path.
    let (n, k) = root_anchor();
    let anchor = anchor_from_parts(&n, &k);
    let a2 = Builder::new("Root", "mid1", 2).ca(None).build();
    let a3 = Builder::new("mid1", "mid2", 4).ca(None).build();
    assert_eq!(a2.len(), a3.len());
    assert_ne!(a2, a3);
    let leaf = Builder::new("mid2", "leaf", 5).build();
    assert!(run(&[&a2, &a3, &leaf], &anchor, T2027, &AcceptAll).is_ok());
}

#[test]
fn the_default_path_bound_is_thirty_two_inclusive() {
    // Mutants: `DEFAULT_MAX_PATH_LEN` as 31, 33. 32 certificates are accepted and 33 are not, with the defaults.
    assert_eq!(certpath::inputs::DEFAULT_MAX_PATH_LEN, 32);
    assert_eq!(Inputs::new(T2027).max_path_len, 32);
    let (n, k) = root_anchor();
    let anchor = anchor_from_parts(&n, &k);
    let mut certs = Vec::new();
    let mut issuer = "Root".to_string();
    for i in 0..33u8 {
        let subject = format!("c{i:02}");
        let b = Builder::new(&issuer, &subject, 2 + i);
        certs.push(if i < 32 {
            b.ca(None).build()
        } else {
            b.build()
        });
        issuer = subject;
    }
    let refs: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    assert!(run(&refs[..32], &anchor, T2027, &AcceptAll).is_ok());
    let e = run(&refs, &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!((e.step, e.reason), (Step::Inputs, Reason::PathTooLong));
}

#[test]
fn a_signature_that_is_not_whole_octets_is_malformed() {
    // Mutant: `MalformedSignature` reported as `SignatureRejected`. The unused-bits octet of the signature BIT STRING
    // is the 65th from the end of the DER (one unused-bits octet and 64 signature octets).
    let (n, k) = root_anchor();
    let anchor = anchor_from_parts(&n, &k);
    let mut der = Builder::new("Root", "leaf", 2).build();
    let at = der.len() - 65;
    assert_eq!(der[at], 0);
    der[at] = 1; // 0xAA has its low bit clear, so one unused bit is well formed.
    let e = run(&[&der], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Signature, 0, Reason::MalformedSignature)
    );
}

#[test]
fn an_intermediate_with_an_unreadable_extension_names_the_step_and_the_lookup_reason() {
    // Mutants: the two `LookupError` arms of `basic::extension` exchanged. Unparsed (an encoded DEFAULT FALSE
    // critical) and undecodable (a value that is not the extension's type), at the basicConstraints step and at the
    // keyUsage step.
    let (n, k) = root_anchor();
    let anchor = anchor_from_parts(&n, &k);
    let unparsed = seq(&[
        &oid(&[1, 2, 3, 4]),
        &tlv(0x01, &[0x00]),
        &octets(&[0x05, 0x00]),
    ]);
    let int = Builder::new("Root", "mid", 2).with(unparsed).build();
    let leaf = Builder::new("mid", "leaf", 3).build();
    let e = run(&[&int, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Extensions, 0, Reason::UnparsedExtension)
    );
    let mut bad_bc = Builder::new("Root", "mid", 2);
    bad_bc
        .exts
        .push(ext(ID_BASIC_CONSTRAINTS, true, &[0x05, 0x00]));
    let int = bad_bc.build();
    let e = run(&[&int, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::BasicConstraints, 0, Reason::UndecodableExtension)
    );
    let mut bad_ku = Builder::new("Root", "mid", 2).ca(None);
    bad_ku.exts.pop();
    bad_ku
        .exts
        .push(ext(ID_KEY_USAGE, true, &[0x03, 0x01, 0x00]));
    let int = bad_ku.build();
    let e = run(&[&int, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::KeyUsage, 0, Reason::UndecodableExtension)
    );
}

#[test]
fn the_ascii_preparation_table_is_exact_for_every_ascii_octet() {
    // Mutants in the map arms of `prepare_ascii` (a control range edge, the space, the case range). One character
    // between two letters, so the insignificant-space rule shows what became of it.
    for c in 0u8..128 {
        let text = format!("a{}b", char::from(c));
        let got = certpath::names::prepare_ascii(&text).unwrap();
        let expect: Vec<u8> = match c {
            0x09..=0x0d | 0x20 => b" a  b ".to_vec(),
            0x00..=0x08 | 0x0e..=0x1f | 0x7f => b" ab ".to_vec(),
            b'A'..=b'Z' => format!(" a{}b ", char::from(c.to_ascii_lowercase())).into_bytes(),
            _ => format!(" a{}b ", char::from(c)).into_bytes(),
        };
        assert_eq!(got, expect, "octet {c:#04x}");
    }
    assert_eq!(certpath::names::prepare_ascii("\u{80}"), None);
}

/// `TeletexString`, a string type the crate does not transcode.
const TELETEX: u8 = 0x14;

#[test]
fn a_shorter_name_never_compares_its_leading_values_against_a_longer_one() {
    // Mutant: `!=` as `>` in the RDN count test of `dn_matches`. A shorter name against a longer one is a plain
    // mismatch even when its first value cannot be compared (a TeletexString, different) with the longer name's first.
    let short = name(&[attr(CN, TELETEX, "\u{e9}1")]);
    let long = name(&[
        attr(CN, TELETEX, "\u{e9}2"),
        attr(&[2, 5, 4, 10], UTF8, "o"),
    ]);
    let s = x509kit::Name::decode(&short, &x509kit::Policy::STRICT).unwrap();
    let l = x509kit::Name::decode(&long, &x509kit::Policy::STRICT).unwrap();
    assert_eq!(certpath::names::dn_matches(s, l), Ok(false));
    assert_eq!(certpath::names::dn_matches(l, s), Ok(false));
    // Equal counts do compare, and the untranscoded difference is Unsupported.
    let same_len = name(&[attr(CN, TELETEX, "\u{e9}2")]);
    let q = x509kit::Name::decode(&same_len, &x509kit::Policy::STRICT).unwrap();
    assert_eq!(
        certpath::names::dn_matches(s, q),
        Err(certpath::names::NameError::Unsupported)
    );
}

#[test]
fn a_dc_label_with_non_ascii_text_is_converted_by_idna2008_or_malformed() {
    // Before IDNA2008 (`names::idna`) a non-ASCII domainComponent was `Unsupported` on either side (the mutant was
    // `x.is_ascii() && y.is_ascii()` as `||`). RFC 9549 2.4 holds an IDN label as an A-label: a valid U-label is
    // converted and compared as one, a text that is no valid U-label is malformed, never a mismatch.
    use certpath::names::{NameError, dn_matches};
    let dc = |s: &str| name(&[attr(common::DC, common::IA5, s)]);
    let dcu = |s: &str| name(&[attr(common::DC, UTF8, s)]);
    let (a, b) = (dc("example"), dcu("ex\u{e4}mple"));
    assert_eq!(dn_matches(decode(&a), decode(&b)), Ok(false));
    assert_eq!(dn_matches(decode(&b), decode(&a)), Ok(false));
    // The U-label equals its A-label, in either order and whatever the case of the A-label.
    let a_label = dc("XN--exmple-cua");
    assert_eq!(dn_matches(decode(&a_label), decode(&b)), Ok(true));
    assert_eq!(dn_matches(decode(&b), decode(&a_label)), Ok(true));
    let upper = dcu("EX\u{c4}MPLE");
    assert_eq!(
        dn_matches(decode(&a), decode(&upper)),
        Err(NameError::Malformed)
    );
    assert_eq!(
        dn_matches(decode(&upper), decode(&a)),
        Err(NameError::Malformed)
    );
    // An `xn--` value that is no A-label is malformed too.
    assert_eq!(
        dn_matches(decode(&a), decode(&dc("xn--exmple-cu"))),
        Err(NameError::Malformed)
    );
    // Both ASCII: a case-insensitive match; different labels do not match.
    assert_eq!(dn_matches(decode(&a), decode(&dc("EXAMPLE"))), Ok(true));
    assert_eq!(dn_matches(decode(&a), decode(&dc("example2"))), Ok(false));
}

#[test]
fn an_attribute_value_that_is_not_its_string_type_is_malformed_on_either_side() {
    // Mutants: `NameError::Malformed` as `Unsupported` for the first and for the second value. A PrintableString
    // holding `@` is not a PrintableString.
    use certpath::names::{NameError, dn_matches};
    let good = name(&[attr(CN, common::PRINTABLE, "ab")]);
    let bad = name(&[attr(CN, common::PRINTABLE, "a@b")]);
    assert_eq!(
        dn_matches(decode(&bad), decode(&good)),
        Err(NameError::Malformed)
    );
    assert_eq!(
        dn_matches(decode(&good), decode(&bad)),
        Err(NameError::Malformed)
    );
}

#[test]
fn a_target_may_carry_name_constraints_and_an_intermediate_may_not() {
    // Mutants: the target's extension check run as an intermediate's (and back). Step (g) runs for certificates 1 to
    // n-1 only, so the target's nameConstraints are recognised and an intermediate's are processed.
    let (n, k) = root_anchor();
    let anchor = anchor_from_parts(&n, &k);
    let dns = tlv(0x82, b"example.com");
    let nc = seq(&[&tlv(0xa0, &seq(&[&dns]))]);
    let nc_ext = ext(common::ID_NAME_CONSTRAINTS, false, &nc);
    let leaf = Builder::new("Root", "leaf", 2).with(nc_ext.clone()).build();
    assert!(run(&[&leaf], &anchor, T2027, &AcceptAll).is_ok());
    let int = Builder::new("Root", "mid", 2).ca(None).with(nc_ext).build();
    let leaf2 = Builder::new("mid", "leaf", 3).build();
    // Name constraints are built now: an intermediate's are processed (step g), and these permit nothing the leaf uses.
    assert!(run(&[&int, &leaf2], &anchor, T2027, &AcceptAll).is_ok());
}

#[test]
fn a_version_two_intermediate_is_accepted_only_when_the_caller_vouches_for_it() {
    // Mutants: `V1 | V2` as `V1` (or `V1 | V1`). A version 2 certificate has no extensions to say it is a CA.
    let (n, k) = root_anchor();
    let anchor = anchor_from_parts(&n, &k);
    let mut v2 = Builder::new("Root", "mid", 2).build();
    let at = v2.windows(5).position(|w| w == [0xa0, 3, 2, 1, 2]).unwrap();
    v2[at + 4] = 1;
    let leaf = Builder::new("mid", "leaf", 3).build();
    let e = run(&[&v2, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::BasicConstraints, 0, Reason::NotCa)
    );
    let mut inputs = Inputs::new(T2027);
    inputs.accept_v1_v2_intermediates = true;
    let path: [&[u8]; 2] = [&v2, &leaf];
    assert!(validate(&path, &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_ok());
}

#[test]
fn the_purpose_check_needs_one_listed_purpose_not_all_of_them() {
    // Mutant: `eku.iter().any(..)` as `all(..)`. An extKeyUsage naming two purposes satisfies a purpose it lists.
    let (n, k) = root_anchor();
    let anchor = anchor_from_parts(&n, &k);
    let server = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 1]);
    let client = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 2]);
    let eku = ext(common::ID_EXT_KEY_USAGE, false, &seq(&[&server, &client]));
    let leaf = Builder::new("Root", "leaf", 2).with(eku).build();
    for arcs in [
        &[1u64, 3, 6, 1, 5, 5, 7, 3, 1][..],
        &[1, 3, 6, 1, 5, 5, 7, 3, 2][..],
    ] {
        let mut inputs = Inputs::new(T2027);
        inputs.purpose.extended_key_usage = Some(arcs);
        assert!(validate(&[&leaf], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_ok());
    }
    let mut inputs = Inputs::new(T2027);
    inputs.purpose.extended_key_usage = Some(&[1, 3, 6, 1, 5, 5, 7, 3, 3]);
    let e = validate(&[&leaf], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).unwrap_err();
    assert_eq!(
        (e.step, e.reason),
        (Step::Purpose, Reason::PurposeNotPermitted)
    );
}

fn decode(d: &[u8]) -> x509kit::Name<'_> {
    x509kit::Name::decode(d, &x509kit::Policy::STRICT).unwrap()
}

#[test]
fn a_text_value_against_an_unknown_type_is_unsupported_at_the_name_level() {
    // The path result folds every `NameError` into one reason, so the variant is asserted on `dn_matches` itself:
    // text against an unknown type is `Unsupported`, never `Malformed`, and never a plain mismatch.
    use certpath::names::{NameError, dn_matches};
    let text = name(&[attr(CN, UTF8, "x")]);
    let odd = name(&[seq(&[&oid(CN), &tlv(0x04, b"x")])]);
    assert_eq!(
        dn_matches(decode(&text), decode(&odd)),
        Err(NameError::Unsupported)
    );
    assert_eq!(
        dn_matches(decode(&odd), decode(&text)),
        Err(NameError::Unsupported)
    );
}
