//! Distinguished name comparison. RFC 5280 7.1 and 7.3, with the string preparation of RFC 4518 2.1 to 2.6.1.
//!
//! **Scope (owner decision D3):** the six-step preparation is implemented for values that are ASCII only
//! (`PrintableString`, `UTF8String` and `IA5String` text). For such values the steps reduce to: map (RFC 4518 2.2 with
//! case folding per RFC 3454 B.2: TAB, LF, VT, FF, CR and SPACE become SPACE, the other ASCII controls vanish, `A` to
//! `Z` become `a` to `z`), normalise (ASCII is unchanged by NFKC), prohibit (no ASCII code point remains
//! prohibited after the map), bidi (no right-to-left code point) and the insignificant space handling of RFC 4518
//! 2.6.1. A value with any octet at or above 0x80 needs the Unicode tables this crate does not have: two such values
//! match when their encodings are identical (the same input gives the same prepared string; a prohibited code
//! point is not detected) and are otherwise a [`NameError::Unsupported`], never a mismatch. `TeletexString`,
//! `BMPString`, `UniversalString` and `NumericString` follow the same rule.

use alloc::vec::Vec;
use x509kit::{Attribute, AttributeValue, Name, Rdn, oids};

/// Why two names could not be compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameError {
    /// A value needs string preparation tables this crate does not have (non-ASCII text, or a string type RFC
    /// 5280 7.1 makes optional) and the two values are not byte-identical.
    Unsupported,
    /// An attribute value is not a valid instance of its string type.
    Malformed,
}

/// RFC 4518 string preparation of an ASCII-only string, as stored value: `None` when the input is not ASCII.
#[must_use]
pub fn prepare_ascii(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() {
        return None;
    }
    // Steps 1 to 5 (transcode, map with case folding, normalise, prohibit, bidi) for ASCII.
    let mut mapped: Vec<u8> = Vec::with_capacity(text.len());
    for &b in text.as_bytes() {
        match b {
            0x09..=0x0d | 0x20 => mapped.push(b' '),
            0x00..=0x08 | 0x0e..=0x1f | 0x7f => {}
            b'A'..=b'Z' => mapped.push(b.to_ascii_lowercase()),
            _ => mapped.push(b),
        }
    }
    // Step 6, RFC 4518 2.6.1 for attribute values: no non-space character gives exactly two SPACEs; otherwise one
    // leading SPACE, one trailing SPACE and every inner run of spaces replaced by exactly two.
    if mapped.iter().all(|&b| b == b' ') {
        return Some(alloc::vec![b' ', b' ']);
    }
    let mut out = alloc::vec![b' '];
    let mut run = 0usize;
    for &b in mapped.iter().skip_while(|&&b| b == b' ') {
        if b == b' ' {
            run += 1;
        } else {
            if run > 0 {
                out.extend_from_slice(b"  ");
                run = 0;
            }
            out.push(b);
        }
    }
    out.push(b' ');
    Some(out)
}

fn text_of(value: AttributeValue<'_>) -> Option<&str> {
    match value {
        AttributeValue::Utf8(s) | AttributeValue::Printable(s) | AttributeValue::Ia5(s) => Some(s),
        _ => None,
    }
}

fn values_match(oid_is_dc: bool, a: &Attribute<'_>, b: &Attribute<'_>) -> Result<bool, NameError> {
    if a.value == b.value {
        return Ok(true);
    }
    let av = a.typed_value().map_err(|_| NameError::Malformed)?;
    let bv = b.typed_value().map_err(|_| NameError::Malformed)?;
    if let (Some(x), Some(y)) = (text_of(av), text_of(bv)) {
        if oid_is_dc {
            // RFC 5280 7.3: a case-insensitive exact match of the ASCII label, not the DirectoryString rule.
            return if x.is_ascii() && y.is_ascii() {
                Ok(x.eq_ignore_ascii_case(y))
            } else {
                Err(NameError::Unsupported)
            };
        }
        return match (prepare_ascii(x), prepare_ascii(y)) {
            (Some(p), Some(q)) => Ok(p == q),
            _ => Err(NameError::Unsupported),
        };
    }
    // At least one side is not a string this crate prepares. Two values of an unknown type compare as their
    // encodings (a generic exact match); a string type with optional support is unsupported.
    let other = |v: AttributeValue<'_>| matches!(v, AttributeValue::Other(_));
    if other(av) && other(bv) {
        Ok(false)
    } else {
        Err(NameError::Unsupported)
    }
}

fn attributes_match(a: &Attribute<'_>, b: &Attribute<'_>) -> Result<bool, NameError> {
    if a.oid != b.oid {
        return Ok(false);
    }
    values_match(oids::is(&a.oid, oids::DOMAIN_COMPONENT), a, b)
}

/// RFC 5280 7.1: two RDNs match when they have the same number of attributes and each attribute of the first has
/// a matching attribute in the second.
fn rdns_match(a: &Rdn<'_>, b: &Rdn<'_>) -> Result<bool, NameError> {
    if a.attributes().count() != b.attributes().count() {
        return Ok(false);
    }
    for x in a.attributes() {
        let mut found = false;
        for y in b.attributes() {
            if attributes_match(&x, &y)? {
                found = true;
                break;
            }
        }
        if !found {
            return Ok(false);
        }
    }
    Ok(true)
}

/// RFC 5280 7.1: two DNs match when they have the same number of RDNs and the RDNs match in order.
///
/// # Errors
/// [`NameError`] when a comparison needed is outside the supported subset (see the module documentation).
pub fn dn_matches(a: Name<'_>, b: Name<'_>) -> Result<bool, NameError> {
    if a.rdns().count() != b.rdns().count() {
        return Ok(false);
    }
    prefix_matches(a, b)
}

/// RFC 5280 7.1 last sentence: `dn` is within the subtree `subtree` when it has at least as many RDNs and the two
/// match once trailing RDNs of `dn` are ignored.
///
/// # Errors
/// [`NameError`] as for [`dn_matches`].
pub fn dn_within(dn: Name<'_>, subtree: Name<'_>) -> Result<bool, NameError> {
    if dn.rdns().count() < subtree.rdns().count() {
        return Ok(false);
    }
    prefix_matches(dn, subtree)
}

/// Every RDN of `short` matches the RDN of `long` at the same position.
fn prefix_matches(long: Name<'_>, short: Name<'_>) -> Result<bool, NameError> {
    let mut l = long.rdns();
    for s in short.rdns() {
        let Some(x) = l.next() else {
            return Ok(false);
        };
        if !rdns_match(&x, &s)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// RFC 5280 6.1 paragraph 15: a certificate is self-issued when its subject and issuer match by the 7.1 rules.
///
/// # Errors
/// [`NameError`] as for [`dn_matches`].
pub fn self_issued(subject: Name<'_>, issuer: Name<'_>) -> Result<bool, NameError> {
    dn_matches(subject, issuer)
}
