//! Text for people. Display only: nothing here is a comparison key or feeds a decision. Every field is clipped, so one
//! hostile certificate cannot make a line unboundedly long, and names are printed escaped (RFC 4514), so a control
//! character cannot reach the terminal.

use std::fmt::Write as _;

use berkit::Mode;
use berkit::oid::ObjectIdentifier;
use x509kit::display::{Hex, Iso, Oid, Rfc4514, TeletexDisplay};
use x509kit::{Name, Time};

/// The most characters of one printed field.
pub const MAX_FIELD: usize = 200;

/// `text` clipped to [`MAX_FIELD`] characters, with a marker when something was cut.
#[must_use]
pub fn clip(text: &str) -> String {
    match text.char_indices().nth(MAX_FIELD) {
        None => text.to_string(),
        Some((at, _)) => format!("{}...(clipped)", &text[..at]),
    }
}

/// A distinguished name as RFC 4514 text, clipped.
#[must_use]
pub fn name(n: Name<'_>, teletex_latin1: bool) -> String {
    let mut s = String::new();
    let _ = if teletex_latin1 {
        write!(s, "{}", Rfc4514(n).with_teletex(TeletexDisplay::Latin1))
    } else {
        write!(s, "{}", Rfc4514(n))
    };
    if s.is_empty() {
        s.push_str("(empty)");
    }
    clip(&s)
}

/// A `Time` as `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn time(t: Time<'_>) -> String {
    Iso(t).to_string()
}

/// Octets as upper-case hexadecimal, clipped.
#[must_use]
pub fn hex(b: &[u8]) -> String {
    clip(&Hex(b).to_string())
}

/// An object identifier in dotted decimal.
#[must_use]
pub fn oid(o: ObjectIdentifier<'_>) -> String {
    clip(&Oid(o).to_string())
}

/// The dotted decimal of an object identifier given as its contents octets, or `?` when they are not one.
#[must_use]
pub fn oid_contents(contents: &[u8]) -> String {
    ObjectIdentifier::decode(contents, Mode::Der).map_or_else(|_| "?".to_string(), oid)
}

/// A file name for a message: escaped, so that it cannot carry a control character, and clipped.
#[must_use]
pub fn path(p: &str) -> String {
    clip(&format!("{p:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clip_cuts_on_a_character_boundary() {
        assert_eq!(clip("abc"), "abc");
        let long = "é".repeat(MAX_FIELD + 5);
        let c = clip(&long);
        assert!(c.ends_with("...(clipped)"));
        assert_eq!(c.chars().filter(|&ch| ch == 'é').count(), MAX_FIELD);
        let exact = "x".repeat(MAX_FIELD);
        assert_eq!(clip(&exact), exact);
    }

    #[test]
    fn a_path_is_printed_escaped() {
        assert_eq!(path("a\u{1b}[31m"), r#""a\u{1b}[31m""#);
    }

    #[test]
    fn contents_print_as_dotted_decimal() {
        assert_eq!(oid_contents(&[0x2a, 0x03]), "1.2.3");
        assert_eq!(oid_contents(&[0x80]), "?");
    }
}
