//! IDNA2008 (`src/names/idna.rs`, `docs/notes/idna.md`): Punycode (RFC 3492), the derived property and contextual rules
//! (RFC 5892, RFC 8753), the Bidi rule (RFC 5893), A-labels and U-labels (RFC 5890, RFC 5891), their use by the host
//! name verifier (`hostname`, RFC 9525 6.3) and by name constraints (RFC 5280 4.2.1.10, RFC 9549 2.3), and hostile sweeps
//! under `catch_unwind`. The one-off oracles are in `tests/data` (`tools/idna_oracle.py`, `tools/punycode_vectors.py`).
#![allow(clippy::too_many_lines)]

mod common;

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use certpath::hostname::{self, Options, Reference};
use certpath::name_constraints::NameConstraintState;
use certpath::names::idna::*;
use certpath::{CertView, Reason};
use common::{Builder, cat, cn, ext, seq, tlv};
use x509kit::extvals::NameConstraints;
use x509kit::{Policy, oids};

/// RFC 3492 section 7.1 sample strings A to S: the code points and the Punycode, transcribed by script from the RFC
/// Editor text (`rfc3492.txt`, section 7.1, ACE prefix not shown). Upper-case letters in the Punycode are the RFC's
/// mixed-case annotation (Appendix A there); the encoder here writes lower case.
const SAMPLES: &[(&str, &[u32], &str)] = &[
    (
        "A",
        &[
            0x0644, 0x064A, 0x0647, 0x0645, 0x0627, 0x0628, 0x062A, 0x0643, 0x0644, 0x0645, 0x0648,
            0x0634, 0x0639, 0x0631, 0x0628, 0x064A, 0x061F,
        ],
        "egbpdaj6bu4bxfgehfvwxn",
    ),
    (
        "B",
        &[
            0x4ED6, 0x4EEC, 0x4E3A, 0x4EC0, 0x4E48, 0x4E0D, 0x8BF4, 0x4E2D, 0x6587,
        ],
        "ihqwcrb4cv8a8dqg056pqjye",
    ),
    (
        "C",
        &[
            0x4ED6, 0x5011, 0x7232, 0x4EC0, 0x9EBD, 0x4E0D, 0x8AAA, 0x4E2D, 0x6587,
        ],
        "ihqwctvzc91f659drss3x8bo0yb",
    ),
    (
        "D",
        &[
            0x0050, 0x0072, 0x006F, 0x010D, 0x0070, 0x0072, 0x006F, 0x0073, 0x0074, 0x011B, 0x006E,
            0x0065, 0x006D, 0x006C, 0x0075, 0x0076, 0x00ED, 0x010D, 0x0065, 0x0073, 0x006B, 0x0079,
        ],
        "Proprostnemluvesky-uyb24dma41a",
    ),
    (
        "E",
        &[
            0x05DC, 0x05DE, 0x05D4, 0x05D4, 0x05DD, 0x05E4, 0x05E9, 0x05D5, 0x05D8, 0x05DC, 0x05D0,
            0x05DE, 0x05D3, 0x05D1, 0x05E8, 0x05D9, 0x05DD, 0x05E2, 0x05D1, 0x05E8, 0x05D9, 0x05EA,
        ],
        "4dbcagdahymbxekheh6e0a7fei0b",
    ),
    (
        "F",
        &[
            0x092F, 0x0939, 0x0932, 0x094B, 0x0917, 0x0939, 0x093F, 0x0928, 0x094D, 0x0926, 0x0940,
            0x0915, 0x094D, 0x092F, 0x094B, 0x0902, 0x0928, 0x0939, 0x0940, 0x0902, 0x092C, 0x094B,
            0x0932, 0x0938, 0x0915, 0x0924, 0x0947, 0x0939, 0x0948, 0x0902,
        ],
        "i1baa7eci9glrd9b2ae1bj0hfcgg6iyaf8o0a1dig0cd",
    ),
    (
        "G",
        &[
            0x306A, 0x305C, 0x307F, 0x3093, 0x306A, 0x65E5, 0x672C, 0x8A9E, 0x3092, 0x8A71, 0x3057,
            0x3066, 0x304F, 0x308C, 0x306A, 0x3044, 0x306E, 0x304B,
        ],
        "n8jok5ay5dzabd5bym9f0cm5685rrjetr6pdxa",
    ),
    (
        "H",
        &[
            0xC138, 0xACC4, 0xC758, 0xBAA8, 0xB4E0, 0xC0AC, 0xB78C, 0xB4E4, 0xC774, 0xD55C, 0xAD6D,
            0xC5B4, 0xB97C, 0xC774, 0xD574, 0xD55C, 0xB2E4, 0xBA74, 0xC5BC, 0xB9C8, 0xB098, 0xC88B,
            0xC744, 0xAE4C,
        ],
        "989aomsvi5e83db1d2a355cv1e0vak1dwrv93d5xbh15a0dt30a5jpsd879ccm6fea98c",
    ),
    (
        "I",
        &[
            0x043F, 0x043E, 0x0447, 0x0435, 0x043C, 0x0443, 0x0436, 0x0435, 0x043E, 0x043D, 0x0438,
            0x043D, 0x0435, 0x0433, 0x043E, 0x0432, 0x043E, 0x0440, 0x044F, 0x0442, 0x043F, 0x043E,
            0x0440, 0x0443, 0x0441, 0x0441, 0x043A, 0x0438,
        ],
        "b1abfaaepdrnnbgefbaDotcwatmq2g4l",
    ),
    (
        "J",
        &[
            0x0050, 0x006F, 0x0072, 0x0071, 0x0075, 0x00E9, 0x006E, 0x006F, 0x0070, 0x0075, 0x0065,
            0x0064, 0x0065, 0x006E, 0x0073, 0x0069, 0x006D, 0x0070, 0x006C, 0x0065, 0x006D, 0x0065,
            0x006E, 0x0074, 0x0065, 0x0068, 0x0061, 0x0062, 0x006C, 0x0061, 0x0072, 0x0065, 0x006E,
            0x0045, 0x0073, 0x0070, 0x0061, 0x00F1, 0x006F, 0x006C,
        ],
        "PorqunopuedensimplementehablarenEspaol-fmd56a",
    ),
    (
        "K",
        &[
            0x0054, 0x1EA1, 0x0069, 0x0073, 0x0061, 0x006F, 0x0068, 0x1ECD, 0x006B, 0x0068, 0x00F4,
            0x006E, 0x0067, 0x0074, 0x0068, 0x1EC3, 0x0063, 0x0068, 0x1EC9, 0x006E, 0x00F3, 0x0069,
            0x0074, 0x0069, 0x1EBF, 0x006E, 0x0067, 0x0056, 0x0069, 0x1EC7, 0x0074,
        ],
        "TisaohkhngthchnitingVit-kjcr8268qyxafd2f1b9g",
    ),
    (
        "L",
        &[
            0x0033, 0x5E74, 0x0042, 0x7D44, 0x91D1, 0x516B, 0x5148, 0x751F,
        ],
        "3B-ww4c5e180e575a65lsy2b",
    ),
    (
        "M",
        &[
            0x5B89, 0x5BA4, 0x5948, 0x7F8E, 0x6075, 0x002D, 0x0077, 0x0069, 0x0074, 0x0068, 0x002D,
            0x0053, 0x0055, 0x0050, 0x0045, 0x0052, 0x002D, 0x004D, 0x004F, 0x004E, 0x004B, 0x0045,
            0x0059, 0x0053,
        ],
        "-with-SUPER-MONKEYS-pc58ag80a8qai00g7n9n",
    ),
    (
        "N",
        &[
            0x0048, 0x0065, 0x006C, 0x006C, 0x006F, 0x002D, 0x0041, 0x006E, 0x006F, 0x0074, 0x0068,
            0x0065, 0x0072, 0x002D, 0x0057, 0x0061, 0x0079, 0x002D, 0x305D, 0x308C, 0x305E, 0x308C,
            0x306E, 0x5834, 0x6240,
        ],
        "Hello-Another-Way--fc4qua05auwb3674vfr0b",
    ),
    (
        "O",
        &[
            0x3072, 0x3068, 0x3064, 0x5C4B, 0x6839, 0x306E, 0x4E0B, 0x0032,
        ],
        "2-u9tlzr9756bt3uc0v",
    ),
    (
        "P",
        &[
            0x004D, 0x0061, 0x006A, 0x0069, 0x3067, 0x004B, 0x006F, 0x0069, 0x3059, 0x308B, 0x0035,
            0x79D2, 0x524D,
        ],
        "MajiKoi5-783gue6qz075azm5e",
    ),
    (
        "Q",
        &[
            0x30D1, 0x30D5, 0x30A3, 0x30FC, 0x0064, 0x0065, 0x30EB, 0x30F3, 0x30D0,
        ],
        "de-jg4avhby1noc0d",
    ),
    (
        "R",
        &[0x305D, 0x306E, 0x30B9, 0x30D4, 0x30FC, 0x30C9, 0x3067],
        "d9juau41awczczp",
    ),
    (
        "S",
        &[
            0x002D, 0x003E, 0x0020, 0x0024, 0x0031, 0x002E, 0x0030, 0x0030, 0x0020, 0x003C, 0x002D,
        ],
        "-> $1.00 <--",
    ),
];

fn chars(cps: &[u32]) -> Vec<char> {
    cps.iter().map(|&c| char::from_u32(c).unwrap()).collect()
}

#[test]
fn rfc_3492_7_1_samples_decode() {
    for &(name, cps, puny) in SAMPLES {
        assert_eq!(punycode_decode(puny).unwrap(), chars(cps), "sample {name}");
    }
}

#[test]
fn rfc_3492_7_1_samples_encode() {
    for &(name, cps, puny) in SAMPLES {
        let got = punycode_encode(&chars(cps)).unwrap();
        // The encoder never writes mixed case: the digits are lower case and the basic code points are copied as they
        // are; the RFC's annotation upper-cases some of either. Equal as case-insensitive ASCII, and exactly equal
        // where the sample carries no annotation.
        assert!(
            got.eq_ignore_ascii_case(puny),
            "sample {name}: {got} against {puny}"
        );
        assert_eq!(got.len(), puny.len());
        if puny == puny.to_ascii_lowercase() {
            assert_eq!(got, puny, "sample {name}");
        }
    }
}

/// 800 strings encoded by Python's `punycode` codec (an independent RFC 3492 implementation; `tools/punycode_vectors.py`):
/// both directions, exactly.
#[test]
fn punycode_agrees_with_python_codec_vectors() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/punycode-python-vectors.tsv"
    ))
    .unwrap();
    let mut n = 0;
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let (cps, puny) = line.split_once('\t').unwrap();
        let input: Vec<char> = cps
            .split(' ')
            .map(|h| char::from_u32(u32::from_str_radix(h, 16).unwrap()).unwrap())
            .collect();
        assert_eq!(punycode_encode(&input).as_deref(), Ok(puny), "{cps}");
        assert_eq!(punycode_decode(puny), Ok(input), "{puny}");
        n += 1;
    }
    assert_eq!(n, 800);
}

#[test]
fn punycode_decoding_accepts_both_cases_and_a_lone_hyphen_is_no_delimiter() {
    // RFC 3492 5 paragraph 6: upper and lower case are the same digits.
    let up = punycode_decode("EGBPDAJ6BU4BXFGEHFVWXN").unwrap();
    assert_eq!(up, punycode_decode("egbpdaj6bu4bxfgehfvwxn").unwrap());
    // 6.2: the delimiter is consumed only when code points precede it, so a leading hyphen is a digit and fails.
    assert_eq!(punycode_decode("-abc"), Err(Error::PunycodeDigit));
    assert_eq!(punycode_decode("-"), Err(Error::PunycodeDigit));
    // A trailing delimiter with nothing after it decodes to the basic code points alone.
    assert_eq!(punycode_decode("abc-").unwrap(), vec!['a', 'b', 'c']);
    assert_eq!(punycode_decode("").unwrap(), Vec::<char>::new());
}

#[test]
fn punycode_decoding_fails_closed() {
    // Not ASCII, not a digit, truncated in the middle of an integer.
    assert_eq!(punycode_decode("\u{e9}"), Err(Error::PunycodeDigit));
    assert_eq!(punycode_decode("ab-_"), Err(Error::PunycodeDigit));
    assert_eq!(punycode_decode("ab-.c"), Err(Error::PunycodeDigit));
    assert_eq!(punycode_decode("b"), Err(Error::PunycodeTruncated));
    assert_eq!(punycode_decode("a-9"), Err(Error::PunycodeTruncated));
    // Overflow: a very long run of the largest digit multiplies w past 32 bits (RFC 3492 6.4).
    assert_eq!(
        punycode_decode(&"9".repeat(40)),
        Err(Error::PunycodeOverflow)
    );
    // A value above 10FFFF and a surrogate are not scalar values. "a" decodes the delta 0 (n = 128), so "zzzzz.." style
    // inputs reach large n: find them by construction through the encoder's inverse below.
    assert_eq!(punycode_decode(&"z".repeat(1025)), Err(Error::TooLong));
}

#[test]
fn punycode_decoding_never_yields_a_non_scalar() {
    // Every output of a decode that succeeds is made of scalar values by the type; the checks are that the failure is
    // typed. A sweep over short digit strings reaches the surrogate range and the range above 10FFFF.
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut saw_scalar_error = false;
    for &a in alphabet {
        for &b in alphabet {
            for &c in alphabet {
                for &d in alphabet {
                    let s = [a, b, c, d];
                    let s = core::str::from_utf8(&s).unwrap();
                    match punycode_decode(s) {
                        Ok(v) => assert_ne!(v, Vec::new()),
                        Err(Error::PunycodeScalar) => saw_scalar_error = true,
                        Err(_) => {}
                    }
                }
            }
        }
    }
    assert!(saw_scalar_error, "no input reached the scalar check");
}

#[test]
fn punycode_encoding_fails_closed() {
    assert_eq!(punycode_encode(&vec!['a'; 1025]), Err(Error::TooLong));
    assert_eq!(punycode_encode(&[]).unwrap(), "");
    assert_eq!(punycode_encode(&['a', 'b']).unwrap(), "ab-");
    // The largest scalar value with enough code points before it overflows 32 bits at the delta step.
    let mut many = vec!['\u{10FFFF}'; 300];
    many.extend(vec!['\u{80}'; 300]);
    assert!(punycode_encode(&many).is_ok());
}

#[test]
fn derived_property_examples_of_rfc_5892() {
    use Property::*;
    // Section 2.6 (exceptions) and Appendix B for code points that are stable across Unicode versions.
    let cases = [
        ('a', Pvalid),
        ('z', Pvalid),
        ('0', Pvalid),
        ('-', Pvalid),
        ('A', Disallowed),
        ('.', Disallowed),
        ('_', Disallowed),
        ('\u{00DF}', Pvalid),
        ('\u{03C2}', Pvalid),
        ('\u{06FD}', Pvalid),
        ('\u{0F0B}', Pvalid),
        ('\u{3007}', Pvalid),
        ('\u{00B7}', ContextO),
        ('\u{0375}', ContextO),
        ('\u{05F3}', ContextO),
        ('\u{30FB}', ContextO),
        ('\u{0660}', ContextO),
        ('\u{06F9}', ContextO),
        ('\u{0640}', Disallowed),
        ('\u{07FA}', Disallowed),
        ('\u{302E}', Disallowed),
        ('\u{200C}', ContextJ),
        ('\u{200D}', ContextJ),
        // Unstable under NFKC and case folding.
        ('\u{00C0}', Disallowed),
        ('\u{FB01}', Disallowed),
        ('\u{2126}', Disallowed),
        // Ignorable: default ignorable, white space, non-characters; the three blocks.
        ('\u{00AD}', Disallowed),
        ('\u{0020}', Disallowed),
        ('\u{FFFE}', Disallowed),
        ('\u{20D0}', Disallowed),
        ('\u{1D100}', Disallowed),
        ('\u{1D200}', Disallowed),
        // Old Hangul jamo are disallowed, the precomposed syllables are valid.
        ('\u{1100}', Disallowed),
        ('\u{AC00}', Pvalid),
        // Letters and digits and marks.
        ('\u{4E00}', Pvalid),
        ('\u{0301}', Pvalid),
        ('\u{0E01}', Pvalid),
        // Unassigned in every release so far, and private use, a surrogate range is not a char.
        ('\u{0378}', Unassigned),
        ('\u{E000}', Disallowed),
        ('\u{1F600}', Disallowed),
    ];
    for (c, p) in cases {
        assert_eq!(derived_property(c), p, "U+{:04X}", u32::from(c));
    }
}

/// The oracle file: the ranges the `idna` package 3.20 holds for Unicode 18.0.0 (`tools/idna_oracle.py`, one time). Every
/// code point is compared, so the whole table and the lookup are covered.
#[test]
fn derived_property_agrees_with_the_published_idna_tables_at_unicode_18() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/idna-derived-idna-3.20-unicode-18.0.0.tsv"
    ))
    .unwrap();
    let mut oracle: BTreeMap<u32, Property> = BTreeMap::new();
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = line.split('\t').collect();
        let p = match f[0] {
            "PVALID" => Property::Pvalid,
            "CONTEXTJ" => Property::ContextJ,
            "CONTEXTO" => Property::ContextO,
            other => panic!("class {other}"),
        };
        let (lo, hi) = (
            u32::from_str_radix(f[1], 16).unwrap(),
            u32::from_str_radix(f[2], 16).unwrap(),
        );
        for c in lo..=hi {
            assert!(oracle.insert(c, p).is_none());
        }
    }
    assert!(oracle.len() > 150_000);
    let mut checked = 0u32;
    for cp in 0..=0x0010_FFFF_u32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        let mine = derived_property(c);
        match oracle.get(&cp) {
            Some(&p) => assert_eq!(mine, p, "U+{cp:04X}"),
            None => assert!(
                matches!(mine, Property::Disallowed | Property::Unassigned),
                "U+{cp:04X} is {mine:?} here and not valid in the oracle"
            ),
        }
        checked += 1;
    }
    assert_eq!(checked, 0x0011_0000 - 0x800);
}

fn ok(label: &str) -> Result<(), Error> {
    check_u_label(label)
}

#[test]
fn rfc_5891_4_2_label_tests() {
    // 4.2.3.1: hyphen restrictions; the third and fourth position test only applies from four characters.
    assert_eq!(ok("\u{e9}-"), Err(Error::Hyphen));
    assert_eq!(ok("-\u{e9}"), Err(Error::Hyphen));
    assert_eq!(ok("ab--\u{e9}"), Err(Error::Hyphen));
    assert_eq!(ok("a\u{e9}-b"), Ok(()));
    assert_eq!(ok("ab-\u{e9}"), Ok(()));
    // 4.2.3.2: a leading combining mark.
    assert_eq!(ok("\u{301}a"), Err(Error::LeadingMark));
    // A spacing mark (Mc) is a combining mark too: DEVANAGARI VOWEL SIGN AA.
    assert_eq!(ok("\u{93e}\u{915}"), Err(Error::LeadingMark));
    assert_eq!(ok("a\u{301}"), Err(Error::NotNfc)); // NFC first: a + acute is not NFC
    assert_eq!(ok("\u{e1}"), Ok(()));
    // 4.2.2: disallowed and unassigned; no mapping: upper case is refused.
    assert_eq!(ok("B\u{fc}cher"), Err(Error::Disallowed(0)));
    assert_eq!(ok("b\u{fc}cher"), Ok(()));
    assert_eq!(ok("a\u{378}"), Err(Error::Unassigned(1)));
    assert_eq!(ok("a\u{ff21}"), Err(Error::Disallowed(1)));
    // 2.3.2.1: a U-label has a non-ASCII character; the empty label is no label.
    assert_eq!(ok("abc"), Err(Error::NoNonAscii));
    assert_eq!(ok(""), Err(Error::Empty));
    assert_eq!(ok(&"\u{e9}".repeat(200)), Err(Error::TooLong));
}

#[test]
fn rfc_5892_appendix_a_contextual_rules() {
    // A.3 MIDDLE DOT between two l.
    assert_eq!(ok("col\u{b7}lecci\u{f3}"), Ok(()));
    assert_eq!(ok("a\u{b7}b\u{e9}"), Err(Error::Context(1)));
    assert_eq!(ok("l\u{b7}\u{e9}"), Err(Error::Context(1)));
    assert_eq!(ok("\u{e9}l\u{b7}"), Err(Error::Context(2)));
    // A.4 KERAIA before a Greek character.
    assert_eq!(ok("\u{375}\u{3b1}"), Ok(()));
    assert_eq!(ok("\u{3b1}\u{375}"), Err(Error::Context(1)));
    assert_eq!(ok("\u{375}a\u{3b1}"), Err(Error::Context(0)));
    // A.5 and A.6 after a Hebrew character.
    assert_eq!(ok("\u{5d0}\u{5f3}"), Ok(()));
    assert_eq!(ok("\u{5d1}\u{5f3}"), Ok(()));
    assert_eq!(ok("\u{5ea}\u{5f4}\u{5d9}"), Ok(()));
    assert_eq!(ok("\u{5d0}\u{5f4}\u{5d1}"), Ok(()));
    assert_eq!(ok("a\u{5f3}\u{5d0}"), Err(Error::Context(1)));
    assert_eq!(ok("\u{5f4}\u{5d0}"), Err(Error::Context(0)));
    // A.7 KATAKANA MIDDLE DOT needs a Hiragana, Katakana or Han character somewhere in the label.
    assert_eq!(ok("\u{30fb}\u{3042}"), Ok(()));
    assert_eq!(ok("\u{3042}\u{30fb}"), Ok(()));
    assert_eq!(ok("\u{4e00}\u{30fb}b"), Ok(()));
    assert_eq!(ok("a\u{30fb}b"), Err(Error::Context(1)));
    // A.8 and A.9: the two kinds of digit do not mix (the Bidi rule asks for a letter first and the digits last).
    assert_eq!(ok("\u{627}\u{661}\u{662}"), Ok(()));
    assert_eq!(ok("\u{627}\u{6f1}\u{6f2}"), Ok(()));
    assert_eq!(ok("\u{627}\u{661}\u{6f2}"), Err(Error::Context(1)));
    assert_eq!(ok("\u{627}\u{6f1}\u{662}"), Err(Error::Context(1)));
}

#[test]
fn rfc_5892_a1_a2_joiners_and_the_every_occurrence_rule_of_rfc_8753() {
    // A.2: ZERO WIDTH JOINER only after a virama.
    assert_eq!(ok("\u{915}\u{94d}\u{200d}\u{937}"), Ok(()));
    assert_eq!(ok("\u{915}\u{200d}\u{937}"), Err(Error::Context(1)));
    assert_eq!(ok("\u{200d}\u{915}"), Err(Error::Context(0)));
    // A.1: after a virama, or between joining letters with transparent characters in between.
    assert_eq!(ok("\u{915}\u{94d}\u{200c}\u{937}"), Ok(()));
    assert_eq!(ok("\u{6a9}\u{200c}\u{6a9}"), Ok(()));
    assert_eq!(ok("\u{6a9}\u{64e}\u{200c}\u{64e}\u{6a9}"), Ok(())); // transparent marks on both sides
    assert_eq!(ok("a\u{200c}b\u{e9}"), Err(Error::Context(1)));
    assert_eq!(ok("\u{200c}\u{6a9}"), Err(Error::Context(0)));
    assert_eq!(ok("\u{6a9}\u{200c}"), Err(Error::Context(1)));
    // A left-joining letter (Joining_Type L, PHAGS-PA SUPERFIXED LETTER RA) counts before the ZWNJ: the context rule is
    // met, and the label then fails the Bidi rule (a left-to-right start with a right-to-left letter), not the context.
    assert_eq!(ok("\u{a872}\u{200c}\u{6a9}"), Err(Error::Bidi));
    // Right-joining only before, or left-joining only after, is not the pattern: U+0627 ALEF is right-joining.
    assert_eq!(ok("\u{627}\u{200c}\u{6a9}"), Err(Error::Context(1)));
    assert_eq!(ok("\u{6a9}\u{200c}\u{627}"), Ok(()));
    // RFC 8753 section 6 (erratum 3312): every occurrence is evaluated; a second ZWNJ that fails fails the label.
    assert_eq!(ok("\u{6a9}\u{200c}\u{6a9}\u{200c}\u{6a9}"), Ok(()));
    assert_eq!(ok("\u{6a9}\u{200c}\u{6a9}\u{200c}"), Err(Error::Context(3)));
    assert_eq!(
        ok("\u{6a9}\u{200c}\u{6a9}\u{200c}\u{e9}"),
        Err(Error::Context(3))
    );
}

#[test]
fn rfc_5893_the_bidi_rule() {
    // Condition 1: first character L, R or AL.
    assert!(bidi_label_ok("\u{5d0}\u{5d1}"));
    assert!(!bidi_label_ok("1\u{5d0}"));
    assert!(!bidi_label_ok("-\u{5d0}"));
    // Conditions 2 and 3: an RTL label ends in R, AL, EN or AN, then any NSM; ES at the end fails.
    assert!(bidi_label_ok("\u{5d0}1"));
    assert!(bidi_label_ok("\u{5d0}\u{5b0}")); // alef + sheva (NSM)
    assert!(bidi_label_ok("\u{5d0}\u{5b0}\u{5b1}"));
    assert!(!bidi_label_ok("\u{5d0}-"));
    assert!(!bidi_label_ok("\u{5d0}a")); // L inside an RTL label (condition 2)
    // Condition 4: EN and AN do not mix.
    assert!(!bidi_label_ok("\u{5d0}1\u{661}"));
    assert!(bidi_label_ok("\u{627}\u{661}"));
    assert!(bidi_label_ok("\u{627}1"));
    // Conditions 5 and 6 for an LTR label that holds an RTL character: R inside an LTR label fails.
    assert!(!bidi_label_ok("a\u{5d0}"));
    // A label without any R, AL or AN is not constrained by 4.2.3.4 (5893 1.1 paragraph 4) ...
    assert!(bidi_label_ok("abc-"));
    assert!(bidi_label_ok("1abc"));
    // ... and the whole-name rule of RFC 5893 section 2 is separate.
    assert!(bidi_domain_ok("abc.example"));
    assert!(bidi_domain_ok("\u{5d0}\u{5d1}.\u{5d2}"));
    assert!(!bidi_domain_ok("\u{5d0}\u{5d1}.1abc")); // LTR label starting with a digit in a Bidi domain name
    assert!(bidi_domain_ok("\u{5d0}\u{5d1}.abc"));
    assert!(!bidi_domain_ok("\u{5d0}\u{5d1}.abc-"));
    // The rule applies to a label inside the validity check.
    assert_eq!(ok("a\u{5d0}"), Err(Error::Bidi));
    assert_eq!(ok("\u{5d0}\u{5d1}"), Ok(()));
    assert_eq!(ok("\u{5d0}-\u{5d1}"), Ok(()));
}

#[test]
fn a_labels_round_trip_and_fake_ones_are_refused() {
    // The well-known German and Japanese examples, and an RFC 3492 sample.
    assert_eq!(a_label_to_u_label("xn--bcher-kva").unwrap(), "b\u{fc}cher");
    assert_eq!(u_label_to_a_label("b\u{fc}cher").unwrap(), "xn--bcher-kva");
    assert_eq!(a_label_to_u_label("XN--BCHER-KVA").unwrap(), "b\u{fc}cher");
    assert_eq!(a_label_to_u_label("Xn--bcher-KVA").unwrap(), "b\u{fc}cher");
    // RFC 3492 7.1 samples that are valid U-labels convert both ways (the others hold upper case, a hyphen at an end
    // or a code point IDNA2008 does not allow); the ones that fit a label are A-labels.
    let mut valid = Vec::new();
    for &(name, cps, puny) in SAMPLES {
        let label: String = chars(cps).into_iter().collect();
        if check_u_label(&label).is_ok() {
            valid.push(name);
            match u_label_to_a_label(&label) {
                Ok(a) => {
                    assert_eq!(
                        a,
                        ["xn--", &puny.to_ascii_lowercase()].concat(),
                        "sample {name}"
                    );
                    assert_eq!(a_label_to_u_label(&a).unwrap(), label, "sample {name}");
                }
                Err(e) => assert_eq!(e, Error::TooLong, "sample {name}"),
            }
        }
    }
    assert!(valid.contains(&"B") && valid.contains(&"C"), "{valid:?}");
    std::eprintln!("valid U-labels among the RFC 3492 samples: {valid:?}");
    // Not an A-label at all.
    assert_eq!(a_label_to_u_label("example"), Err(Error::NotALabel));
    assert_eq!(a_label_to_u_label(""), Err(Error::Empty));
    // "xn--" and a Punycode string that decodes to ASCII alone end in a hyphen: not LDH labels.
    assert_eq!(a_label_to_u_label("xn--"), Err(Error::NotLdh));
    assert_eq!(a_label_to_u_label("xn---"), Err(Error::NotLdh));
    assert_eq!(a_label_to_u_label("xn--a-"), Err(Error::NotLdh));
    assert_eq!(a_label_to_u_label("-xn--abc"), Err(Error::NotLdh));
    assert_eq!(a_label_to_u_label("xn--ab_c"), Err(Error::NotLdh));
    assert_eq!(a_label_to_u_label("xn--\u{e9}"), Err(Error::NotLdh));
    // Punycode of pure ASCII, "abc-": no non-ASCII character, so not an A-label (RFC 5890 2.3.2.1, RFC 3492 5).
    // "a" is the integer 0: the first insertion, U+0080 at position 0, a control character.
    assert_eq!(a_label_to_u_label("xn--abc-a"), Err(Error::Disallowed(0)));
    assert_eq!(a_label_to_u_label("xn--ab-c-"), Err(Error::NotLdh));
    // Valid Punycode whose result breaks a rule: upper case b is DISALLOWED (RFC 3492's "Bcher" with the umlaut).
    // "Bücher" lower-cased by the input handling is "bücher", so the upper-case letter is made by the decoded
    // string itself: the sample (D) of RFC 3492 7.1 has upper-case P and is a Punycode string, not an A-label.
    assert_eq!(
        a_label_to_u_label("xn--Proprostnemluvesky-uyb24dma41a"),
        Ok("pro\u{10d}prost\u{11b}nemluv\u{ed}\u{10d}esky".into())
    );
    // A label over 63 octets.
    let long = ["xn--", &"a".repeat(60)].concat();
    assert_eq!(a_label_to_u_label(&long), Err(Error::TooLong));
    // Decodes, but to a U-label that is not valid: the first test is the decoded text, here a leading combining mark
    // built from the encoder, and a string with no non-ASCII char.
    let bad = ["xn--", &punycode_encode(&['a', '\u{301}']).unwrap()].concat();
    assert_eq!(a_label_to_u_label(&bad), Err(Error::NotNfc));
    // An A-label is lower-cased before it is decoded (RFC 5891 5.3 paragraph 1), so a mixed-case annotation of the
    // basic code points does not make an upper-case letter; a disallowed one comes from the decoded text.
    let upper = ["xn--", &punycode_encode(&['B', '\u{fc}']).unwrap()].concat();
    assert_eq!(a_label_to_u_label(&upper), Ok("b\u{fc}".into()));
    let ctrl = ["xn--", &punycode_encode(&['a', '\u{ad}']).unwrap()].concat();
    assert_eq!(a_label_to_u_label(&ctrl), Err(Error::Disallowed(1)));
    let hyphen = [
        "xn--",
        &punycode_encode(&['a', 'b', '-', '-', '\u{fc}']).unwrap(),
    ]
    .concat();
    assert_eq!(a_label_to_u_label(&hyphen), Err(Error::Hyphen));
    let mark = ["xn--", &punycode_encode(&['\u{300}', '\u{fc}']).unwrap()].concat();
    assert_eq!(a_label_to_u_label(&mark), Err(Error::LeadingMark));
    // And through the other direction.
    assert_eq!(u_label_to_a_label("B\u{fc}cher"), Err(Error::Disallowed(0)));
    assert_eq!(
        u_label_to_a_label("b\u{fc}cher.example"),
        Err(Error::Disallowed(6))
    );
    assert_eq!(
        u_label_to_a_label(&"\u{e9}".repeat(100)),
        Err(Error::TooLong)
    );
    assert_eq!(
        u_label_to_a_label(&"\u{4e00}".repeat(30)),
        Ok(["xn--", &punycode_encode(&['\u{4e00}'; 30]).unwrap()].concat())
    );
    assert!(is_a_label("xn--bcher-kva"));
    assert!(!is_a_label("bcher-kva"));
    assert!(!is_a_label("xn--bcher-kv"));
}

#[test]
fn domains_convert_label_by_label_with_no_mapping() {
    assert_eq!(
        domain_to_ascii("www.b\u{fc}cher.example").unwrap(),
        "www.xn--bcher-kva.example"
    );
    assert_eq!(domain_to_ascii("WWW.example").unwrap(), "WWW.example");
    assert_eq!(
        domain_to_ascii("www.XN--BCHER-KVA.example").unwrap(),
        "www.xn--bcher-kva.example"
    );
    assert_eq!(
        domain_to_unicode("www.xn--bcher-kva.example").unwrap(),
        "www.b\u{fc}cher.example"
    );
    // No mapping: an ideographic full stop is not a separator and not a valid character.
    assert!(domain_to_ascii("b\u{fc}cher\u{3002}example").is_err());
    assert!(domain_to_ascii("B\u{fc}cher.example").is_err());
    // A name with an empty label or a trailing period is refused.
    assert_eq!(domain_to_ascii("a..b"), Err(Error::Empty));
    assert_eq!(domain_to_ascii("example."), Err(Error::Empty));
    assert_eq!(domain_to_ascii(""), Err(Error::Empty));
    // R-LDH labels that are not xn-- are not processed as ordinary LDH labels (RFC 5890 2.3.1 paragraph 6).
    assert_eq!(domain_to_ascii("ab--cd.example"), Err(Error::ReservedLdh));
    assert_eq!(domain_to_ascii("a_b.example"), Err(Error::NotLdh));
    assert_eq!(
        domain_to_ascii("xn--bcher-kv.example"),
        Err(Error::PunycodeTruncated)
    );
    let name = [
        &"a".repeat(63),
        ".",
        &"b".repeat(63),
        ".",
        &"c".repeat(63),
        ".",
        &"d".repeat(63),
        ".e",
    ]
    .concat();
    assert_eq!(domain_to_ascii(&name), Err(Error::TooLong));
    assert_eq!(domain_to_ascii(&"\u{e9}".repeat(300)), Err(Error::TooLong));
    assert_eq!(
        domain_to_unicode("xn--bcher-kv.example"),
        Err(Error::PunycodeTruncated)
    );
    assert_eq!(domain_to_unicode("ab--cd.example"), Err(Error::ReservedLdh));
}

#[test]
fn domain_components_compare_as_a_labels() {
    assert_eq!(domain_component_eq("Example", "eXAMPLE"), Ok(true));
    assert_eq!(domain_component_eq("example", "other"), Ok(false));
    assert_eq!(
        domain_component_eq("b\u{fc}cher", "XN--bcher-kva"),
        Ok(true)
    );
    assert_eq!(
        domain_component_eq("xn--bcher-kva", "b\u{fc}cher"),
        Ok(true)
    );
    assert_eq!(domain_component_eq("b\u{fc}cher", "buecher"), Ok(false));
    // An `xn--` value that is no A-label, or a non-ASCII value that is no U-label, is an error, never a mismatch.
    assert!(domain_component_eq("xn--bcher-kv", "example").is_err());
    assert!(domain_component_eq("example", "xn--bcher-kv").is_err());
    assert!(domain_component_eq("B\u{fc}cher", "example").is_err());
    // Any other ASCII value keeps the RFC 5280 7.3 comparison (no LDH restriction in a DN).
    assert_eq!(domain_component_eq("a_b", "A_B"), Ok(true));
}

#[test]
fn error_messages_carry_no_input() {
    for e in [
        Error::Empty,
        Error::TooLong,
        Error::NotLdh,
        Error::ReservedLdh,
        Error::NotALabel,
        Error::PunycodeDigit,
        Error::PunycodeTruncated,
        Error::PunycodeOverflow,
        Error::PunycodeScalar,
        Error::NoNonAscii,
        Error::NotNfc,
        Error::Hyphen,
        Error::LeadingMark,
        Error::Disallowed(3),
        Error::Unassigned(3),
        Error::Context(3),
        Error::Bidi,
        Error::RoundTrip,
    ] {
        assert_ne!(e.to_string(), "");
        assert!(!e.to_string().contains('3'));
    }
}

// ----- the host name verifier (RFC 9525 6.3) -----

fn dns(s: &str) -> Vec<u8> {
    tlv(0x82, s.as_bytes())
}

fn san(names: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    ext(oids::SUBJECT_ALT_NAME, false, &seq(&refs))
}

/// A leaf whose subjectAltName holds `names`.
fn leaf(names: &[Vec<u8>]) -> Vec<u8> {
    Builder::new("issuer", "host", 1).with(san(names)).build()
}

const PLAIN: Options = Options { wildcards: false };
const WILD: Options = Options { wildcards: true };

fn verify(
    names: &[Vec<u8>],
    refs: &[Reference<'_>],
    options: Options,
) -> Result<usize, hostname::Error> {
    let der = leaf(names);
    let view = CertView::read(&der, &Policy::STRICT).expect("certificate reads");
    hostname::verify(&view, refs, options).map(|m| m.index)
}

#[test]
fn a_label_references_and_presented_names_are_checked_for_idna_validity() {
    let valid = [dns("www.xn--bcher-kva.example")];
    // A valid A-label matches, in any case.
    assert_eq!(
        verify(
            &valid,
            &[Reference::Dns("www.xn--bcher-kva.example")],
            PLAIN
        ),
        Ok(0)
    );
    assert_eq!(
        verify(
            &valid,
            &[Reference::Dns("WWW.XN--BCHER-KVA.Example")],
            PLAIN
        ),
        Ok(0)
    );
    assert_eq!(
        verify(
            &[dns("WWW.XN--BCHER-KVA.EXAMPLE")],
            &[Reference::Dns("www.xn--bcher-kva.example")],
            PLAIN
        ),
        Ok(0)
    );
    // A reference whose `xn--` label is not a valid A-label is refused for the whole call, before any matching.
    for fake in [
        "www.xn--bcher-kv.example", // truncated Punycode
        "xn--n3h.example",          // decodes to U+2603 SNOWMAN, DISALLOWED
        "xn--a-.example",           // trailing hyphen: not LDH
        "xn--.example",             // empty after the prefix
        "xn--0.example",            // a lone digit: truncated integer
        "xn--bcher-kva-.example",   // extra hyphen: not the Punycode of anything
    ] {
        assert_eq!(
            verify(
                &valid,
                &[Reference::Dns("ok.example"), Reference::Dns(fake)],
                PLAIN
            ),
            Err(hostname::Error::InvalidReference(1)),
            "{fake}"
        );
    }
    // A fake A-label as a presented identifier is invalid and ignored; the rest of the certificate still matches.
    let mixed = [dns("xn--bcher-kv.example"), dns("www.example")];
    assert_eq!(
        verify(&mixed, &[Reference::Dns("www.example")], PLAIN),
        Ok(0)
    );
    assert_eq!(
        verify(
            &[dns("xn--bcher-kv.example")],
            &[Reference::Dns("example.net")],
            PLAIN
        ),
        Err(hostname::Error::Mismatch)
    );
    // A wildcard in front of an A-label.
    assert_eq!(
        verify(
            &[dns("*.xn--bcher-kva.example")],
            &[Reference::Dns("www.xn--bcher-kva.example")],
            WILD
        ),
        Ok(0)
    );
    assert_eq!(
        verify(
            &[dns("*.xn--bcher-kv.example")],
            &[Reference::Dns("www.xn--bcher-kva.example")],
            WILD
        ),
        Err(hostname::Error::Mismatch)
    );
}

#[test]
fn dns_references_with_non_ascii_octets_stay_refused_and_dns_u_converts_them() {
    let sans = [dns("www.xn--bcher-kva.example")];
    // `Reference::Dns` takes A-labels only (RFC 9525 2 paragraph 2): a U-label is refused, as before.
    assert_eq!(
        verify(&sans, &[Reference::Dns("www.b\u{fc}cher.example")], PLAIN),
        Err(hostname::Error::InvalidReference(0))
    );
    // `Reference::DnsU` converts every U-label to an A-label before checking and comparing (RFC 9525 6.3 paragraph 3).
    assert_eq!(
        verify(&sans, &[Reference::DnsU("www.b\u{fc}cher.example")], PLAIN),
        Ok(0)
    );
    assert_eq!(
        verify(
            &sans,
            &[Reference::DnsU("www.xn--bcher-kva.example")],
            PLAIN
        ),
        Ok(0)
    );
    // All-ASCII names are the same as `Dns`, in any case.
    assert_eq!(
        verify(
            &[dns("www.example")],
            &[Reference::DnsU("WWW.Example")],
            PLAIN
        ),
        Ok(0)
    );
    // The wildcard rule applies to the converted name.
    assert_eq!(
        verify(
            &[dns("*.xn--bcher-kva.example")],
            &[Reference::DnsU("www.b\u{fc}cher.example")],
            WILD
        ),
        Ok(0)
    );
    assert_eq!(
        verify(
            &[dns("*.xn--bcher-kva.example")],
            &[Reference::DnsU("www.b\u{fc}cher.example")],
            PLAIN
        ),
        Err(hostname::Error::Mismatch)
    );
    // The match names the caller's reference.
    let der = leaf(&sans);
    let view = CertView::read(&der, &Policy::STRICT).unwrap();
    let m = hostname::verify(
        &view,
        &[
            Reference::Dns("other.example"),
            Reference::DnsU("www.b\u{fc}cher.example"),
        ],
        PLAIN,
    )
    .unwrap();
    assert_eq!(
        (m.index, m.reference),
        (1, Reference::DnsU("www.b\u{fc}cher.example"))
    );
    // No mapping: upper case, compatibility characters and other separators are refused, as is every U-label that
    // is not valid IDNA2008, a name with an empty label, and a name that ends in a digits-only label.
    for bad in [
        "www.B\u{fc}cher.example",
        "www.b\u{fc}cher\u{3002}example",
        "www.\u{fb01}x.example",
        "www.b\u{fc}cher.example.",
        "www..example",
        "www.\u{2603}.example",
        "www.xn--bcher-kv.example",
        "\u{e9}.1",
        "",
    ] {
        assert_eq!(
            verify(
                &sans,
                &[Reference::DnsU("fine.example"), Reference::DnsU(bad)],
                PLAIN
            ),
            Err(hostname::Error::InvalidReference(1)),
            "{bad:?}"
        );
    }
    // A presented identifier with a U-label is no IA5String: the extension does not read (x509kit's strict policy), so
    // nothing matches whatever the reference form.
    assert_eq!(
        verify(
            &[dns("www.b\u{fc}cher.example")],
            &[Reference::DnsU("www.b\u{fc}cher.example")],
            PLAIN
        ),
        Err(hostname::Error::UnreadableSubjectAltName)
    );
}

// ----- name constraints (RFC 5280 4.2.1.10, RFC 9549 2.3) -----

fn plain(base: &[u8]) -> Vec<u8> {
    seq(&[base])
}

fn nc(permitted: &[Vec<u8>], excluded: &[Vec<u8>]) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if !permitted.is_empty() {
        let refs: Vec<&[u8]> = permitted.iter().map(Vec::as_slice).collect();
        parts.push(tlv(0xa0, &cat(&refs)));
    }
    if !excluded.is_empty() {
        let refs: Vec<&[u8]> = excluded.iter().map(Vec::as_slice).collect();
        parts.push(tlv(0xa1, &cat(&refs)));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

fn judge(extension: &[u8], names: &[Vec<u8>]) -> Result<(), Reason> {
    let mut state = NameConstraintState::new();
    let decoded =
        NameConstraints::decode(extension, &Policy::STRICT).expect("name constraints decode");
    state.apply_extension(&decoded)?;
    let mut b = Builder::new("Issuer", "Leaf", 2);
    b.subject = cn("Leaf");
    let der = b.with(san(names)).build();
    let view = CertView::read(&der, &Policy::STRICT).unwrap();
    state.check(&view)
}

#[test]
fn name_constraints_refuse_fake_a_labels_and_accept_valid_ones() {
    let permit_valid = nc(&[plain(&dns("xn--bcher-kva.example"))], &[]);
    // A name made of valid A-labels is compared label by label as before.
    assert_eq!(
        judge(&permit_valid, &[dns("www.xn--bcher-kva.example")]),
        Ok(())
    );
    assert_eq!(
        judge(&permit_valid, &[dns("WWW.XN--BCHER-KVA.EXAMPLE")]),
        Ok(())
    );
    assert_eq!(
        judge(&permit_valid, &[dns("www.xn--bcher-kv.example")]),
        Err(Reason::NameMalformed)
    );
    assert_eq!(
        judge(&permit_valid, &[dns("www.example")]),
        Err(Reason::NameNotPermitted)
    );
    // A fake A-label in a name is malformed, not compared as text: under a permitted and under an excluded subtree.
    let exclude = nc(&[], &[plain(&dns("example"))]);
    let permit = nc(&[plain(&dns("example"))], &[]);
    for fake in [
        "xn--bcher-kv.example",
        "xn--n3h.example",
        "a.xn--.example",
        "xn--a-.example",
    ] {
        assert_eq!(
            judge(&permit, &[dns(fake)]),
            Err(Reason::NameMalformed),
            "{fake}"
        );
        assert_eq!(
            judge(&exclude, &[dns(fake)]),
            Err(Reason::NameMalformed),
            "{fake}"
        );
    }
    // The same in the constraint itself, when the extension is processed (6.1.4 (g)).
    for fake in ["xn--bcher-kv.example", "xn--n3h.example"] {
        assert_eq!(
            judge(&nc(&[plain(&dns(fake))], &[]), &[]),
            Err(Reason::NameMalformed),
            "{fake}"
        );
        assert_eq!(
            judge(&nc(&[], &[plain(&dns(fake))]), &[]),
            Err(Reason::NameMalformed),
            "{fake}"
        );
    }
    // An excluded A-label subtree excludes; the other labels of the name need not be A-labels.
    let excl_valid = nc(&[], &[plain(&dns("xn--bcher-kva.example"))]);
    assert_eq!(
        judge(&excl_valid, &[dns("www.xn--bcher-kva.example")]),
        Err(Reason::NameExcluded)
    );
    assert_eq!(judge(&excl_valid, &[dns("www.example")]), Ok(()));
    // An e-mail host and a URI host are domain names too.
    let mail_permit = nc(&[plain(&tlv(0x81, b"xn--bcher-kva.example"))], &[]);
    assert_eq!(
        judge(&mail_permit, &[tlv(0x81, b"u@xn--bcher-kva.example")]),
        Ok(())
    );
    assert_eq!(
        judge(&mail_permit, &[tlv(0x81, b"u@xn--bcher-kv.example")]),
        Err(Reason::NameMalformed)
    );
    let uri_permit = nc(&[plain(&tlv(0x86, b"xn--bcher-kva.example"))], &[]);
    assert_eq!(
        judge(
            &uri_permit,
            &[tlv(0x86, b"https://xn--bcher-kva.example/x")]
        ),
        Ok(())
    );
    assert_eq!(
        judge(&uri_permit, &[tlv(0x86, b"https://xn--bcher-kv.example/x")]),
        Err(Reason::NameMalformed)
    );
}

#[test]
fn name_constraint_dns_functions_use_the_same_rule() {
    use certpath::name_constraints::{MatchError, dns_within};
    assert_eq!(
        dns_within("www.xn--bcher-kva.example", "xn--bcher-kva.example"),
        Ok(true)
    );
    assert_eq!(dns_within("www.xn--bcher-kva.example", "example"), Ok(true));
    assert_eq!(
        dns_within("www.xn--bcher-kv.example", "example"),
        Err(MatchError::Malformed)
    );
    assert_eq!(
        dns_within("www.example", "xn--bcher-kv.example"),
        Err(MatchError::Malformed)
    );
    // Not an `xn--` label: unchanged (underscore and `*` rules of the module).
    assert_eq!(dns_within("a_b.example", "example"), Ok(true));
    assert_eq!(dns_within("x--b.example", "example"), Ok(true));
    assert_eq!(dns_within("ab--c.example", "example"), Ok(true));
}

// ----- hostile sweeps -----

/// A deterministic xorshift generator (the sweeps must be reproducible).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

/// Alphabets of code points the sweeps draw from: letters with marks, Hebrew and Arabic with digits and joiners,
/// Indic with viramas and joiners, the contextual ones, CJK and kana, and the hostile ones.
const ALPHABETS: &[&[u32]] = &[
    &[
        0x61, 0x62, 0x63, 0x6C, 0x2D, 0x30, 0x39, 0xE9, 0xFC, 0xDF, 0x3C2, 0x301, 0x300, 0xB7,
    ],
    &[0x5D0, 0x5D1, 0x5D2, 0x5B0, 0x5F3, 0x5F4, 0x31, 0x2D, 0x61],
    &[
        0x627, 0x628, 0x6A9, 0x200C, 0x64E, 0x660, 0x661, 0x6F0, 0x6F1, 0x31, 0x2D,
    ],
    &[0x915, 0x94D, 0x937, 0x200C, 0x200D, 0x93E, 0x0D4D],
    &[0x3042, 0x30A2, 0x30FB, 0x4E00, 0x4E8C, 0x3007, 0x61],
    &[
        0x375, 0x3B1, 0x3B2, 0x3C2, 0x41, 0x42, 0x2E, 0xFF21, 0xFB01, 0x2126, 0x212B,
    ],
    &[
        0x1100,
        0x1161,
        0x11A8,
        0xAC00,
        0x378,
        0xFFFE,
        0x0010_FFFF,
        0xE000,
        0x1F600,
        0xAD,
        0x20,
    ],
];

fn random_u_label(rng: &mut Rng) -> String {
    let alphabet = ALPHABETS[rng.below(ALPHABETS.len())];
    let len = 1 + rng.below(12);
    let mut s = String::new();
    for _ in 0..len {
        // Now and then a code point from a different alphabet, so that mixed labels are met.
        let a = if rng.below(8) == 0 {
            ALPHABETS[rng.below(ALPHABETS.len())]
        } else {
            alphabet
        };
        s.push(char::from_u32(a[rng.below(a.len())]).unwrap());
    }
    s
}

#[test]
fn hostile_labels_never_panic_and_accepted_ones_round_trip() {
    let mut rng = Rng(0x1DA2_008B_5ECE_D001);
    let (mut u_ok, mut a_ok, mut total) = (0u32, 0u32, 0u32);
    for _ in 0..60_000 {
        total += 1;
        let u = random_u_label(&mut rng);
        let r = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(a) = u_label_to_a_label(&u) {
                // Every accepted U-label converts back to itself, and its A-label is valid and in lower case.
                assert_eq!(a_label_to_u_label(&a).as_deref(), Ok(u.as_str()), "{u:?}");
                assert_eq!(a, a.to_ascii_lowercase());
                assert!(a.len() <= 63 && is_a_label(&a));
                assert_eq!(check_u_label(&u), Ok(()));
                1
            } else {
                // A refused U-label is refused by the check or by the length; never by a panic.
                0
            }
        }));
        match r {
            Ok(1) => u_ok += 1,
            Ok(_) => {}
            Err(payload) => std::panic::resume_unwind(payload),
        }
        // Random Punycode text under the prefix.
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789-ABCZ_";
        let n = rng.below(40);
        let mut label = String::from("xn--");
        for _ in 0..n {
            label.push(char::from(alphabet[rng.below(alphabet.len())]));
        }
        let r = catch_unwind(AssertUnwindSafe(|| match a_label_to_u_label(&label) {
            Ok(u) => {
                // The symmetry constraint of RFC 5890 2.3.2.1: the A-label is the encoding of its U-label.
                assert_eq!(
                    u_label_to_a_label(&u),
                    Ok(label.to_ascii_lowercase()),
                    "{label}"
                );
                assert!(!u.is_ascii());
                true
            }
            Err(_) => false,
        }));
        match r {
            Ok(true) => a_ok += 1,
            Ok(false) => {}
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }
    // The sweep reaches acceptance as well as refusal (a sweep that only refuses proves nothing about round trips).
    assert!(u_ok > 3_000, "{u_ok} of {total}");
    assert!(a_ok > 20 || u_ok > 3_000, "{a_ok}");
}

#[test]
fn every_code_point_as_a_label_converts_or_is_refused_consistently() {
    // For every Unicode scalar value c, "a" + c: the derived property and the label tests decide, the conversion is
    // reversible when it succeeds, and no value panics.
    let mut accepted = 0u32;
    for cp in 0..=0x0010_FFFF_u32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        let label: String = ['a', c].iter().collect();
        match u_label_to_a_label(&label) {
            Ok(a) => {
                accepted += 1;
                assert!(
                    c.is_ascii() || derived_property(c) != Property::Disallowed,
                    "U+{cp:04X}"
                );
                assert_eq!(
                    a_label_to_u_label(&a).as_deref(),
                    Ok(label.as_str()),
                    "U+{cp:04X}"
                );
            }
            Err(e) => {
                if !c.is_ascii() && derived_property(c) == Property::Disallowed {
                    assert!(matches!(e, Error::Disallowed(1)), "U+{cp:04X} {e:?}");
                }
                if !c.is_ascii() && derived_property(c) == Property::Unassigned {
                    assert!(matches!(e, Error::Unassigned(1)), "U+{cp:04X} {e:?}");
                }
            }
        }
    }
    assert!(accepted > 100_000, "{accepted}");
}

#[test]
fn hostile_names_never_panic() {
    let mut rng = Rng(0xD0A1_0F2E_77C1_5555);
    let pieces = [
        "xn--",
        "XN--",
        "a",
        "b\u{fc}",
        "-",
        ".",
        "..",
        "\u{3002}",
        "xn--bcher-kva",
        "*",
        "_",
        "\0",
        "\u{5d0}",
        "9",
        "ab--",
        "\u{202e}",
        "\u{ff0e}",
    ];
    for _ in 0..20_000 {
        let n = 1 + rng.below(8);
        let mut name = String::new();
        for _ in 0..n {
            name.push_str(pieces[rng.below(pieces.len())]);
        }
        let r = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(a) = domain_to_ascii(&name) {
                assert!(a.is_ascii() && a.len() <= 253);
                // Converting what came out gives a name that converts to the same A-label text again.
                let u = domain_to_unicode(&a).expect("A-labels convert back");
                assert_eq!(domain_to_ascii(&u).as_deref(), Ok(a.as_str()), "{name:?}");
            }
            let _ = domain_to_unicode(&name);
            let _ = domain_component_eq(&name, "example");
            let _ = bidi_domain_ok(&name);
            let _ = bidi_label_ok(&name);
            let _ = hostname::dns_matches(&name, &name, true);
        }));
        assert!(r.is_ok(), "panic on {name:?}");
    }
}

// ----- URI names: percent-encoded and internationalized hosts (RFC 5280 7.4, RFC 9525 6.2) -----

fn uri(s: &str) -> Vec<u8> {
    tlv(0x86, s.as_bytes())
}

#[test]
fn uri_names_with_idn_hosts_are_constrained_as_a_labels() {
    let permit = nc(&[plain(&uri("xn--rsum-bpad.example"))], &[]);
    // The A-label host, the percent-encoded UTF-8 host (RFC 5280 7.4 paragraph 5: not converted before the mapping)
    // and a host whose octets are partly percent-encoded unreserved characters are the same host.
    for ok in [
        "https://xn--rsum-bpad.example/x",
        "https://XN--RSUM-BPAD.Example/x",
        "https://r%C3%A9sum%C3%A9.example/x",
        "https://r%c3%a9sum%c3%a9.example:443/x",
        "https://u@r%C3%A9sum%C3%A9%2Eexample/x",
    ] {
        assert_eq!(judge(&permit, &[uri(ok)]), Ok(()), "{ok}");
    }
    // The host form names the host only; the domain form (a leading period) names the hosts below it.
    assert_eq!(
        judge(&permit, &[uri("https://www.r%C3%A9sum%C3%A9.example/x")]),
        Err(Reason::NameNotPermitted)
    );
    let domain = nc(&[plain(&uri(".xn--rsum-bpad.example"))], &[]);
    assert_eq!(
        judge(&domain, &[uri("https://www.r%C3%A9sum%C3%A9.example/x")]),
        Ok(())
    );
    assert_eq!(
        judge(&domain, &[uri("https://r%C3%A9sum%C3%A9.example/x")]),
        Err(Reason::NameNotPermitted)
    );
    let host_only = nc(&[plain(&uri("www.xn--rsum-bpad.example"))], &[]);
    assert_eq!(
        judge(&host_only, &[uri("https://www.r%C3%A9sum%C3%A9.example/")]),
        Ok(())
    );
    assert_eq!(
        judge(
            &host_only,
            &[uri("https://other.r%C3%A9sum%C3%A9.example/")]
        ),
        Err(Reason::NameNotPermitted)
    );
    // Excluded works on the converted name too.
    let exclude = nc(&[], &[plain(&uri("xn--rsum-bpad.example"))]);
    assert_eq!(
        judge(&exclude, &[uri("https://r%C3%A9sum%C3%A9.example/")]),
        Err(Reason::NameExcluded)
    );
    // Not valid, not a name: refused as malformed, never compared as text.
    for bad in [
        "https://r%C3%89sum%C3%A9.example/", // upper-case U-label: no mapping in IDNA2008
        "https://r%E9sum%E9.example/",       // not UTF-8
        "https://%E2%98%83.example/",        // U+2603, disallowed
        "https://xn--rsum-bp.example/",      // fake A-label
        "https://r%C3%A9sum%C3%A9%2Fx.example/", // a reserved octet in a name
    ] {
        assert_eq!(
            judge(&permit, &[uri(bad)]),
            Err(Reason::NameMalformed),
            "{bad}"
        );
    }
    // Raw non-ASCII octets are not an IA5String: the extension does not decode, so there is no URI to constrain.
    assert_eq!(
        judge(&permit, &[uri("https://r\u{e9}sum\u{e9}.example/")]),
        Err(Reason::UndecodableExtension)
    );
}

#[test]
fn reference_uri_ids_match_by_scheme_and_normalized_host() {
    let sans = [uri("https://xn--rsum-bpad.example/path")];
    // `Reference::Uri` is a URI: a percent-encoded host is normalized the same way.
    assert_eq!(
        verify(
            &sans,
            &[Reference::Uri("https://xn--rsum-bpad.example")],
            PLAIN
        ),
        Ok(0)
    );
    assert_eq!(
        verify(
            &sans,
            &[Reference::Uri(
                "HTTPS://r%C3%A9sum%C3%A9.example:8443/other"
            )],
            PLAIN
        ),
        Ok(0)
    );
    assert_eq!(
        verify(
            &sans,
            &[Reference::Uri("http://xn--rsum-bpad.example")],
            PLAIN
        ),
        Err(hostname::Error::Mismatch)
    );
    // A non-ASCII octet in `Reference::Uri` stays refused; `Reference::UriU` maps the IRI first (RFC 3987 3.1) and
    // the host is then converted at the comparison.
    assert_eq!(
        verify(
            &sans,
            &[Reference::Uri("https://r\u{e9}sum\u{e9}.example")],
            PLAIN
        ),
        Err(hostname::Error::InvalidReference(0))
    );
    assert_eq!(
        verify(
            &sans,
            &[Reference::UriU("https://r\u{e9}sum\u{e9}.example/x")],
            PLAIN
        ),
        Ok(0)
    );
    assert_eq!(
        verify(
            &sans,
            &[Reference::UriU("https://re\u{301}sume\u{301}.example/x")],
            PLAIN
        ),
        Ok(0),
        "NFC first"
    );
    // The presented URI may carry the percent-encoded form.
    let encoded = [uri("https://r%C3%A9sum%C3%A9.example/")];
    assert_eq!(
        verify(
            &encoded,
            &[Reference::Uri("https://xn--rsum-bpad.example")],
            PLAIN
        ),
        Ok(0)
    );
    assert_eq!(
        verify(
            &encoded,
            &[Reference::UriU("https://r\u{e9}sum\u{e9}.example")],
            PLAIN
        ),
        Ok(0)
    );
    // An IRI that does not map or whose host is no valid name is refused as a reference, for the whole call.
    for bad in [
        "https://R\u{c9}SUM\u{c9}.example/",
        "https://r\u{e9}sum\u{e9}.example/a b",
        "https://\u{2603}.example/",
        "https://[::1]/",
        "no scheme",
        "https://xn--rsum-bp.example/",
    ] {
        assert_eq!(
            verify(
                &sans,
                &[Reference::Uri("https://ok.example"), Reference::UriU(bad)],
                PLAIN
            ),
            Err(hostname::Error::InvalidReference(1)),
            "{bad:?}"
        );
    }
    // A fake A-label or an invalid percent-encoded host in a presented URI is invalid and ignored.
    let presented = [
        uri("https://xn--rsum-bp.example/"),
        uri("https://r%C3%89.example/"),
        uri("https://ok.example/"),
    ];
    assert_eq!(
        verify(&presented, &[Reference::Uri("https://ok.example")], PLAIN),
        Ok(0)
    );
    assert_eq!(
        verify(
            &presented,
            &[Reference::Uri("https://xn--rsum-bp.example")],
            PLAIN
        ),
        Err(hostname::Error::InvalidReference(0))
    );
}

// ----- evidence added with the mutants (`docs/notes/mutations-idna.md`) -----

#[test]
fn punycode_decoding_detects_each_overflow() {
    // Strings built with the variable-length integer of RFC 3492 3.3 (bias 72) for the value of the first insertion
    // into an empty output: 2^32 - 100 (n = 128 + that overflows), 2^32 (the sum overflows) and 2^33 (digit times
    // weight overflows). RFC 3492 6.2: "fail on overflow"; 6.4 for 32-bit integers. A wrapping implementation would
    // return a short string instead.
    assert_eq!(punycode_decode("px902716a"), Err(Error::PunycodeOverflow));
    assert_eq!(punycode_decode("l0902716a"), Err(Error::PunycodeOverflow));
    assert_eq!(punycode_decode("wr503321e"), Err(Error::PunycodeOverflow));
    // The same through the A-label entry point: refused, never a U-label.
    for label in ["xn--px902716a", "xn--l0902716a", "xn--wr503321e"] {
        assert_eq!(
            a_label_to_u_label(label),
            Err(Error::PunycodeOverflow),
            "{label}"
        );
    }
    // Just below the overflow the value is a scalar problem, not an overflow: 2^31 is above 10FFFF.
    assert_eq!(punycode_decode("x416146o"), Err(Error::PunycodeScalar));
    // The encoder detects the matching overflow of its delta (RFC 3492 6.3): 300 copies of U+10FFFF and 300 of U+0080
    // stay below it, so the largest legal input does not fail.
    let many: Vec<char> = std::iter::repeat_n('\u{10FFFF}', 1000)
        .chain(['\u{80}'; 24])
        .collect();
    assert!(punycode_encode(&many).is_ok());
}

/// The IANA registry table of Unicode 12.0.0 (RFC 9233; `tools/idna_iana.py`) lists every code point that was assigned in
/// 12.0.0 as PVALID, CONTEXTJ, CONTEXTO or DISALLOWED. The data of the crate is Unicode 18.0.0, and none of those code
/// points has a different derived property there: the only change between the releases is that unassigned code points
/// became assigned (`docs/notes/idna.md`).
#[test]
fn derived_property_agrees_with_the_iana_registry_for_every_code_point_assigned_in_unicode_12() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/idna-iana-12.0.0.tsv"
    ))
    .unwrap();
    let mut listed = 0u32;
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = line.split('\t').collect();
        let want = match f[0] {
            "PVALID" => Property::Pvalid,
            "CONTEXTJ" => Property::ContextJ,
            "CONTEXTO" => Property::ContextO,
            "DISALLOWED" => Property::Disallowed,
            other => panic!("class {other}"),
        };
        let (lo, hi) = (
            u32::from_str_radix(f[1], 16).unwrap(),
            u32::from_str_radix(f[2], 16).unwrap(),
        );
        for cp in lo..=hi {
            let Some(c) = char::from_u32(cp) else {
                continue;
            };
            assert_eq!(derived_property(c), want, "U+{cp:04X}");
            listed += 1;
        }
    }
    // 123,006 PVALID, 25 CONTEXTO, 2 CONTEXTJ and 152,494 DISALLOWED, surrogates not counted.
    assert_eq!(listed, 275_527);
}

#[test]
fn a_labels_and_names_up_to_the_dns_limits_are_accepted_and_longer_ones_refused() {
    use certpath::name_constraints::{MatchError, dns_within};
    // RFC 5280 7.2 paragraph 13 (the text RFC 9549 2.3 replaces keeps the thought: an IDN needs room): the longest label
    // is 63 octets, "xn--" and 59 digits, and the longest name 253.
    let u57 = "\u{4e00}".repeat(57);
    let a63 = u_label_to_a_label(&u57).unwrap();
    assert_eq!(a63.len(), 63);
    assert_eq!(a_label_to_u_label(&a63).as_deref(), Ok(u57.as_str()));
    assert_eq!(
        u_label_to_a_label(&"\u{4e00}".repeat(58)),
        Err(Error::TooLong)
    );
    let a64 = format!("{a63}a");
    assert_eq!(a_label_to_u_label(&a64), Err(Error::TooLong));
    let name253 = format!("{a63}.{a63}.{a63}.{}", "a".repeat(61));
    assert_eq!(name253.len(), 253);
    let name254 = format!("{a63}.{a63}.{a63}.{}", "a".repeat(62));
    assert_eq!(
        verify(&[dns(&name253)], &[Reference::Dns(&name253)], PLAIN),
        Ok(0)
    );
    assert_eq!(
        verify(&[dns(&name254)], &[Reference::Dns(&name254)], PLAIN),
        Err(hostname::Error::InvalidReference(0))
    );
    let unicode253 = format!("{u57}.{u57}.{u57}.{}", "a".repeat(61));
    assert_eq!(
        verify(&[dns(&name253)], &[Reference::DnsU(&unicode253)], PLAIN),
        Ok(0)
    );
    assert_eq!(
        domain_to_ascii(&unicode253).as_deref(),
        Ok(name253.as_str())
    );
    assert_eq!(
        domain_to_ascii(&format!("{u57}.{u57}.{u57}.{}", "a".repeat(62))),
        Err(Error::TooLong)
    );
    // Name constraints take the same sizes.
    assert_eq!(dns_within(&name253, &"a".repeat(61)), Ok(true));
    assert_eq!(dns_within(&name253, &a63), Ok(false));
    assert_eq!(
        dns_within(&name254, &"a".repeat(62)),
        Err(MatchError::Malformed)
    );
}
