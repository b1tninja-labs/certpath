# Names (RFC 5280 section 7)

Read: RFC 5280 sections 7.1, 7.2, 7.3, 7.5; RFC 9549 sections 2.2 to 2.5; RFC 4518 sections 2 to 2.6.3 and Appendix A in full
(2026-12-04, with its five verified errata); RFC 3454 sections 3, 4 and Tables A.1, B.1, B.2, B.3, C.3, C.4, C.5, C.8 (from the
RFC Editor text in the primarysource mirror, which the generator parses). RFC 5280 7.4 (IRIs), RFC 3986 and RFC 3987 were read on
2026-12-05 for the URI work, with the IDNA2008 documents: `idna.md`.

## What section 7.1 requires

DN attribute comparison "MUST use the LDAP StringPrep profile (including insignificant space handling)" of RFC 4518
for PrintableString and UTF8String, with caseIgnoreMatch, the six-step preparation, case folding from RFC 3454 B.2 in the
map step and white space compression of RFC 4518 section 2.6.1 in step 6; attributes are treated as stored values.
Two attributes match when the types are equal and the prepared values are equal; RDNs match as sets of matching
attributes; DNs match when RDN count, order and each RDN match; DN1 is within DN2 when DN2 is a prefix. TeletexString,
BMPString and UniversalString support is optional. domainComponent compares case-insensitively (7.3).
Erratum 7658 (verified, editorial) fixes a hyperlink to RFC 4518 section 2.6.1.

## The problem

(As first written; "Built" below answers it.)

Stringprep needs Unicode data (case folding, normalization KC, prohibited and bidi tables). No first-party crate in
the portfolio holds it and `no_std` without tables cannot compare non-ASCII values. RFC 3454 is OBSOLETE (RFC 7564, in turn
obsoleted by RFC 8264) while RFC 5280 and RFC 4518 still name it; RFC 4518 itself is current. Owner decision D3: generate
the tables once from a named Unicode release; until then non-ASCII attribute values are `Unsupported` (fail closed),
never byte-compared. An ASCII-only comparison would still be a stringprep implementation (case folding and space
compression apply), so even that is a row.

## Domain names and email (RFC 9549 replaces 5280 7.2 and 7.5, amends 7.3 and 4.2.1.10)

- dNSName: case-insensitive exact match of the whole name for equality, label by label for constraints; names are stored as
  A-labels. Every `xn--` label must be a valid A-label (IDNA2008, `names::idna::is_a_label`), else the name is malformed under
  name constraints (2026-12-05, `idna.md`); the conversion of a U-label is the caller's, with `idna::domain_to_ascii` or
  `hostname::Reference::DnsU` (D9).
- rfc822Name: local-part exact, host-part case-insensitive ASCII; an internationalized local part goes in
  SmtpUTF8Mailbox (RFC 9598, not read); the particular-mailbox constraint form is removed by RFC 9549 2.2.
- domainComponent: label conversion to A-label, case-insensitive match. Built 2026-12-05 (`idna::domain_component_eq`): a
  non-ASCII value is a U-label and is converted by IDNA2008, an `xn--` value must be a valid A-label, and a value that is
  neither is `NameError::Malformed` (it was `Unsupported`); other ASCII values keep the plain case-insensitive comparison.
- RFC 6818 section 5 also amends 7.3; its text was not read and the interaction with RFC 9549 section 2.4 is unverified.

## Built (2026-12-04): `src/names/prep.rs`, `src/names/unidata.rs`, `tools/gen_unidata.py`

### Sources and the choice of Unicode release

`rfc_info`: RFC 4518 is PROPOSED STANDARD, current, 5 verified errata; RFC 3454 is OBSOLETE (RFC 7564, successor RFC 8264), 1
verified erratum (806, the appendix C format description, no effect) and two held; RFC 5280 is current, updated by
RFC 10007, 6818, 8398, 8399, 9549, 9598, 9608, 9618 and 9925, none of which changes 7.1. RFC 5280 7.1 still names RFC 4518
and RFC 3454 B.2, so the RFC 3454 tables are what the row follows.

RFC 4518 section 2 paragraph 4: "The character repertoire of this process is Unicode 3.2." RFC 3454 A.1 is the list of code
points unassigned in 3.2. The data is therefore **Unicode 3.2.0**, not a newer release: a newer NFKC could not be applied
consistently with a prohibition list that stops at 3.2. `primarysource` holds no Unicode corpus (`rfc_search` and
`iso_search` find no UAX #15 or UCD), so the files were downloaded once from unicode.org into a directory of their own
(`https://www.unicode.org/Public/3.2-Update/`): `UnicodeData-3.2.0.txt` (836989 bytes), `CompositionExclusions-3.2.0.txt`,
`DerivedNormalizationProps-3.2.0.txt`, plus for checks only `NormalizationTest-3.2.0.txt` and `CaseFolding-3.2.0.txt`. Their
SHA-256 are in the header of `src/names/unidata.rs` (the first three) and in `oracles.md` (the check-only files). The RFC
tables are parsed from the text of RFC 3454 and RFC 4518 in the primarysource mirror, whose SHA-256 are recorded in the same
header.

### What the generator does

`python -I tools/gen_unidata.py --unicode-dir <dir> --rfc3454 <rfc3454.txt> --rfc4518 <rfc4518.txt> --out src/names/unidata.rs`
(`--check` compares instead of writing). Standard library only. It emits: RFC 3454 A.1, C.3, C.4, C.5, C.8 and B.1 as sorted
ranges; B.2 (1371 rows, including the rows whose reason is "Additional folding") with a pool for the multi-code-point
values; RFC 4518 Appendix A (the combining marks, "definitive for the purposes of implementation"); and from UnicodeData the
canonical combining classes, the full compatibility decompositions (recursive, Hangul left algorithmic) and the primary
composites. The composition exclusions are computed (listed, singletons, non-starter decompositions) and the generator
**asserts** the computed set equals `Full_Composition_Exclusion` of `DerivedNormalizationProps-3.2.0.txt`. A FNV-1a checksum of
all tables is written beside them, and a unit test recomputes it from the statics (a hand edit of a table fails).

### The six steps as built

| Step | Built as | Source |
|---|---|---|
| 1 Transcode | none: input is a `&str` (UTF8String) or its ASCII subset (PrintableString); TeletexString transcoding is a local matter (§2.1 ¶4) and is not built | RFC 4518 §2.1 |
| 2 Map | nothing: U+00AD, 1806, 034F, 180B-180D, FE00-FE0F (erratum 860 corrects the text's `FF00-FE0F`), FFFC, the Cc and Cf list of ¶3, 200B; SPACE: 0009-000D, 0085 and the Zs, Zl, Zp list of ¶4; every other code point folded once by B.2 | §2.2, RFC 5280 7.1 ¶4 |
| 3 Normalize | NFKC with the 3.2.0 data | §2.3 |
| 4 Prohibit | A.1, C.8, C.3, C.4, C.5 and U+FFFD, tested on the normalized string; a hit is `PrepError::Prohibited` | §2.4 |
| 5 Check bidi | nothing ("Bidirectional characters are ignored") | §2.5 |
| 6 Insignificant space | §2.6.1 for attribute values: a SPACE followed by a combining mark (Appendix A) is not a space | §2.6.1 |

Consequences found while building: the B.2 row for U+037A puts a SPACE (then U+03B9) into the string in step 2, and that
SPACE takes part in step 6; C.8 is unreachable as a prohibition in this order (U+0340 and U+0341 are canonical singletons
that step 3 replaces, and the rest of C.8 is mapped to nothing by step 2), and C.5 cannot occur in a `str`; both tables are
kept because the RFC names them. RFC 3454 B.1 is covered by the lists of 4518 §2.2 (a unit test checks this) and the other
lists do not overlap B.2 (also checked).

### Wiring (`names::dn_matches`, `dn_within`, `self_issued` and everything that calls them)

`PrintableString` and `UTF8String` values go through `prep::prepare`; `IA5String` stays on `prepare_ascii` (the full
preparation agrees with it on every pair of ASCII characters, unit test), `domainComponent` keeps the 7.3 comparison, and
every other string type is unsupported unless byte-identical. Byte-identical encodings still match before any preparation
(unchanged behaviour). A failed step makes a comparison of non-identical values `NameError::Prohibited` ("Failure in any step
causes the assertion to evaluate to Undefined", RFC 4518 §2 ¶3): not a match and not a mismatch. In name constraints this is
`NameMalformed`; the path validator's `name_reason` still reports every `NameError` as `NameComparisonUnsupported`.

### Limits and open points

- Not built: TeletexString, BMPString and UniversalString preparation (optional in 5280 7.1), numericString and
  telephoneNumber handling (2.6.2, 2.6.3: other matching rules), substring assertion handling (2.6.1 ¶4 on; errata 1757 and
  1758 concern it), caseExactMatch (no B.2 fold) and the other matching rules of RFC 5280 7.1 ¶2 ("optional").
- Code points assigned after Unicode 3.2 are prohibited by the RFC and so are Undefined here; see D3 in `ROADMAP.md`.
- The normalization algorithm (decompose, canonical order, compose, Hangul) is the standard UAX #15 procedure, written here
  without the annex text (no corpus has it); its evidence is the differential in `oracles.md`, not a reading.
- Evidence: `src/names/prep/tests.rs`, `tests/names.rs` rows, `docs/notes/oracles.md` (NFKC against Python's Unicode 3.2.0
  database and the official `NormalizationTest-3.2.0.txt`; tables against Python's `stringprep` and `CaseFolding-3.2.0.txt`),
  `docs/notes/mutations-prep.md`.

## Legacy string types (2026-12-05, backlog B1)

Read: RFC 4518 2.1 (transcode); RFC 5280 4.1.2.4 paragraphs 8 and 10, 7.1 paragraph 1; X.690 8.23.5.2 Table 3; ISO-IR 102 and
103 (images). The decision record for `names::transcode`, `names::TeletexMapping`, `names::NameOptions` and
`Inputs::teletex_mapping`.

- **BMPString** is UCS-2: two octets per character, and a surrogate cell (U+D800 to U+DFFF) is not a character of the type.
  It is refused, not paired as UTF-16 would pair it (Python's `utf-16-be` decodes the pair; `tests/data/transcode-oracle.tsv`
  records the cases and the test requires a refusal). An odd octet count is refused. x509kit's reader refuses both first, so
  the transcoder's refusals are reachable only by calling it directly or if that check is relaxed.
- **UniversalString** is UCS-4: four octets per character, every value a Unicode scalar value (no surrogate, nothing above
  U+10FFFF).
- **TeletexString**: "a local matter" (4518 2.1 paragraph 4). The default `TeletexMapping::Refuse` keeps the old behaviour: two
  differing encodings are `NameError::Unsupported`, never a mismatch. `TeletexMapping::Latin1` reads every octet as ISO 8859-1,
  which is what OpenSSL 3.5.6 and the Python pkix reader do (`oracles.md`: OpenSSL chains a T61String root to a UTF8String
  issuer of the same text). It is exact for the legacy certificates that put Latin-1 text in a TeletexString (RFC 5280 section 8)
  and wrong for real T.61 (escape sequences, the non-spacing diacritical marks, the characters of the supplementary set that
  Latin-1 places elsewhere); a caller who does not know its population keeps `Refuse`.
- **T.61 itself is not built.** X.690 Table 3 gives a T61String the assumed G0 set of registration 102 and allows escape
  sequences; registrations 102 and 103 (read as images, there is no text layer) list the repertoire (88 and 67 characters,
  the non-spacing marks at 4/1 to 4/15, "used only in combination with either SPACE or certain basic Latin letters (see Rec.
  T.61)"). The Recommendation, which places the sets in an octet, lists the letters each mark may combine with and handles the
  escapes, is not in the corpus. A mapping written from the two registrations alone would guess at those rules, so none was.
  Reading T.61 first-hand is the next step if the owner wants it.
- **Wiring.** `Inputs::teletex_mapping` reaches the chaining match (6.1.3 (a) (4)), self-issuance (6.1 paragraph 15), and the
  `directoryName` name constraints (both the test of a name against the state and the intersection of two permitted sets). The
  CRL checker (`crl`) and the OCSP checker (`ocsp`) compare names with `dn_matches` under the default `Refuse`: a Teletex
  issuer there is unsupported unless byte-identical, as before.
- **Case folding differs from OpenSSL.** OpenSSL's canonical name form folds ASCII case only, so a root whose organization is the
  T61String `CAF<E acute>` does not chain to an issuer `caf<e acute>` (error 20, `tests/data/chains/legacy/verify.txt`); the RFC 4518
  preparation folds the whole text (RFC 3454 B.2), so certpath does.

## Upper bounds and key identifiers (2026-12-05, backlog B7, B8)

`src/profile.rs`. The bounds of RFC 5280 A.1 that attach to a name attribute: `ub-name` (name, surname, givenName, initials,
generationQualifier), `ub-common-name` 64, `ub-locality-name` 128, `ub-state-name` 128, `ub-organization-name` 64,
`ub-organizational-unit-name` 64, `ub-title` 64, `ub-serial-number` 64, `ub-pseudonym` 128, `ub-emailaddress-length` 255, and the
country name `SIZE (2)`. Each is `SIZE (1..ub)`, so an empty value is out of bounds. Lengths are in characters (A.1 paragraph 164);
a TeletexString is measured only under the Latin-1 mapping because a T.61 character can take one to four octets. The other
`ub-*` values of the list (`ub-domain-name-length`, `ub-x121-address-length`, ...) bound the X.411 O/R address types, which no
name attribute uses here; they are not measured. x509kit's profile lint has no such finding and its reader enforces none of the
bounds (measured with `compliance::asn1_upper_bounds_are_enforced`), so a request to its owner: a `Finding` per bound, or a
`ub` accessor, would let this module report through the lint. Policy: `Inputs::strict_profile` (default `false`) makes a
violation fatal (`Reason::UpperBoundExceeded`); real certificates exceed the bounds. `profile::violations` reports them without
refusing.

Key identifiers: `critical::classify` recognises subjectKeyIdentifier, authorityKeyIdentifier and cRLDistributionPoints
(decoded; malformed is `UndecodableExtension` whatever the criticality). The consistency check (AKI `keyIdentifier` equals the
issuer's SKI, both present) is `profile::key_identifier_mismatch`, applied only under `strict_profile`; the issuer is the
previous certificate of the path or the anchor certificate (an anchor given as a name and key has no SKI to compare with).
authorityCertIssuer and authorityCertSerialNumber are not compared.
