# IDNA2008 and URIs (M11 backlog B2 and B3)

Built 2026-12-05 as `src/names/idna.rs` (with the generated `src/names/idna_data.rs`) and `src/names/uri.rs`, exported as
`certpath::names::idna` and `certpath::names::uri`. Tests: `tests/idna.rs`, `tests/uri.rs`, the unit tests of
`src/names/idna/tests.rs` and the two rows of `tests/compliance.rs`. Mutants: `docs/notes/mutations-idna.md`. The owner goal
of 2026-12-05 is full standards compliance, first-party, in priority order; nothing here is a third-party dependency.

## What was read

Every document was checked with `rfc_info` and `rfc_errata` on 2026-12-05 and read through `rfc_read`; line ranges are the
tool's (the RFC Editor text as served).

| Document | Status | Read | Errata and updates |
|---|---|---|---|
| RFC 3492 Punycode | PROPOSED STANDARD, current; updated by RFC 5891 | section 5 (438-500), 6 with 6.1 to 6.4 (501-761), 7.1 sample strings (764-918) | erratum 265 (verified, technical): "maxint" in 6.4 should be "the maximum value of an integer variable"; the code uses `u32::MAX` with checked arithmetic. One held, one rejected, no effect |
| RFC 5890 Definitions | PROPOSED STANDARD, current; obsoletes RFC 3490, updates RFC 4343 | 2.3.1, 2.3.2.1 to 2.3.2.6, 2.3.3 (391-842) | 4695 and 4696 (verified, editorial): the extended U-label length is "up to 252 octets", not characters: `MAX_U_LABEL` is 252 octets. 7291 (verified) is about the `Updates` header |
| RFC 5891 Protocol | PROPOSED STANDARD, current; obsoletes RFC 3490 and 3491, updates RFC 3492 | 4.1 to 4.5 (349-529), 5.1 to 5.6 (530-704) | 3969 held, editorial (the reference for "combining mark") |
| RFC 5892 Code points | PROPOSED STANDARD, current; **updated by RFC 8753** | 2.1 to 2.10, 3, 4 (235-576), Appendix A (691-1089); Appendix B (1090-3882) as text through the generator | 3312 verified (the contextual rule is evaluated for every occurrence): adopted by RFC 8753 6 and built that way |
| RFC 8753 IDNA review for new Unicode versions | PROPOSED STANDARD, current; updates RFC 5892 | 3, 4, 5, 6 (165-355), Appendix A (562-605) | none |
| RFC 9233 IDNA2008 and Unicode 12.0.0 | PROPOSED STANDARD, current | 1, 4, 5, 6, 7 (86-181, 470-526); outline | none |
| RFC 5893 Bidi | PROPOSED STANDARD, current | 1.1, 1.4, 2 (90-120, 184-333) | none |
| RFC 9549 Internationalization updates to RFC 5280 | PROPOSED STANDARD, current; obsoletes RFC 8399 | 2 in full (140-333) | 9230 (verified, technical): a code point in an example of section 1; no effect |
| RFC 9525 Service identity | PROPOSED STANDARD, current | 6.3 (799-857) | none on 6.3 |
| RFC 5280 7.4 | current | 7.4 (5568-5649) | none on 7.4 |
| RFC 3986 URI generic syntax | INTERNET STANDARD (STD 66), current; updated by RFC 7320, 8820 | 3.2.2 (1016-1203), 5.2.4 (1837-1944), 6.2 (2173-2400) | 7590 (verified, editorial, a hyperlink in 5.2.4) |
| RFC 3987 IRIs | PROPOSED STANDARD, current | 2.2 (357-519), 3.1 (534-751), 5.3.2 and 5.3.3 (1348-1576) | 629 and 631 (verified, editorial) |
| RFC 9110 HTTP semantics | INTERNET STANDARD (STD 97), current | 4.1 to 4.2.3 (1000-1200 as paged) | none read |
| RFC 4516 LDAP URL | PROPOSED STANDARD, current | 3 paragraph 3 (line 262) by `rfc_grep` | none verified |
| RFC 1738 URLs | PROPOSED STANDARD, **OBSOLETE** (RFC 4248 and 4266 for two schemes, RFC 3986 updates it) | 3.2 paragraph 2 (line 332) by `rfc_grep` | cited only for the ftp default port, which no later RFC restates |

Not read: RFC 5893 sections 3 to 8, RFC 5894 (rationale), RFC 5895 (mapping), RFC 6452 (Unicode 6.0; only its summary in RFC
9233 1 paragraph 6), the appendices of RFC 9233, RFC 3987 sections 3.2 and 4 (URI to IRI, bidirectional IRIs), UTS #46.

RFC 9549 2.3 says what path validation does with a name: a case-insensitive exact match on the whole name for equality, label
by label for constraints; the conversion of U-labels to A-labels is the **issuer's** duty (2.3, 2.4, 2.5), and converting
A-labels to U-labels is for display. It does not say that a validator checks an A-label for validity; that check is this
crate's choice (fail closed, below).

## The Unicode release: 18.0.0

IDNA2008 takes its characters from the Unicode properties of the current release (RFC 5892 2 and 3; RFC 8753 4 paragraph 2:
every review since Unicode 6.0 kept Unicode and not the older IDNA values), unlike RFC 4518, which fixes Unicode 3.2 in its
text (RFC 4518 2 paragraph 4; `names.md`). The data is therefore the current release on 2026-12-05, **18.0.0**
(`https://www.unicode.org/Public/UCD/latest/`, files dated 2026-06 to 2026-08). The files were downloaded into directories of
their own outside the repository (`https://www.unicode.org/Public/18.0.0/ucd/`: `UnicodeData.txt`, `DerivedCoreProperties.txt`,
`PropList.txt`, `Scripts.txt`, `ArabicShaping.txt`, `CaseFolding.txt`, `Blocks.txt`, `HangulSyllableType.txt`,
`CompositionExclusions.txt`, `DerivedNormalizationProps.txt`, `extracted/DerivedJoiningType.txt`); their SHA-256 are in the
header of `src/names/idna_data.rs`. `primarysource` holds no Unicode corpus.

Three further releases were generated once, into scratch, for the checks below: 5.2.0 (the release of RFC 5892 Appendix B), 12.0.0
(the release of the IANA registry) and 16.0.0 (the release of Python 3.14's `unicodedata`).

**What the IETF has and has not reviewed.** RFC 5892 gives the algorithm; the IANA registry "IDNA Rules and Derived Property
Values" holds its result per release (RFC 8753 5: the registry is a convenience, not the definition). IANA publishes the table
of Unicode 12.0.0 as the latest (the dated URLs of 16.0.0, 17.0.0 and 18.0.0 answered 404 on 2026-12-05). RFC 6452 (5.2.0 to 6.0.0, summarized in RFC 9233 1 paragraph 6)
and RFC 9233 (6.0.0 to 12.0.0) **added no exception** (RFC 9233 5 paragraph 1): rule G of RFC 5892 2.7 is empty and
so is the generator's. For 13.0 to 18.0 no RFC exists (RFC 8753 4 paragraph 3 asks for one only when an incompatible change is
found). The generator at 12.0.0 and at 18.0.0 differ in **no code point that was assigned in 12.0.0**: all 34,880 differences are
code points that were UNASSIGNED in 12.0.0 (32,649 now PVALID, 2,231 DISALLOWED), so there is no incompatible change to
review; the newly assigned PVALID code points have not been through the RFC 8753 3.2 "new code point analysis". A caller who
wants the reviewed set only regenerates with `--version 12.0.0` (a one-line change of the command, identical to the IANA
table); this crate follows the owner's instruction to use the current release.

## The generator and the checks of the data

`python -I tools/gen_idna_data.py --unicode-dir <dir> --version 18.0.0 --rfc5892 <rfc5892.txt> --out src/names/idna_data.rs`
(`--check` regenerates in memory and compares). Standard library only, not even `unicodedata`. It computes, for all 1,114,112
code points, RFC 5892 section 3 with the categories of section 2: A (gc in Ll, Lu, Lo, Nd, Lm, Mn, Mc), B (NFKC, case fold,
NFKC unstable: the generator has its own UAX #15 NFKC and the full case folding of CaseFolding.txt status C and F), C
(`Default_Ignorable_Code_Point`, `White_Space`, `Noncharacter_Code_Point`), D (three blocks), E (LDH), F (the section 2.6
table, **parsed from the RFC text** and checked against the set it prints), G (empty), H (`Join_Control`), I (Hangul jamo
L, V, T), J (unassigned and not a non-character). It also emits what the contextual rules and the other tests need: the
General_Category M ranges, the virama (ccc 9), the Joining_Type L, D, R and T ranges (explicit lines of ArabicShaping.txt, else T
for Mn, Me and Cf), the Script ranges of Greek, Hebrew and Hiragana, Katakana and Han, the Bidi_Class of every assigned code
point, the canonical combining classes, the canonical decompositions and the primary composites for NFC. Assertions in the
generator: the computed composition exclusions equal `Full_Composition_Exclusion`; the Joining_Type computed from
ArabicShaping.txt equals `DerivedJoiningType.txt`; every file's first line names the release.

| Check (each run once, 2026-12-05) | Result |
|---|---|
| generator at **5.2.0** against RFC 5892 Appendix B (non-normative, 5.2) | all 1,114,112 code points agree (`--compare-rfc5892`) |
| generator at **12.0.0** against the IANA registry (`idna-tables-properties.csv`, SHA-256 160b72e3...3dd743; RFC 9233) | all 1,114,112 agree (`--compare-iana`) |
| Rust data (18.0.0) against that registry, for every code point it lists as PVALID, CONTEXTJ, CONTEXTO or DISALLOWED | agree (`idna::derived_property_agrees_with_the_iana_registry_for_every_code_point_assigned_in_unicode_12`; extract `tests/data/idna-iana-12.0.0.tsv`) |
| Rust data (18.0.0) against the `idna` package 3.20 (Python, IDNA2008, tables for Unicode 18.0.0), a **one-time labelled differential** (`tools/idna_oracle.py`) | PVALID 155,655, CONTEXTJ 2, CONTEXTO 25: identical sets (`idna::derived_property_agrees_with_the_published_idna_tables_at_unicode_18`; extract `tests/data/idna-derived-idna-3.20-unicode-18.0.0.tsv`) |
| generator at **16.0.0** against `D:\code\idnawire` (first-party Python IDNA2008, Unicode 16.0.0), one time | all 1,114,112 agree |
| generator at **16.0.0** against the interpreter's `unicodedata` (Unicode 16.0.0) and `str.casefold` | General_Category, combining class, Bidi_Class, NFKC(casefold(NFKC)) and NFC of every code point agree (`--oracle-unicodedata`) |
| Rust NFC against Unicode's `NormalizationTest.txt` 18.0.0 | every line passes (about 20,000 in the whole file, run with `CERTPATH_NORMALIZATION_TEST_IDNA`; the committed extract `tests/data/idna-nfc-18.0.0.tsv` leaves out Part 1) |
| Rust Punycode against the RFC 3492 7.1 samples A to S, and against 800 vectors from Python's `punycode` codec | encode and decode agree exactly (`tools/punycode_vectors.py`) |

Python's `encodings.idna` is IDNA2003 and is not used. UTS #46 data (IdnaMappingTable.txt, IdnaTestV2.txt) is not IDNA2008 and
is not used as an oracle for PVALID. The Unicode data files are distributed under the Unicode License v3
(`https://www.unicode.org/license.txt`), whose notice is in the header of the generated file and of the committed extracts; the
IANA registry is CC0 (`https://www.iana.org/help/licensing-terms`).

## What is built, and where

| Rule | Where |
|---|---|
| Punycode, RFC 3492 5, 6.1 to 6.3, overflow detection of 6.4 (32-bit, checked arithmetic), lower- and upper-case digits decoded, lower case written | `idna::punycode_encode`, `punycode_decode` |
| derived property, RFC 5892 3 | generated `DERIVED`; `idna::derived_property` |
| contextual rules, RFC 5892 A.1 to A.9 with RFC 8753 6, **every occurrence** | `idna::check_u_label` (private `context_ok`, `zwnj_ok`) |
| U-label validity, RFC 5890 2.3.2.1, RFC 5891 4.2 and 5.4: at least one non-ASCII code point, no DISALLOWED or UNASSIGNED, NFC, hyphen rules, leading combining mark, contexts, Bidi | `idna::check_u_label` |
| A-label to U-label with the symmetry test (RFC 5891 5.3 paragraph 1, RFC 5890 2.3.2.1 paragraph 5) | `idna::a_label_to_u_label`, `is_a_label` |
| U-label to A-label, 63 octets (RFC 5891 4.4, 5.5) | `idna::u_label_to_a_label` |
| names: `domain_to_ascii`, `domain_to_unicode` (RFC 9525 6.3 paragraph 3, RFC 9549 2.3 display) | `idna` |
| Bidi rule, RFC 5893 2 (label-level as RFC 5891 4.2.3.4 applies it, and the whole-name rule) | `idna::bidi_label_ok`, `bidi_domain_ok` |
| domainComponent as an A-label, RFC 9549 2.4 | `idna::domain_component_eq`, used by `names::values_match` |
| host name verifier: `xn--` labels must be valid A-labels; `Reference::DnsU` and `UriU` | `hostname` |
| name constraints: every `xn--` label of a dNSName, rfc822Name host, URI host and of a constraint must be a valid A-label | `name_constraints::labels_valid`, `smtp_domain` |
| IRI to URI, RFC 3987 3.1 with RFC 5280 7.4 paragraphs 2 to 5 | `uri::iri_to_uri` |
| syntax-based and scheme-based normalization, RFC 5280 7.4 paragraphs 6 to 12 | `uri::normalize`, `uri::uris_equal` |
| the DNS host of a URI name, percent-encodings normalized and an IDN host converted to A-labels | `uri::normalize_host`, `name_constraints::uri_host_normalised`, `hostname` |

## Choices where the text leaves room (all of them towards refusing)

- **The strict validity test.** RFC 5891 5.4 lets a lookup skip the CONTEXTO rules and the Bidi rule (paragraphs 7 and 10);
  this crate applies every test of 4.2 to every `xn--` label it compares: an A-label is valid when it decodes, its U-label is
  valid, and the U-label encodes back to the same label. A fake A-label is `Malformed` under name constraints and an invalid
  presented or reference identifier in the host name verifier. RFC 9549 does not ask for it (above).
- **No mapping** (RFC 5891 4.1, 5.2): an upper-case or compatibility character in a U-label is refused. The A-label is
  lower-cased before it is decoded (5.3 paragraph 1), so the case of an A-label does not matter. The separator is the full
  stop only (an ideographic full stop is DISALLOWED).
- **R-LDH labels.** A label with `--` in the third and fourth places that does not start with `xn--` must not be processed as an
  ordinary LDH label (RFC 5890 2.3.1 paragraph 6). `domain_to_ascii` refuses it; the verifier and the name constraint code leave
  such a label as the ASCII name it is (it matches itself), because refusing it there would refuse real names that no IDNA text
  applies to.
- **The Bidi rule is label-level** in a validity check (RFC 5891 4.2.3.4: a label with a right-to-left character), and not
  applied to the ASCII labels of a name that also holds one. RFC 5893 2 would apply it to every label of a "Bidi domain name";
  `bidi_domain_ok` does so for a caller who wants it. Applying it in the verifier would refuse `1.xn--...` style names.
- **U-labels of a certificate are not accepted.** A certificate's `IA5String` cannot hold one (x509kit refuses the extension);
  `Reference::Dns` still refuses any non-ASCII octet (RFC 9525 2 paragraph 2) and `Reference::DnsU` converts it. This closes
  the deviation D9 for the opt-in form and keeps the refusal as the default for the old form.
- **Lengths.** A-label at most 63 octets, name at most 253, U-label at most 252 octets (RFC 5890 erratum 4695), Punycode work at
  most 1024 octets, URI at most 8192 octets: every check runs before any allocation proportional to the input.
- **What a refusal costs.** Names registered under IDNA2003 with characters IDNA2008 disallows (the snowman `xn--n3h.com`,
  emoji, upper-case or compatibility characters) are refused as references. Two x509-limbo `webpki::cn` cases are now answered
  by this refusal and were removed from `tests/data/limbo_divergences.tsv` (`conformance.md`).

## B3: IRIs and URIs

A URI of a certificate is an `IA5String`, so an IRI occurs only in a **reference** a caller builds. RFC 5280 7.4 asks for:
the mapping of RFC 3987 3.1 (NFC first, the `ireg-name` not converted before the percent-encoding step), and, before two URIs are
compared, case normalization, percent-encoding normalization, path segment normalization, conversion of IDNs to A-labels, and
scheme-based normalization for `ldap`, `http`, `https` and `ftp`; the comparison is a case-sensitive exact match.

- Scheme-based normalization (an unrecognized scheme gets none): an empty or default port removed (80, 443 from RFC 9110 4.2.1,
  4.2.2; 21 from RFC 1738 3.2, obsolete but the only definition; 389 from RFC 4516 3), an empty path of a URI with an authority
  replaced by `/` (RFC 3987 5.3.3 paragraph 3; RFC 9110 4.2.3 paragraph 4 for http and https). Delimiters of empty components and the
  fragment are kept (RFC 3987 5.3.3 paragraph 5). A port with leading zeros is not equated with the default one (the RFCs do not).
- Percent-encodings: an encoded unreserved octet is decoded, every other triplet keeps its octet with upper-case digits
  (RFC 3986 6.2.2.1, 6.2.2.2). A host is lower-cased except the digits of a triplet (3.2.2 paragraph 3). A host with
  percent-encoded octets of 0x80 and above is decoded as UTF-8 and converted by IDNA2008 (`uri::normalize_host`); a reserved
  octet in an internationalized name, bytes that are not UTF-8 and an invalid IDN are errors.
- The IRI mapping fails for the ASCII characters a URI cannot hold (RFC 3987 3.1 paragraph 29), for code points outside `ucschar`
  and `iprivate`, and for a private-use code point outside the query (2.2 paragraph 2).
- Dot segments are removed with the algorithm of RFC 3986 5.2.4. A path without an authority that would start with `//` after
  that is refused rather than rewritten.
- In name constraints a URI name keeps the rules of `nameconstraints.md` (a fully qualified host, no IP address) with one
  change: a host with percent-encodings is no longer "not constrainable" when it normalizes: `host%2Eexample.com` is
  `host.example.com`, `r%C3%A9sum%C3%A9.example` is `xn--rsum-bpad.example`. A URI constraint is still an ASCII host or domain.
- `Reference::Uri` is an ASCII URI (a percent-encoded host is normalized); `Reference::UriU` is an IRI mapped first.

Not done: the URI to IRI conversion of RFC 3987 3.2 (display), bidirectional IRIs (RFC 3987 4), normalization of the userinfo or
query beyond the percent-encoding step, scheme-based rules for other schemes (`mailto` host case), protocol-based normalization
(RFC 3986 6.2.4), a full RFC 3986 grammar check of the IPv6 literal beyond `core::net::Ipv6Addr`, and any URI equality inside the
path algorithm (no step of RFC 5280 6 compares URIs; `uris_equal` is a utility for callers).

## Not done

- A Unicode release other than 18.0.0 at run time; the generator writes another by command line, the crate holds one.
- UTS #46, IDNA2003 transitional processing and any mapping of user input (RFC 5895).
- A public suffix list, registry restrictions (RFC 5891 4.3) and confusable detection (RFC 5890 4.4): the verifier does not
  decide whether a name should have been issued.
- RFC 8753 3.2 review of the code points assigned after Unicode 12.0.0 (above).
- The display direction as a feature of the validator: `domain_to_unicode` exists; the validator has no user interface (RFC 9549 2.3
  paragraph 4 is `na`).
