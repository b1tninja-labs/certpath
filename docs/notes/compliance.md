# Conformance matrix: how it was made and what it found

Started 2026-12-05 on the owner goal of that date: full standards compliance is the eventual goal, built first-party; nothing is
excluded, only prioritised. The tables are `docs/compliance/rfc5280.tsv`, `rfc9525.tsv` and `rfc6960.tsv`;
`docs/compliance/README.md` says how to read them, counts them and orders the backlog.

## Method

1. Status of every document with `rfc_info` (2026-12-05): RFC 5280 current, updated by RFC 10007, 6818, 8398 (obsolete), 8399
   (obsolete), 9549, 9598, 9608, 9618, 9925. RFC 8398 is obsoleted by RFC 9598, RFC 8399 by RFC 9549; neither was read or
   tabulated. RFC 6960 current, updated by RFC 8954 and RFC 9654; RFC 9525 current; RFC 5937 informational, current.
2. `rfc_read` with view `normative` for RFC 5280 (whole document, 515 lines of statements), RFC 9525, RFC 6960, RFC 6818,
   RFC 9549, RFC 9598, RFC 9608, RFC 9618, RFC 9925, RFC 10007 and RFC 5937. That view lists the paragraphs that hold one of the
   RFC 2119 keywords, with the paragraph number (`§6.1.4¶28`) the ids use. It leaves out the algorithm steps of sections 6.1.3
   to 6.1.5 and 6.3.3, which say "verify" and "set" without a keyword; those were read as plain text (`rfc_read` of
   `RFC5280§6.1.3`, `RFC5280:4775-5109`, `RFC5280:5110-5398`) and are rows of level `STEP`. RFC 9525 section 6.3 and 6.4 and
   RFC 6960 section 3.2 and 4.2.2.2 were read as plain text because the normative view cuts their lists. RFC 9608 section 4
   (the amended step (a)(3)) likewise.
3. A row per paragraph, split (`a`, `b`) where one paragraph binds two roles. The statement is a paraphrase. The role is the
   party the statement binds. Statuses and the test column are in `docs/compliance/README.md`.
4. Every `ok` row's tests were taken from the matrix of `ROADMAP.md` (whose rows were mutation-checked by their authors:
   `docs/notes/mutations-*.md`, `docs/notes/audit.md`) or written for this matrix (`tests/compliance.rs` and three tests in
   `tests/crl.rs`). `tests/compliance_sync.rs` checks that each named test exists, is a `#[test]` and is not ignored.
5. Where the existing tests did not show a behaviour, it was probed first with a test, and the result decided the status.

## Measured, with the result

| Probe | Result |
|---|---|
| serial numbers of 20 octets, 21 octets with the leading zero, zero, negative | all validate (4.1.2.2, Appendix B) |
| unique identifiers in a version 2 and 3 certificate; in version 1 | parsed and ignored; refused |
| extensions in a version 1 and 2 certificate | refused as unreadable |
| empty issuer name against a named anchor | fails closed |
| policy OIDs of 20 arcs, of 2^28-1 | held, compared and returned |
| noRevAvail in a CA, beside cRLDistributionPoints, freshestCRL, `id-ad-ocsp` | **accepted, and the revocation step skipped: a defect against RFC 9608 3** (CA case was checked as usual); fixed |
| version 1 complete CRL | used |
| CRL numbers of 20 octets, delta against complete, shorter against longer | compared as integers |
| CRL whose outer and inner signature algorithms differ | not used |

## The defect and its fix

RFC 9608 3 says a certificate with noRevAvail that is a CA, or that has cRLDistributionPoints, freshestCRL or an `id-ad-ocsp`
access method, is invalid for the relying party. `revocation::skips_status_check` refused the skip only for a CA. A leaf that
carried noRevAvail and a distribution point was accepted with no revocation check. `revocation::no_rev_avail_misused`
(`src/revocation.rs`) reads x509kit's profile lint (`Finding::NoRevAvailInCa`, `Finding::NoRevAvailWithRevocationInfo`, and
`Finding::MalformedExtension` for an extension the lint could not decode) and `validate` fails the path before the
revocation lookup, with `Step::Revocation` and the new `Reason::NoRevAvailMisused`. The extension counts only with the DER
NULL value both RFCs define. `CertView::profile_findings` is new (`src/reader.rs`). The test for the old CA behaviour
(`revocation::norevavail_and_ocsp_nocheck_skip_the_status_check`) now expects no lookup for noRevAvail and a lookup for
ocsp-nocheck.

## Things the tables do not say but a reader should know

- A row marked `ok` for a `certificate issuer` role means the validator checks it; the others are `na` and, where x509kit's
  lint has the rule, name the finding. x509kit's lint (`x509kit::profile`) covers 31 of the issuer rows in `rfc5280.tsv`.
- The normative view of RFC 5280 is of RFC 5280 alone. Where an amendment replaces a paragraph (RFC 9618 for 6.1.3 (d) to (f),
  6.1.4 (a), (b), 6.1.5 (g); RFC 9549 for 7.2 to 7.5; RFC 10007 for 6.3.3 (f); RFC 9608 for 6.1.3 (a)(3)), the old row stays
  and its note says what replaced it, with the amendment's own row beside it.
- Two statuses are judgements: `partial` rows say what is missing; `ok` rows whose test was not written here rest on the
  description in the `ROADMAP.md` row of that test. A mutation of the code, one at a time, is the check that an `ok` row's test
  can fail; `docs/notes/mutations-compliance.md` lists what was run for the tests written here.
- The tool findings: `rfc_read` view `normative` marks only paragraphs with a keyword, so it returns the ASN.1 appendix
  paragraphs that contain `OPTIONAL` or `MUST` in comments and not the 6.1.x steps; the ids use its paragraph numbers.
