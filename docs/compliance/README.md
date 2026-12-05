# Conformance matrix

Written 2026-12-05. Owner goal (2026-12-05): full standards compliance is the eventual goal, built first-party; nothing is
excluded, only prioritised. The three tables here say, statement by statement, where `certpath` stands. They are data:
`tests/compliance_sync.rs` checks them against the test suite, so a row cannot say `ok` for a test that is not there.

| File | Rows | ok | partial | open | na | deviation |
|---|---|---|---|---|---|---|
| rfc5280.tsv | 344 | 208 | 16 | 0 | 120 | 0 |
| rfc9525.tsv | 34 | 18 | 0 | 0 | 16 | 0 |
| rfc6960.tsv | 46 | 33 | 3 | 0 | 10 | 0 |

## What is in them

- `rfc5280.tsv`: RFC 5280 section 1 to section 8, appendix A and appendix B, wherever the text says MUST, MUST NOT, REQUIRED,
  SHALL, SHOULD, SHOULD NOT or RECOMMENDED (the list that `rfc_read` view `normative` gives for each document), plus the
  algorithm steps of section 6.1 and 6.3.3, which carry no keyword but are what "functionally equivalent" (6 paragraph 2) is
  measured against (level `STEP`), plus the rows of the documents that amend or accompany it that certpath claims:
  RFC 6818, RFC 9549, RFC 9598, RFC 9608, RFC 9618, RFC 9925, RFC 10007, RFC 5937 and RFC 5914 (the trust anchor format, 2026-12-05). RFC 8398 and RFC 8399 are obsolete
  (RFC 9598 and RFC 9549 replace them) and have no rows.
- `rfc9525.tsv`: RFC 9525 section 2 to section 7, the service identity statements. The ones addressed to protocol
  specification authors and service providers are `na`.
- `rfc6960.tsv`: RFC 6960 where certpath claims it: the response a relying party receives (sections 2.2, 3.2, 4.2, 4.3,
  4.4.8 and B.2), and since the fetching package `extras/certpath-fetch` the request and its transport (appendix A.1 and A.2,
  with the rows of RFC 9919 3.1.1 and 6 and RFC 9654 2.1 paragraph 2 that bind the same client). The responder's statements are
  `na`, and so is the signed request: certpath signs no response and the fetching package builds unsigned requests only.
  RFC 8954 and the rest of RFC 9654 (the nonce) are not tabulated; the OCSP rows of `ROADMAP.md` M4 record that reading.
- Document status was read with `rfc_info` on 2026-12-05: RFC 5280 current, updated by RFC 10007, 6818, 8398 (obsolete),
  8399 (obsolete), 9549, 9598, 9608, 9618, 9925; RFC 9549 obsoletes 8399; RFC 9598 obsoletes 8398; RFC 6960 current, updated
  by RFC 8954 and 9654; RFC 9525 current (obsoletes RFC 6125); RFC 5937 informational, current.

Columns: `id` is the document, section and paragraph as `rfc_read` numbers them (`RFC5280§4.2.1.9¶3`; `a`, `b` split a
paragraph that holds statements for two roles); `level` is the keyword (or `STEP`); `role` is who the statement binds
(`validator` for the path validator and the relying party, `certificate issuer` and `CRL issuer` for the profile rows,
`OCSP client`, `OCSP responder`, `OCSP requestor`, `relying party`, `protocol specification`, `service provider`);
`statement` is a short paraphrase, never the RFC's words; `status`; `test`, in the path form of `ROADMAP.md` (`module::name`
for `tests/<module>.rs`, `certpath-tlskit/<file>::name` for the adapter package), several separated by `;`; `note`.

Statuses:

- `ok`: a named test exists and fails if the behaviour regresses. For a `certificate issuer` or `CRL issuer` row, `ok` means
  the validator checks the statement as well (the note says how).
- `partial`: some of the statement is built and tested; the note says what is not.
- `open`: not built. The test is an `#[ignore]` stub that is also the first test of an open row of `ROADMAP.md` M11.
- `na`: the statement does not bind a validator, or needs I/O the core does not have; the note says which. A `certificate
  issuer` row that x509kit's lint covers names its finding (`x509kit::profile::Finding::...`) and, since 2026-12-05, is `ok`:
  the validator checks it under `Inputs::strict_profile` (off by default, because RFC 5280 6.1 paragraph 3 recommends against
  profile checks in the algorithm), as a refusal for a MUST and a warning for a SHOULD (`docs/notes/profile.md`).
- `deviation`: certpath does otherwise, by an owner decision named in the note. None now: the one that was (RFC 9525 section 6.3 paragraph 3, D9) became `ok` when IDNA2008 was built (2026-12-05, `docs/notes/idna.md`).

## Findings of the matrix

Real defect, fixed with a test: **RFC 9608 section 3**. A certificate that carries noRevAvail and is a CA, or also carries
a CRL distribution points, a freshest CRL or an `id-ad-ocsp` access method, "is invalid" for the relying party. certpath
checked a CA with noRevAvail as usual but skipped the revocation step for the pointer cases and accepted the certificate. It
now fails the path (`Step::Revocation`, new `Reason::NoRevAvailMisused`), read through x509kit's profile lint. ocsp-nocheck
is not subject to the rule. Test: `compliance::no_rev_avail_in_a_ca_or_beside_revocation_pointers_is_invalid`; the
test of the old behaviour (`revocation::norevavail_and_ocsp_nocheck_skip_the_status_check`) changed for the CA case only.

Measured, found correct, and now pinned by a test where none existed: serial numbers of 20 octets, zero and negative
serials, unique identifiers (parsed and ignored, refused in version 1), extensions in a version 1 or 2 certificate
(refused), OIDs at the Appendix B limits, version 1 complete CRLs, CRL numbers of 20 octets, a CRL whose two signature
algorithm fields differ.

Differences the owner may want to decide (none is a deviation row yet, because none has a decision):

- RFC 6960 section 3.2 item 6 says nextUpdate is greater than the current time; certpath accepts a time equal to nextUpdate
  (section 4.2.2.1 calls only an earlier nextUpdate unreliable). One instant.
- A critical authorityInfoAccess extension is an unrecognised critical extension and fails the path (allowed by 4.2
  paragraph 1). A critical cRLDistributionPoints, authorityKeyIdentifier or subjectKeyIdentifier is judged by its decoding
  (backlog B8, built 2026-12-05).
- RFC 5280 4.2.1.10 paragraph 10 asks that x400Address constraints be applied; certpath rejects the path instead (4.2.1.10
  paragraph 4 allows "process or reject").

## Backlog, in priority order

Effort guesses: S under a day, M a few days, L a week or more. The open rows are in `ROADMAP.md` M11 with stubs in
`tests/compliance.rs`. Order is by how many real certificates and how many MUST rows each unlocks.

| # | Item | Rows it closes | Effort |
|---|---|---|---|
| B8 | Recognise the key identifier extensions (and treat a critical cRLDistributionPoints by its decoding): 4.2 paragraph 5. **Built 2026-12-05**, with the opt-in AKI against issuer SKI check | RFC5280§4.2¶5 | S |
| B7 | Measure and enforce the ASN.1 `ub-*` bounds of appendix A. **Built 2026-12-05** as an opt-in strict profile (`Inputs::strict_profile`, off by default); the row is `partial` | RFC5280§A.1¶162 | S |
| B5 | **Built 2026-12-05.** Opt-in strict profile mode over x509kit's lint (`Inputs::strict_profile`, `profile::disposition`, `Inputs::profile_waived`, `Output::warnings`): 28 `certificate issuer` rows that were `na` are `ok`, two are `partial` | 30 issuer rows | M |
| B3 | **Done 2026-12-05.** IRI to URI mapping and URI normalisation (7.4), IDN hosts in URI names | RFC5280§7.4 (6 rows) | M |
| B6 | **Built 2026-12-05.** RFC 5914 `TrustAnchorInfo`, `TrustAnchorChoice`, `TrustAnchorList` and `CertPathControls` (`src/trust_anchor_info.rs`); seven RFC 5914 rows are tabulated and `ok`, and RFC5937§2¶2 is `ok` | RFC5937§2¶2, RFC 5914 (7 rows) | M |
| B2 | **Done 2026-12-05.** IDNA2008: U-label to A-label conversion and A-label validity for references and domainComponent values (RFC 9549 2.3, 2.4; RFC 9525 6.3 paragraph 3, was D9); the D9 deviation row is `ok` | RFC9525§6.3¶3, RFC5280§7.1¶7, 7.2¶13 | L |
| B1 | RFC 4518 preparation of TeletexString, BMPString and UniversalString (T.61 and UCS transcodings). **Built 2026-12-05** for BMPString and UniversalString and for TeletexString as the opt-in Latin-1 reading (`TeletexMapping::Latin1`); the T.61 repertoire is not built (not in the corpus) | RFC5280§4.1.2.6¶7 done, §7.1¶1b `partial` | L |
| B4 | CRL fetching, cache update and freshestCRL-driven delta selection (6.3.3 (a)) in a member crate with I/O. **Built 2026-12-05**: `certpath::crl_select` in the core (no I/O) and the extras package `extras/certpath-fetch` (HTTP/1.1 client, CRL and OCSP fetching, `fetch_and_check`; `docs/notes/fetch.md`); `ldap` and `ftp` URIs are not fetched, so RFC5280§4.2.1.13¶5 is `partial` | RFC5280§6.3.3¶3, ¶5 (now ok), ¶6, ¶7 (new rows), §4.2.1.13¶5 (`partial`) | L |

Not tabulated as a row, because the text is not a statement of this specification but is a gap against the owner goal:

- RFC 4518 matching rules other than caseIgnoreMatch for attribute types the validator does not know (7.1 paragraph 2 makes
  them optional), and Unicode code points assigned after 3.2.0 in names (D3; the RFC 8264 successor of RFC 3454 is not
  adopted).
- The CRL issuer path is a caller input (`CrlInput::delegated`); the fetching package builds it for the CRLs it fetches
  (`certpath::path_build`, 2026-12-05; `docs/notes/fetch.md`, "Indirect CRLs"). A caller who brings its own indirect CRL
  still brings the path, or builds it with `path_build`.
- Path building (RFC 4158, informational: no statements in the tables) is `certpath::path_build`; `caIssuers` fetching
  is the fetching package's (RFC 5280 4.2.2.1 paragraph 14 is `ok`); `ldap` locations are not fetched, a typed refusal and an
  open row of `ROADMAP.md` M11.
- DSA with SHA-1 for OCSP responses (6960 section 4.3 SHOULD): the tlskit adapter does not map DSA (D4).

## Keeping it true

`cargo test --test compliance_sync` fails when an `ok` row names a test that does not exist or is ignored, when an `open`
row names a live test, when a deviation names no decision of `ROADMAP.md`, when a row lacks a note it needs, and when the
counts above stop agreeing with the tables. A row marked `ok` was backed by reading the named test (mutation-checked
tests are listed in `docs/notes/mutations-compliance.md`); the rows added by this work are the ones whose tests it wrote.
