# certpath sources: the specification spine

Started 2026-12-04. Every RFC entry came through the `primarysource` tools (`rfc_info`, `rfc_outline`, `rfc_read`,
`rfc_grep`, `rfc_errata`, `rfc_cite`). States:

- **Read**: the text was read with `rfc_read`; the `cite:` label that `rfc_cite` (style `short`) returned is given.
  `rfc_cite` returned only the label on 2026-12-04, with no span hash, so none is recorded.
- **Outline**: `rfc_outline` listed the section; the text is unread. The row's implementer reads it first.
- **Status**: `rfc_info` confirmed title, status and the obsoletes and updates graph, nothing more.
- **Unverified**: no tool answered; named as an intended source only.

Nothing here quotes a specification. Status was confirmed with `rfc_info` before any RFC was cited.
`tests/docs_sync.rs` fails when an RFC named in the matrix has no entry here.

## The path validation spine

| Document | Used for | State |
|---|---|---|
| RFC 5280, Internet X.509 PKI Certificate and CRL Profile (2008-05, PROPOSED STANDARD, **current**) | Everything in section 6; extensions in 4.2; names in 7 | **Status:** obsoletes RFC 3280, 4325, 4630; **updated by RFC 10007, 6818, 8398 (obsolete), 8399 (obsolete), 9549, 9598, 9608, 9618, 9925.** `rfc_info` says 6 errata verified; `rfc_errata` lists 7 verified, 11 held, 6 rejected (the counts differ between the two tools). **Re-read 2026-12-05 (second reader, `docs/notes/second-reader.md`):** §6.1 ¶1 to ¶18 (¶3: the algorithm "does not include checks to verify that the certificates and CRLs conform to this profile", and the profile RECOMMENDS against them, the reason `Inputs::strict_profile` is off by default), §6.1.1 to §6.1.5 in full. **Re-read 2026-12-04 while building:** §6.1.1 to §6.1.6, §6.1 ¶13 to ¶17, §7.1, §7.3, §4.2 ¶1 to ¶5, §4.2.1.9, §4.1.2.5 to §4.1.2.5.2. **Read:** §6.1 (cite: `RFC 5280 §6.1 "Basic Path Validation"`), §6.1.1 (`RFC 5280 §6.1.1 "Inputs"`), §6.1.2 (`RFC 5280 §6.1.2 "Initialization"`), §6.1.3 (`RFC 5280 §6.1.3 "Basic Certificate Processing"`), §6.1.4 (`RFC 5280 §6.1.4 "Preparation for Certificate i+1"`), §6.1.5 (`RFC 5280 §6.1.5 "Wrap-Up Procedure"`), §6.2 (`RFC 5280 §6.2 "Using the Path Validation Algorithm"`), §4.2 (`RFC 5280 §4.2 "Certificate Extensions"`, which also returned 4.2.1.1 to 4.2.1.3 text), §4.2.1.5 (`RFC 5280 §4.2.1.5 "Policy Mappings"`), §4.2.1.6 (`RFC 5280 §4.2.1.6 "Subject Alternative Name"`), §4.2.1.9 (`RFC 5280 §4.2.1.9 "Basic Constraints"`), §4.2.1.10 (`RFC 5280 §4.2.1.10 "Name Constraints"`), §4.2.1.11 (`RFC 5280 §4.2.1.11 "Policy Constraints"`), §4.2.1.12 (`RFC 5280 §4.2.1.12 "Extended Key Usage"`), §4.2.1.14 (`RFC 5280 §4.2.1.14 "Inhibit anyPolicy"`), §4.1.2.5 (`RFC 5280 §4.1.2.5 "Validity"`), §7.1, §7.2, §7.3, §7.5 (`rfc_read`; cite labels not separately requested: `RFC 5280 §7.1 "Internationalized Names in Distinguished Names"`, `§7.2 "Internationalized Domain Names in GeneralName"`, `§7.3 "Internationalized Domain Names in Distinguished Names"`, `§7.5 "Internationalized Electronic Mail Addresses"`), Appendix C introduction, C.1 and C.2 in full (annotated `dumpasn1` listings, `rfc_read` 2026-12-04, for `tests/data/rfc5280`); §4.2.1.12 in full (2026-12-04, for the x509-limbo `EKU-CHAIN` class). **Re-read 2026-12-04 for name constraints (`nc`), with the `rfc_read` line ranges:** §4.2.1.10 (lines 2243-2407, all 18 paragraphs), §4.2.1.6 (1987-2148), §6.1.1 (h), (i) (4322-4362), §6.1.2 (b), (c) (4415-4435), §6.1.3 (b), (c) (4519-4774, the whole step list), §6.1.4 (g) (1), (2) (4845-4885; step (h) there is the explicit_policy and policy_mapping decrement, not a name constraint step), §7.4 (5568-5649), §7.5 (5650-5680). `rfc_errata` on §4.2.1.10: none (the read header says "7 verified elsewhere, none on this section"). **Errata read:** on §6.1: 5938 (editorial wording of the primary goal), 9259 (6.1.5 (f) lacks a failure outcome); on §7.1: 7658 (editorial link); on §4.2: 3579 (editorial), 5802 and 6414 (technical, on the serverAuth and clientAuth key usage comments). **Read for M7 (policy), 2026-12-04, the text through `rfc_read` in this change:** §6.1.1 ¶4, ¶11 to ¶13 (inputs (c), (e), (f), (g)), §6.1.2 (a) and (d) to (f) (¶2 to ¶15), §6.1.3 (d) to (f) (¶9 to ¶26), §6.1.4 (a), (b), (h), (i), (j) (¶2 to ¶11, ¶20 to ¶27), §6.1.5 (a), (b), (g) and the last paragraph (¶2, ¶3, ¶9 to ¶20), §4.2.1.4 (all, lines 1774 to 1944; erratum 3579 editorial, read), §4.2.1.5 (all), §4.2.1.11 (all), §4.2.1.14 (all); erratum 9259 (6.1.5 (f)) re-read. **Outline only:** §3.2, §4.1.1 to §4.1.2.4, §4.1.2.6, §4.2.1.4, §4.2.1.7, §4.2.1.13, §5, §6.3, §7.4, Appendix A, B. **Not read:** 4.2.1.3 after paragraph 11 |
| RFC 9618, Updates to X.509 Policy Validation (2024-08, PROPOSED STANDARD, current) | The valid_policy_graph replacing the tree | **Status:** updates RFC 5280; 0 verified errata (1 on file, not read). **Read in full for M7, 2026-12-04:** §3 (`RFC 9618 §3 "Denial-of-Service Vulnerability"`), §4 (`RFC 9618 §4 "Avoiding Exponential Growth"`: the graph is bounded linearly by policies plus mappings, 4.1 ¶4; outputs, 4.2), §5 (cite: `RFC 9618 §5 "Updates to RFC 5280"`, subsections 5.1 to 5.6: the replacement text of 6.1.2 (a), 6.1.3 (d) to (f), 6.1.4 (b), 6.1.5 (g), the last paragraph of 6.1.5 and 6.1.6). **Errata:** 9260 (held for document update, technical, section 3.1: the list of steps that build the structure omits 6.1.4 (a) and (b); read, no effect on §5 text, not implemented differently). **Re-read 2026-12-04 for the oracle difference:** §5.5 (g)(5), (g)(6) and the replacement of the last paragraph of 6.1.5 (`RFC 9618 §5.5 "Updates to Section 6.1.5"`), with RFC 5280 §6.1.1 (c) and §6.1.5 (g). **Outline only:** §6, §7 |
| RFC 9608, No Revocation Available for X.509 Public Key Certificates (2024-06, current) | Skipping 6.1.3 (a)(3) | **Status:** updates RFC 5280. **Read:** §4 (cite: `RFC 9608 §4 "Certification Path Validation"`). Not read: the noRevAvail OID (§3, §5) |
| RFC 6818, Updates to the X.509 PKI Certificate and CRL Profile (2013-01, current) | Anchor information (6.2), self-issued scope | **Status:** updates RFC 5280. **Read:** §2 (`RFC 6818 §2`), §4 (`RFC 6818 §4`). **Read:** §3 (`RFC 6818 §3`, the explicitText paragraph of 4.2.1.4: irrelevant while qualifiers stay raw). **Outline only:** §5 (7.3 IDN labels) |
| RFC 9549, Internationalization Updates to RFC 5280 (2024-03, current) | DNS names, email, IDN labels, name constraints | **Status:** updates RFC 5280, obsoletes RFC 8399; 1 erratum on file, none verified. **Read:** §2.2 (cite: `RFC 9549 §2.2 "Update in Name Constraints (Section 4.2.1.10)"`), §2.3, §2.4, §2.5. **Re-read 2026-12-04 for name constraints:** §2.2 (lines 168-203) and §2.3 (lines 204-243); §2.5 not re-read (the rfc822Name comparison was taken from RFC 5280 §7.5, lines 5650-5680, which §2.5 replaces with the same two rules) |
| RFC 9925, Unsigned X.509 Certificates (2026-02, current) | id-alg-unsigned in a path | **Status:** updates RFC 5280. **Read:** §4 (cite: `RFC 9925 §4 "Consuming Unsigned Certificates"`); §3.1 by `rfc_grep` (id-alg-unsigned is { 1 3 6 1 5 5 7 6 36 }, parameters omitted) |
| RFC 9598, Internationalized Email Addresses in X.509 Certificates (2024-05, current) | SmtpUTF8Mailbox | **Status:** updates RFC 5280, obsoletes RFC 8398; no errata (as of 2026-10-29). **Read 2026-12-04:** §3 (lines 101-179: the `otherName` form `id-on-SmtpUTF8Mailbox`, ¶4 A-label domain, ¶5 to ¶8), §5 (190-257: ¶2 to ¶3 comparison, ¶10 no wildcards), §6 (258-345: the rfc822Name constraints cover it by its domain part, ¶3), Appendix A (471-521: `id-on` is `id-pkix 8`, `id-on-SmtpUTF8Mailbox` is `id-on 9`). **Outline only:** §4, §7, §8 |
| RFC 10007, Clarification to Processing Key Usage Values During CRL Validation (2026-06, current) | CRL validation only: not built | **Status:** updates RFC 5280 (section 6.3). Not read |
| RFC 8398 (2018-05) and RFC 8399 (2018-05) | none | **Status: OBSOLETE**, by RFC 9598 and RFC 9549. Not read; never cite |
| RFC 4518, LDAP: Internationalized String Preparation (2006-06, PROPOSED STANDARD, current) | DN attribute comparison | **Status;** 5 verified errata (860, 1757, 1758, 7213, 9048). **Read in full 2026-12-04:** §2 to §2.6.3 (`rfc_read` lines 190-430; `RFC 4518 §2.2 "Map"`, `§2.4 "Prohibit"`, `§2.6.1`), Appendix A Combining Marks (lines 577-606), and all five errata: 860 (§2.2: `FF00-FE0F` is `FE00-FE0F`) is applied; 1757 and 1758 (substring assertion values) and 7213, 9048 (editorial) do not touch attribute values. Appendix B not read. Built in `names::prep` |
| RFC 3454, Preparation of Internationalized Strings (2003-01, PROPOSED STANDARD, **OBSOLETE**) | Tables named by RFC 5280 §7.1 | **Status:** obsoleted by RFC 7564, whose successor is RFC 8264; 3 errata on file (806 verified, no effect; 2686 and 4577 held). **Read 2026-12-04:** §3.1, §3.2 (lines 360-420; the B.2 algorithm and "Additional folding"), §4 intro, and Tables A.1, B.1, B.2, C.3, C.4, C.5, C.8 as text, through the generator (`tools/gen_unidata.py` parses them from `D:/reference/rfc/mirror/rfc/rfc3454.txt`; `rfc_grep` of rows 0130, 037A and 1E9B returns the same rows as that file, though its line numbers differ from the file's; the file's SHA-256 is in the header of `src/names/unidata.rs`). Named by RFC 5280 and RFC 4518, which still cite it. Appendix C.1, C.2, C.6, C.7, C.9, D and sections 5, 6 not used by RFC 4518 |
| RFC 9525, Service Identity in TLS (2023-11, PROPOSED STANDARD, current) | Hostname verification | **Status:** obsoletes RFC 6125; 1 erratum on file, none verified. **Read:** §2 paragraphs 9 to 12 (`rfc_read` of `RFC9525§2¶9`; cite label `RFC 9525 §2 "Identifying Application Services"`), §4.1 (`RFC 9525 §4.1 "Rules"`), §6 with 6.1 to 6.6 (`RFC 9525 §6 "Verifying Service Identity"`). **Outline only:** §7, Appendix A |

## Referenced by rows, status only

| Document | Used for | State |
|---|---|---|
| RFC 3986, URI Generic Syntax (2005-01, INTERNET STANDARD STD 66, current) | Host of a URI name constraint | **Status:** updated by RFC 7320 and RFC 8820; 2 errata verified. **Read 2026-12-04:** §3 (lines 876-1404 as `rfc_read` pages it; the lines of §3.1 are 919-953, §3.2 954-1219 with §3.2.1 userinfo and §3.2.2 host, whose paragraphs 1 to 20 were read), for the URI shape and the host. Errata 2525 on §3.1 (a reference to RFC 2718 that should be RFC 4395) does not touch what is used. **Not read:** §3.2.3 port beyond its ABNF line, §3.3 to §3.5, §5, §6 (normalisation), RFC 7320 and RFC 8820 (the updates) **Re-checked 2026-12-04 for M9 with `rfc_grep` (the ABNF lines only):** `scheme` (line 937), `authority` (976), `userinfo` (997), `host` (1042), `reg-name` (1155), `port = *DIGIT` (1210); `src/hostname.rs` takes the scheme and the host from those productions and accepts, as a host, only letters, digits and hyphens (a strict subset of `reg-name`) |
| RFC 5321, Simple Mail Transfer Protocol (2008-10, DRAFT STANDARD, current; updated by RFC 7504) | The `Mailbox` an `rfc822Name` is (`src/name_constraints.rs`, `rfc822_host`) | **Status:** obsoletes RFC 2821, which RFC 5280 4.2.1.6 paragraph 4 names; 3 errata verified, one on 4.1.2 (eid 2578, editorial: the core ABNF is Appendix B of RFC 5234). **Read 2026-12-04:** §4.1.2 (lines 2290-2421: `Mailbox`, `Local-part`, `Dot-string`, `Atom`, `Quoted-string`, `QcontentSMTP`, `quoted-pairSMTP`, `qtextSMTP`, `Domain`, `sub-domain`, `Let-dig`, `Ldh-str`, the underscore refusal in paragraph 31) and §4.1.3 (lines 2436-2470: `IPv4-address-literal`, `IPv6-address-literal`, `General-address-literal`, `dcontent`, `Snum`). Not read: the rest of §4.1.3 (the IPv6 productions beyond `IPv6-full`; `core::net::Ipv6Addr` decides them here), the length limits of §4.5.3.1. | `rfc822_host`: `Local-part "@" ( Domain / address-literal )` |
| RFC 5322, Internet Message Format (2008-10, DRAFT STANDARD, current; updated by RFC 6854) | `atext` for the Dot-string atoms | **Status:** obsoletes RFC 2822; 8 errata verified, none read. **Read 2026-12-04:** §3.2.3 lines 688-702 (`atext`). | `atext` in `src/name_constraints.rs` |
| RFC 4985, SAN for Expression of Service Name (2007-08, PROPOSED STANDARD, current) | SRVName otherName for SRV-ID (`src/hostname.rs`) | **Status;** 1 erratum verified (eid 2520, technical, on §2 "Name": the Name is a domain for which the issuer asserts the subject is a legitimate provider; read; it changes what the name means, not its form, and no code depends on it). **Read 2026-12-04:** §2 (lines 102-190: `id-on-dnsSRV` is `{ id-on 7 }`, `SRVName ::= IA5String (SIZE (1..MAX))`, the form is `_Service.Name`, the service is case insensitive, no protocol component) and, by `rfc_grep`, Appendix A.1 line 409 (`id-on` is `{ id-pkix 8 }`), with `id-pkix` 1.3.6.1.5.5.7 from RFC 5280 4.2.2 ¶3 (lines 2758-2764), so the OID is 1.3.6.1.5.5.7.8.7. **Not read:** §3 (IDNs), §4 (name constraints), §5, Appendix A.2 beyond the grep |
| RFC 5914, Trust Anchor Format (2010-06, PROPOSED STANDARD, current) | `TrustAnchorInfo`, `TrustAnchorChoice`, `TrustAnchorList` and `CertPathControls` (`src/trust_anchor_info.rs`; RFC 6818 section 4 points to it) | **Status:** `rfc_info` 2026-12-05, current, 1 erratum verified (2667, A.1: the CMS content type import; touches nothing read here). **Read 2026-12-05:** sections 1 to 4 and Appendix A.1 and A.2 in full (the text has no worked example). The section numbered 3 is the list, 4 is Security Considerations. `docs/notes/trust-anchor-info.md` |
| RFC 5937, Using Trust Anchor Constraints during Certification Path Processing (2010-08, INFORMATIONAL, current) | How anchor constraints initialise the inputs | **Status:** informational, no errata (as of 2026-10-29). **Read 2026-12-04:** §2 (146-188: the booleans are set by the presence of the extension, ¶2 unrecognised critical extensions when enforcing), §3.1 to §3.5 (189-315: `enforceTrustAnchorConstraints`, the initialization steps), §4 (316-348: pre-processing of the inputs, the path length is not an input of RFC 5280). **Outline only:** §5 |
| RFC 6960, OCSP (2013-06, PROPOSED STANDARD, current) | The ocsp-nocheck extension named by RFC 9608 section 4 | **Status:** updated by RFC 8954 and RFC 9654; 6 errata verified. Not read |

| RFC 1035, Domain names - implementation and specification (1987-11, INTERNET STANDARD, current, STD 13) | DNS label and name length limits | **Status:** current; the verified errata concern §2.3.1 and §3.3.13 (editorial) and none touches §2.3.4 or §3.1 (`rfc_errata` read on §3.1). **Read 2026-12-04:** §2.3.4 (526-539: labels 63 octets or less, names 255 octets or less), §3.1 (542-570: a label is a length octet and that many octets, the total of label octets and length octets is 255 or less, a terminating zero octet). Used for the 63 and 253 octet limits of a domain name text in `name_constraints` (253 is 255 less the terminating zero octet and the length octet of the first label). **Not read:** the rest |
## Row identity and the spine test

| Document | Used for | State |
|---|---|---|
| RFC 3174, US Secure Hash Algorithm 1 (SHA1) (2001-09, INFORMATIONAL, current) | The std-only SHA-1 in `tests/roadmap_rows.rs` | **Status:** updated by RFC 4634 and RFC 6234; 2 errata verified (none on the sections read). **Read:** §4 (`RFC 3174 §4 "Message Padding"`), §5 (`RFC 3174 §5 "Functions and Constants Used"`), §6 (`RFC 3174 §6 "Computing the Message Digest"`), §3 paragraphs 12 and 13 by `rfc_grep` (circular left shift), the §7.3 test patterns and results by `rfc_read` of lines 1018 to 1060 |
| RFC 6234, US Secure Hash Algorithms (2011-05, INFORMATIONAL, current) | status of RFC 3174 | **Status:** obsoletes RFC 4634, updates RFC 3174. Not read |

## Not RFCs

| Source | Used for | State |
|---|---|---|
| NIST PKITS (CSRC "PKI Testing", X.509 Path Validation Test Suite) | Path validation corpus | **Web, not through a NIST tool.** `nist_search` errored (corpus index schema 1, tool reads 2). The CSRC page and a search snippet state: developed by NIST with BAE Systems and NSA; covers X.509 and RFC 3280; public domain US Government work; versions 1.0.1 (2011-04-14) and a 1.07 label on one page. `pkix`'s record (`D:/code/pkix/docs/rfc-map.md`) holds the 1.0.1 archive sizes and hashes and the 247-case result, copied in `docs/notes/conformance.md` and not re-measured. **Sections 4.8 to 4.12 (policy):** the 86 case rows of `tests/data/pkits_policy_cases.tsv` are `pkix`'s record of PKITS.pdf (`D:/code/pkix/tests/pkits_cases.py`, read there 2026-11-13), converted here by a script kept outside the repository; PKITS.pdf itself was not read here, so those expected results are second-hand. The data zip was extracted from pkix's cache and its sha256 matched the pin (592f6603...) |
| x509-limbo, github.com/C2SP/x509-limbo | Path validation corpus | **Web (summarising fetch of the README).** Apache-2.0, `limbo.json` with `limbo-schema.json`, "work in progress". Schema, count and expected-result encoding **unread** |
| C2SP Wycheproof | Signature vectors for the adapter | Not fetched here; `tlskit`'s survey and note describe it (`D:/code/tlskit/docs/notes/c2sp-survey.md`, `wycheproof.md`, read-only). No path vectors, per that survey (unverified here) |
| ITU-T X.690 (DER), X.509 | The DER and the certificate type behind RFC 5280 | **X.690 §8.19.2 and §8.19.4 read through `itu_read` (Rec. ITU-T X.690 (02/2021) §8.19.2, §8.19.4)** for the policy OID encoder; the rest not read. **X.509 (the "explicit-policy indicator" output of RFC 9618 4.2) was not available through `itu_search`; certpath's reading of the indicator is its own and marked so.** DER belongs to `berkit` (its AGENTS.md cites X.690 clauses); `rfc_info`-style status of X.509 not checked |
| `D:/code/berkit/crates/x509read` and `berkit` sources | The reader's public interface | Read-only source reading (lib.rs and `cert.rs` public items); `x509read` is uncommitted and another agent's |
| `D:/code/tlskit/src/sigverify.rs` | The signature helper's public interface | Read-only source reading (public items and `classify`) |
| `D:/code/pkix/ROADMAP.md`, `docs/plan.md`, `docs/rfc-map.md` | How the Python sibling structures the same scope | Read-only; headings and first rows |

## Tool findings

- `nist_search` and the `nist_*` corpus were unusable on 2026-12-04 (index schema mismatch); no NIST document was read through
  them.
- `rfc_cite` with style `short` returns the label only.
- `rfc_info` and `rfc_errata` disagree on the count of verified errata for RFC 5280 (6 against 7); the per-erratum text
  comes from `rfc_errata`.

## Revocation: CRL checking, delta CRLs, OCSP input (M4 rows, `src/crl.rs`, `src/revocation.rs`)

Read through `rfc_read` on 2026-12-04 (line numbers are the tool's, for the RFC text file it serves). This section
supersedes the "outline only" and "not read" marks on §6.3, §5, RFC 10007, RFC 9608 and RFC 6960 in the rows above for
the parts listed. Status checked with `rfc_info`: RFC 5280 current, updated by RFC 10007, 6818, 8398, 8399, 9549, 9598,
9608, 9618, 9925; RFC 10007 (2026-06) current, updates RFC 5280, no errata; `rfc_errata` lists none on §6.3.

| Reference | Lines read | Used for |
|---|---|---|
| RFC 5280 §6.3 in full (6.3.1 to 6.3.3) | 5110-5398 | the algorithm of `src/crl.rs`: (a) currency, (b) issuer and scope, (c) delta scope, (d) and (e) reasons masks, (f) to (h) issuer path, key usage and signatures, (i) to (l) entries, ¶34, ¶35 (assumed distribution point, UNDETERMINED) |
| RFC 5280 §6.1.3 ¶5 | 4519-4774 | (a)(3) wording: "not revoked ... by CRL (Section 6.3), by status information, or by out-of-band mechanisms" |
| RFC 5280 §5.1.1, §5.1.2 | 3172-3375 | CRL fields; nextUpdate "behavior ... not specified" when absent (¶2 of 5.1.2.5) |
| RFC 5280 §5.2 introduction, §5.2.1, §5.2.3 | 3376-3483 | critical CRL extension not processed: do not use the CRL; AKI; CRL number up to 20 octets, shared numbering for complete and delta CRLs |
| RFC 5280 §5.2.4 | 3484-3658 | delta CRL indicator; the four combination conditions ¶7 to ¶13; removeFromCRL ¶16, ¶20; current delta and latest thisUpdate ¶23 |
| RFC 5280 §5.2.5 | 3659-3768 | IDP semantics: distribution point name, only-user, only-CA, onlySomeReasons, indirectCRL, attribute certs; ¶5 identical encoding |
| RFC 5280 §5.3, §5.3.1, §5.3.2, §5.3.3 | 3883-4014 | critical entry extension not processed: do not use the CRL; reason codes (7 unused, removeFromCRL only in delta CRLs); invalidity date; certificate issuer (first entry defaults to the CRL issuer, later entries inherit) |
| RFC 5280 §4.2.1.13 | 2557-2696 | DP fields, cRLIssuer, nameRelativeToCRLIssuer appended to the cRLIssuer DN or the certificate issuer DN (¶6), ReasonFlags bits |
| RFC 5280 §4.2.2 ¶3, §4.2.2.1 ¶7 | 2758-2764, 2786-2790 | `id-pkix` is 1.3.6.1.5.5.7, `id-ad` is `{ id-pkix 48 }`, `id-ad-ocsp` is `{ id-ad 1 }` |
| RFC 10007 §3, §4 | 93-191 | step (f) amended: a version 3 CRL issuer certificate must carry keyUsage with cRLSign; version 1 and 2 not checked |
| RFC 9608 §2, §4 | 166-187, 213-227 | noRevAvail `{ id-ce 56 }`, value NULL, MUST NOT be in a CA certificate; step (a)(3) skipped when it or ocsp-nocheck is present |
| RFC 6960 §2.2, §4.2.2.1, §4.2.2.2.1 | 304-434, 864-880, 951-993 | good, revoked, unknown; thisUpdate and nextUpdate interval, an out-of-interval response unreliable, no nextUpdate means newer information always available; id-pkix-ocsp-nocheck `{ id-pkix-ocsp 5 }`, value NULL (OID via `rfc_grep`: B.1 lines 1891-1896) |

**Not read:** RFC 5280 §5.2.2, §5.2.6, §5.2.7 text (the freshestCRL syntax is the cRLDistributionPoints one by x509kit's
reading; certpath does not match a freshestCRL distribution point against a delta CRL), RFC 6960 §4 beyond the
sections above, RFC 6960 §4.4 extensions (response parsing is built since: see the OCSP section below). **Unverified:** that a CRL with a
`certificateIssuer` extension but no `indirectCRL` is nonconforming (read from 5.3.3 ¶1, which defines the extension for
indirect CRLs; the refusal is this crate's fail-closed choice, not a quoted rule).

## OCSP responses (`src/ocsp.rs`, `docs/notes/ocsp.md`)

Read through `rfc_read` on 2026-12-05 (line numbers are the tool's). `rfc_info`: RFC 6960 current, updated by RFC 8954 and RFC 9654
(RFC 9654 obsoletes RFC 8954); RFC 5019 **obsolete**, obsoleted by RFC 9919 (current); 6 errata verified for RFC 6960
(`rfc_errata`: 5891, 6165, 6166, 6167, 7961, 7962; 6166 and 6167 change the `KeyHash` text to the BIT STRING value without the
unused-bits octet, the rule the code follows).

| Ref | Lines | What it was read for |
|---|---|---|
| RFC 6960 §2.2 | 304-434 | the key that signs is the CA's, a trusted responder's or a CA designated responder's; good, revoked, unknown |
| RFC 6960 §2.4 to §2.7, §3.2 | 480-589 | thisUpdate, nextUpdate, producedAt; delegation certificate issued directly by the CA; acceptance requirements 1 to 6 |
| RFC 6960 §4.1.1 | 603-747 | `CertID`: hash of the DER of the issuer field, hash of the value of the issuer's subjectPublicKey |
| RFC 6960 §4.2.1, §4.2.2.1 to §4.2.2.3 | 748-1053 | `OCSPResponse`, `BasicOCSPResponse`, `ResponseData`, `SingleResponse`, `CertStatus`, `RevokedInfo`; the time format and interval; authorised responders (id-kp-OCSPSigning, same signing key, three acceptance criteria); ocsp-nocheck; the basic response (version v1, ResponderID must correspond to the signing certificate) |
| RFC 6960 §4.3, §4.4 to §4.4.3 | 1054-1135 | algorithms; extensions; nonce; CRL reference; acceptable response types |
| RFC 6960 B.2 | 1904-2172 | the 2008 ASN.1 module (explicit tags, `Extensions`, the OIDs) |
| RFC 9654 §2.1, §3.1 | 98-191 | nonce 1 to 128 octets, the extension value as an OCTET STRING (example), replay |
| RFC 9919 §3.2, §4, §5 | 250-488 | lightweight profile: SHA-256 and SHA-1 CertID twins, byKey responders, nextUpdate required, nonce fallback to time |

**Unread:** RFC 6960 §4.4.4 to §4.4.9; RFC 8954; RFC 9919 §3.1, §6 to §8.

## Conformance matrix (2026-12-05, `docs/compliance`, `docs/notes/compliance.md`)

Every document below was checked with `rfc_info` on 2026-12-05 and read with `rfc_read` view `normative` (every paragraph with an
RFC 2119 keyword, whole document), with the plain text of the sections listed after it.

| Document | Read for the matrix | Status |
|---|---|---|
| RFC 5280 | whole document, normative view; plain text of §6.1.3, §6.1.4, §6.1.5, §6.1.6, §6.2 and §6.3 | current; updated by RFC 10007, 6818, 8398 (obsolete), 8399 (obsolete), 9549, 9598, 9608, 9618, 9925; 7 errata verified |
| RFC 6818 | normative view | current, updates RFC 5280; 1 erratum verified |
| RFC 8398 and RFC 8399 | status only | **obsolete**, by RFC 9598 and RFC 9549; never tabulated |
| RFC 9549, RFC 9598, RFC 9608, RFC 9618, RFC 9925, RFC 10007 | normative view; RFC 9608 §4 as plain text | current, each updates RFC 5280 |
| RFC 5937 | normative view | informational, current |
| RFC 9525 | normative view; plain text of §6.3 and §6.4 | current, obsoletes RFC 6125 |
| RFC 6960 | normative view; plain text of §3.2 and §4.2.2.2 | current; updated by RFC 8954 and RFC 9654 |

## Legacy string names, upper bounds, key identifiers (2026-12-05, backlog B1, B7, B8)

| Source | Read | Used for |
|---|---|---|
| RFC 4518 §2.1 | whole section (`rfc_read`, 2006-06, current) | the transcode step: PrintableString direct, UniversalString, UTF8String and BMPString need none, TeletexString "a local matter" (paragraph 4), NOT RECOMMENDED (paragraph 5) |
| RFC 5280 §4.1.2.4 (¶8, ¶10), §7.1, §A.1 ¶19 to ¶78, ¶158 to ¶166 | `rfc_read`, `rfc_grep` of the `ub-*` and `SIZE` lines | the DirectoryString choices, the `X520*` attribute types and their `SIZE (1..ub-*)` bounds, `ub-*` table (¶163), "upper bounds ... are measured in characters" (¶164), "specifications of Upper Bounds MUST be regarded as mandatory" (¶162) |
| X.690 §8.23.5.2 (02/2021) | Table 3 | a TeletexString (T61String) assumes G0 registration 102, C0 106, C1 107 and allows explicit escape sequences: the type is not a single byte table |
| ISO-IR 102, ISO-IR 103 (registrations of the Teletex primary and supplementary graphic sets) | `D:\reference\iso-ir\102.pdf`, `103.pdf`, read as images (no text layer) | the repertoire of T.61's two graphic sets: 88 and 67 characters, the non-spacing marks at 4/1 to 4/15 of the supplementary set. **ITU-T T.61 itself is not in the corpus** (`D:\reference\itu\corpus` holds T.6, T.62, T.611 and others, not T.61), so the placement in a byte, the diacritic and letter combinations and the escape handling are unread: no T.61 mapping is built |
| X.680 / X.690 BMPString and UniversalString | X.690 §8.23.8 via berkit's validators; the surrogate rule is berkit's (`strings.rs`, X.680 §41.15) | one cell per BMP character, so no surrogate pairs; UCS-4 for UniversalString |

## IDNA2008 and URIs (M11 rows B2 and B3, `src/names/idna.rs`, `src/names/uri.rs`, `docs/notes/idna.md`)

Read through `rfc_read` on 2026-12-05 (line numbers are the tool's); `rfc_info` and `rfc_errata` were run for each document. The
note `idna.md` has the sections, the errata and what was not read.

| Document | Used for | State |
|---|---|---|
| RFC 3492, Punycode (2003-03, PROPOSED STANDARD, current; updated by RFC 5891) | The encoder and decoder, the 7.1 sample strings | Sections 5, 6 (438-761), 7.1 (764-918). Erratum 265 verified (6.4, no effect) |
| RFC 5890, IDNA definitions (2010-08, PROPOSED STANDARD, current) | A-label, U-label, LDH, R-LDH, label equivalence | Sections 2.3.1 to 2.3.3 (391-842). Errata 4695 and 4696 verified: 252 octets |
| RFC 5891, IDNA protocol (2010-08, PROPOSED STANDARD, current) | Registration (4) and lookup (5) tests, the symmetry check | Sections 4 and 5 (349-704) |
| RFC 5892, IDNA code points (2010-08, PROPOSED STANDARD, current; updated by RFC 8753) | The derived property and the contextual rules | Sections 2 to 4 (235-576), Appendix A (691-1089), Appendix B as text for the generator's check. Erratum 3312 verified, applied through RFC 8753 6 |
| RFC 8753, IDNA review for new Unicode versions (2020-04, PROPOSED STANDARD, current) | The version policy; the corrected rule A.1 | Sections 3 to 6, Appendix A (165-355, 562-605) |
| RFC 9233, IDNA2008 and Unicode 12.0.0 (2022-03, PROPOSED STANDARD, current) | No exception through Unicode 12.0.0; the IANA table of 12.0.0 | Sections 1, 4, 5, 6, 7 (86-181, 470-526) |
| RFC 5893, Bidi rule (2010-08, PROPOSED STANDARD, current) | The six conditions | Sections 1.1, 1.4, 2 (90-120, 184-333) |
| RFC 3987, IRIs (2005-01, PROPOSED STANDARD, current) | The IRI to URI mapping, normalization | Sections 2.2, 3.1, 5.3.2, 5.3.3 (357-519, 534-751, 1348-1576); errata 629 and 631 editorial |
| RFC 3986, URI generic syntax (2005-01, STD 66, current) | Normalization, the host, remove_dot_segments | Sections 3.2.2, 5.2.4, 6.2 (1016-1203, 1837-1944, 2173-2400); erratum 7590 editorial |
| RFC 9110, HTTP semantics (2022-06, STD 97, current) | http and https default ports, empty path | Sections 4.1 to 4.2.3 (1000-1200) |
| RFC 4516, LDAP URL (2006-06, PROPOSED STANDARD, current) | The ldap default port | Section 3 paragraph 3 by `rfc_grep` |
| RFC 1738, URLs (1994-12, PROPOSED STANDARD, **OBSOLETE**, RFC 4248 and 4266 replace two schemes) | The ftp default port, the only definition | Section 3.2 paragraph 2 by `rfc_grep` |

Not RFCs: the Unicode Character Database 18.0.0 (`https://www.unicode.org/Public/18.0.0/ucd/`, the files and SHA-256 in the header of
`src/names/idna_data.rs`; Unicode License v3), 5.2.0, 12.0.0 and 16.0.0 for the checks of the generator; the IANA registry
"IDNA Rules and Derived Property Values" table of 12.0.0 (`idna-tables-properties.csv`, SHA-256 160b72e3...3dd743; CC0); the `idna`
package 3.20 (a one-time differential, `tools/idna_oracle.py`); `D:\code\idnawire` (first-party, one-time); Python's `punycode` codec
(vectors, `tools/punycode_vectors.py`).

## Fetching revocation information (backlog B4, `src/crl_select.rs`, `extras/certpath-fetch`, `docs/notes/fetch.md`)

Read through `rfc_read` on 2026-12-05 (line numbers are the tool's); `rfc_info` run for RFC 2585 (PROPOSED STANDARD, current), RFC 9919
(PROPOSED STANDARD, current, obsoletes RFC 5019), RFC 9110 and RFC 9112 (INTERNET STANDARD, current), RFC 6890 (BEST CURRENT PRACTICE,
current), RFC 9637 (INFORMATIONAL, current, updates RFC 3849). The note `fetch.md` has the choices and what was not read.

| Ref | Lines | What it was read for |
|---|---|---|
| RFC 5280 §4.2.1.13, §4.2.1.15 | 2557-2696, 2718-2742 | the distribution points, the URI semantics, the delta CRL pointer |
| RFC 5280 §4.2.2.1 | 2766-2894 | `id-ad-ocsp` and its access location |
| RFC 5280 §5.2.4, §5.2.6 | 3484-3658, 3769-3793 | the four conditions to combine a delta CRL, the latest current delta; freshestCRL in a CRL |
| RFC 5280 §6.3.3 | 5201-5398 | the algorithm, step (a) the cache update |
| RFC 5280 §8 | 5681-5942 | paragraphs 18 and 19: the links of corrupted certificates, `https` and circular dependencies |
| RFC 2585 §4 | 215-318 | the media type `application/pkix-crl` |
| RFC 6960 §4.1.1, A.1, A.2 | 609-714, 1665-1698 | the request, the GET and POST forms, the response type |
| RFC 9919 §3.1.1, §6, §8.7 | 189-238, 489-528, 754-765 | one request, SHA-256, no single extensions; 255 octets for the whole URL; base64 then URL-encoded |
| RFC 9654 §2.1 | 110-169 | the nonce extension and its example, 32 octets for a requester |
| RFC 4648 §5, §10 | 357-426, 661-747 | the standard and URL-safe alphabets, the test vectors |
| RFC 3986 §5.2.2, §5.2.3, §5.4 | 1731-1836, 1982-2115 | reference resolution and its examples |
| RFC 9110 §4.2.4, §7.2, §8.3.1, §10.2.2, §12.5.3, §15.4 | 1199-1219, 2412-2445, 2972-3005, 4734-4798, 5525-5614, 7230-7531 | userinfo; Host; media types; Location; Accept-Encoding; redirects |
| RFC 9112 §2.2, §3, §4, §5, §6.3, §7.1 | 262-325, 371-644, 645-694, 695-765, 912-1028, 1044-1164 | message parsing, request line, status line, fields and folds, body length, chunked |
| RFC 6890 §2.2.2, §2.2.3 | 292-1106 | the IPv4 and IPv6 special-purpose registries, the Global column |
| RFC 9637 §6 | line 137 (grep) | 3fff::/20, documentation |

**Unread:** RFC 8190 (updates RFC 6890); RFC 9111 (caching); RFC 9110 sections other than those above; RFC 9112 section 9; RFC 4516 except section 2 (see below).

## The command line (`extras/certpath-cli`)

| Document | Used for | State |
|---|---|---|
| RFC 3339, Date and Time on the Internet: Timestamps (2002-07, PROPOSED STANDARD, current) | the `--time` argument | **Status** and **Read:** 5.6 (cite: `RFC 3339 §5.6 "Internet Date/Time Format"`), lines 406-462. The command line accepts the ABNF of `date-time` with the lower-case `t` and `z` the NOTE allows, and refuses a leap second (`:60`) and years before 1970; `a space instead of T` (5.6 NOTE) is refused. |
| RFC 7468, Textual Encodings of PKIX, PKCS, and CMS Structures (2015-04, PROPOSED STANDARD, current) | the PEM files the command reads: labels `CERTIFICATE`, `X509 CRL`, and the `PRIVATE KEY` family it refuses | **Status** only (`rfc_info` 2026-12-05); the grammar and labels were read for `pemkit`, whose reader it uses (`pemkit` `src/label.rs`). `OCSP RESPONSE` is the OpenSSL label and is not an RFC 7468 label. |

## Path building and caIssuers (`src/path_build.rs`, `extras/certpath-fetch`, 2026-12-05)

Every entry was read through `primarysource`; status was confirmed with `rfc_info` first. `docs/notes/pathbuild.md` and
`docs/notes/fetch.md` have the choices and what was not read.

| Document | Used for | State |
|---|---|---|
| RFC 4158, Internet X.509 PKI: Certification Path Building (2005-09, INFORMATIONAL, current, no errata as of 2026-10-29) | the guidance for the search | **Status** and **Read:** 3.5 paragraphs 1 to 6 and 3.5.1 to 3.5.10 (lines 2606-2925, the sorting methods and which may eliminate); 5, 5.1 to 5.4 (3601-3768: dead ends, loops, key identifiers, name encoding); 6.3 (3910-3946); 8.1 (4179-4247). **Unread:** 1 and 2 (the algorithms and the decision tree), 3.1 to 3.4, 3.5.10 from paragraph 4, 3.5.11 on, 3.6, 4, 6.1, 6.2, 6.4 to 6.7, 7, 8.2 |
| RFC 5280 §4.2.2.1 (2766-2894) | `id-ad-caIssuers`: the locations and what they point at, the media types | **Read** in full (paragraphs 1 to 20) |
| RFC 5652, Cryptographic Message Syntax (2009-09, INTERNET STANDARD, current) | the "certs-only" message | **Status** and **Read:** 3 (349-378: `ContentInfo`), 5.1 (487-603: `SignedData`), 5.2 (604-723: the degenerate case, paragraph 8), 10.2.2 (2087-2131: `CertificateChoices`), 10.2.3 (2132-2149); `id-data` by `rfc_grep` (4 paragraph 2). 2 errata on file, none on these sections |
| RFC 5272, Certificate Management over CMS (2008-06, PROPOSED STANDARD, **OBSOLETE**, superseded by RFC 10002) | where "certs-only" is named as the simple PKI response | **Status:** obsoleted by RFC 10002. **Read:** 2 paragraphs 6 to 8 only (the term). 1 erratum verified on section 2, not read |
| RFC 2797, Certificate Management Messages over CMS (2000-04, PROPOSED STANDARD, **OBSOLETE**, obsoleted by RFC 5272, replacement RFC 10002 via RFC 5272) | named by RFC 5280 4.2.2.1 paragraph 13 for the certs-only message | **Status** only; never cite for the syntax |
| RFC 4516, LDAP: Uniform Resource Locator (2006-06, PROPOSED STANDARD, current) | the plan for LDAP (not built) | **Status**, and **Read:** 2 and 2.1 (88-247: the ABNF, the extensions rule) |
| RFC 4511, LDAP: The Protocol (2006-06, PROPOSED STANDARD, current) | the plan for LDAP (not built) | **Status** only (obsoletes RFC 2251, 2830, 3771; 7 verified errata, not read). Unread |
| RFC 4523, LDAP Schema Definitions for X.509 Certificates (2006-06, PROPOSED STANDARD, current) | the attribute names of the plan | **Status** only (2 verified errata, not read). Unread |

## Read for the algorithm profiles (2026-12-06)

| Source | What was read | Used for |
|---|---|---|
| NSA advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, December 2026, Ver 1.0) | **Not read here.** Read by the owner's session from the saved PDF and recorded in `D:/code/tlskit/docs/notes/cnsa2.md`: Appendix Table I (CNSS Policy 15 March 2025: ML-DSA-87, ML-KEM-1024, LMS and XMSS for firmware and software signing only, SHA-384 or SHA-512) and Table II (CNSA 1.0, October 2016: ECDSA P-384, SHA-384, RSA at least 3072) | the algorithm tables of `AlgorithmProfile` |
| `draft-jenkins-cnsa2-pkix-profile-08` (2026-12-02, **Internet-Draft, Independent Submission, work in progress, not an RFC**) | §1 to §9 read through the datatracker text on 2026-12-06 (outline and requirement keywords): §4 general requirements, §6.1 to §6.4 base certificate values, §7.1 to §7.3 extensions by certificate type, §8 CRLs, §9 other revocation methods | `AlgorithmProfile::Cnsa2`, `x509kit::cnsa2` |
| `draft-becker-cnsa2-tls-profile-06` | **Not read here** (the owner's note records it); TLS only | not used |
| RFC 9881 (current) §2, §3, §4; RFC 9935 (current) §3, §4; RFC 9909 (current) §3, §5; RFC 9802 (current) §4, §5, Appendix A | `docs/sources.md` of `x509kit` records the lines | the identifiers and sizes the profile compares against (through x509kit) |

ML-DSA through the adapter (2026-12-06, `extras/certpath-tlskit`): RFC 9881 sections 2 (the identifiers `id-ml-dsa-44`, `-65`, `-87`, parameters absent), 3 (the signature is over the DER TBSCertificate or TBSCertList, the context string is left empty) and 4 (the subject key is the raw FIPS 204 string of 1312, 1952 or 2592 octets), read with `rfc_read`; `draft-ietf-tls-mldsa-06` (Internet-Draft, work in progress) section 3 for the TLS code points `0x0904` to `0x0906`, read in the browser pane. `tlskit/docs/notes/mldsa.md` has the full record of what was read of FIPS 204.
