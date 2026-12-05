# The strict profile (`Inputs::strict_profile`)

Written 2026-12-05 (backlog B5, with B7 and B8 which it extends). The strict profile is an opt-in set of checks that are
**not** part of RFC 5280 section 6. `validate` runs them, before the steps of 6.1.3, on every certificate of the path
when `Inputs::strict_profile` is set, and not otherwise.

## Why it is off by default

RFC 5280 6.1 paragraph 3 (read 2026-12-05): the algorithm "does not include checks to verify that the certificates and CRLs
conform to this profile", and the profile "RECOMMENDS against including such checks". Section 6 asks of a validator that
the path is valid, not that its issuers wrote conforming certificates. Real certificates break the profile (the table
below records which of 40 public CA certificates do), so a validator that refused them by default would refuse chains
that RFC 5280 accepts. The D3 rule of this crate (fail closed on anything that could make a check silently absent)
does not decide this: the profile checks are additions to section 6, not parts of it, so leaving them off removes no check
that section 6 contains. The default is `false`, and `docs/compliance/README.md` says so for every row the mode turns
from `na` to `ok`.

## What the mode does

Three layers, in this order for each certificate of the path (the anchor certificate is not a certificate of the path and is
not examined, RFC 5280 6.1 paragraph 13 and 6.2):

1. the ASN.1 upper bounds of RFC 5280 A.1 on the issuer and subject names: `Reason::UpperBoundExceeded`,
   `Step::Reading` (B7; `profile::violations`, which counts a `TeletexString` under `TeletexMapping::Latin1`);
2. the authority key identifier against the issuer's subject key identifier: `Reason::KeyIdentifierMismatch`,
   `Step::Extensions` (B8);
3. x509kit's profile lint (`x509kit::profile::lint_with`, through `CertView::profile_findings`): every finding that
   `profile::disposition` makes **fatal** refuses the path with `Reason::ProfileViolation(finding)` at `Step::Profile`,
   the first one in the lint's own order; every finding that it makes a **warning** is appended to
   `Output::warnings` (a `profile::Warning { index, finding }`, in path order and then the lint's order).

`Inputs::profile_waived` lists findings of layer 3 that the caller accepts: they are neither refused nor reported. It does
not switch off layers 1 and 2, which are certpath's own checks and have no finding. Waiving is how the mode is used on real
chains: the findings of the table below are the ones a caller will meet, and a caller that accepts a root without a subject
key identifier says so in one place.

Errors carry no input: a `Reason::ProfileViolation` holds the finding, which is a fixed value of the lint (its `id()` is the
text of the first column below), and nothing of the certificate.

## The mapping

`profile::disposition(finding)`. The text is read as x509kit's lint records it (`D:/code/x509kit/docs/notes/profile.md`,
which says what was read of RFC 5280 for each rule): a rule that says MUST or MUST NOT of a conforming CA is **fatal**, a rule
that says SHOULD or SHOULD NOT is a **warning**. All 51 findings of the lint as of x509kit commit `77cdef2` are listed; the
test `profile::each_finding_is_provoked_and_mapped_by_the_strict_profile` takes `Finding::ALL` from x509kit and fails when a
finding has no fixture, so a finding the lint gains is a failure here until it is given a fixture and a row. A finding the
function does not list follows its own requirement (MUST fatal, otherwise a warning).

"MUST-level findings that RFC 5280 requires of an issuer/CA certificate" is read as every MUST finding on every certificate
of the path: each certificate was issued by a CA, and the profile statements bind the CA that wrote it, whether the
certificate is an intermediate or the target (the rules about CA certificates, such as `ca-without-key-usage`, fire only on a
certificate with `cA` asserted by construction).

| Finding | Text | Disposition | Where the lint takes it from |
|---|---|---|---|
| `serial-too-long` | MUST | **fatal** | RFC 5280 4.1.2.2 paragraph 2 |
| `serial-not-positive` | MUST | **fatal** | RFC 5280 4.1.2.2 paragraphs 1 and 3 |
| `unique-identifiers-present` | MUST | **fatal** | RFC 5280 4.1.2.8 paragraph 1 |
| `validity-time-encoding` | MUST | **fatal** | RFC 5280 4.1.2.5 paragraph 2 |
| `signature-algorithm-parameters` | MUST | **fatal** | RFC 5280 4.1.1.2 and the RFC of the algorithm (RFC 3279, 4055, 5758, 8410) |
| `legacy-string-in-subject` | SHOULD | **warning** | RFC 5280 4.1.2.6 paragraphs 4 and 7 |
| `legacy-string-in-issuer` | SHOULD | **warning** | RFC 5280 4.1.2.4 paragraph 10 (grep) |
| `malformed-extension` | MUST | **fatal** | RFC 5280 4.2 paragraph 2 and appendix A.2 |
| `ca-subject-empty` | MUST | **fatal** | RFC 5280 4.1.2.6 paragraph 1 |
| `empty-subject-without-alt-name` | MUST | **fatal** | RFC 5280 4.1.2.6 paragraph 1 and 4.2.1.6 paragraph 3 |
| `empty-subject-alt-name-not-critical` | MUST | **fatal** | RFC 5280 4.1.2.6 paragraph 1 and 4.2.1.6 paragraph 3 |
| `alt-name-critical-with-subject` | SHOULD | **warning** | RFC 5280 4.2.1.6 paragraph 3 |
| `alt-name-empty-name` | MUST | **fatal** | RFC 5280 4.2.1.6 paragraph 12 |
| `alt-name-dns-space` | MUST | **fatal** | RFC 5280 4.2.1.6 paragraph 6 |
| `basic-constraints-not-critical` | MUST | **fatal** | RFC 5280 4.2.1.9 paragraph 4 |
| `key-cert-sign-without-ca` | MUST | **fatal** | RFC 5280 4.2.1.3 paragraph 11 and 4.2.1.9 paragraph 2 |
| `path-len-without-ca` | MUST | **fatal** | RFC 5280 4.2.1.9 paragraph 5 |
| `path-len-without-key-cert-sign` | MUST | **fatal** | RFC 5280 4.2.1.9 paragraph 5 |
| `ca-without-key-usage` | MUST | **fatal** | RFC 5280 4.2.1.3 paragraph 2 |
| `key-usage-not-critical` | SHOULD | **warning** | RFC 5280 4.2.1.3 paragraph 2 |
| `ca-without-subject-key-identifier` | MUST | **fatal** | RFC 5280 4.2.1.2 paragraph 2 |
| `end-entity-without-subject-key-identifier` | SHOULD | **warning** | RFC 5280 4.2.1.2 paragraph 7 |
| `missing-authority-key-identifier` | MUST | **fatal** | RFC 5280 4.2.1.1 paragraph 2 |
| `authority-key-identifier-critical` | MUST | **fatal** | RFC 5280 4.2.1.1 paragraph 5 |
| `subject-key-identifier-critical` | MUST | **fatal** | RFC 5280 4.2.1.2 paragraph 10 |
| `name-constraints-not-critical` | MUST | **fatal** | RFC 5280 4.2.1.10 paragraph 3 |
| `policy-constraints-not-critical` | MUST | **fatal** | RFC 5280 4.2.1.11 paragraph 6 |
| `inhibit-any-policy-not-critical` | MUST | **fatal** | RFC 5280 4.2.1.14 paragraph 2 |
| `policy-mappings-not-critical` | SHOULD | **warning** | RFC 5280 4.2.1.5 paragraph 5 |
| `subject-directory-attributes-critical` | MUST | **fatal** | RFC 5280 4.2.1.8 paragraph 1 |
| `authority-info-access-critical` | MUST | **fatal** | RFC 5280 4.2.2.1 paragraph 1 |
| `subject-info-access-critical` | MUST | **fatal** | RFC 5280 4.2.2.2 paragraph 1 |
| `crl-distribution-points-critical` | SHOULD | **warning** | RFC 5280 4.2.1.13 paragraph 1 |
| `freshest-crl-critical` | MUST | **fatal** | RFC 5280 4.2.1.15 paragraph 1 |
| `any-extended-key-usage-critical` | SHOULD | **warning** | RFC 5280 4.2.1.12 paragraph 8 |
| `no-rev-avail-critical` | MUST | **fatal** | RFC 9608 2 paragraph 3 |
| `no-rev-avail-in-ca` | MUST | **fatal** | RFC 9608 3 paragraphs 1 and 2 |
| `no-rev-avail-with-revocation-info` | MUST | **fatal** | RFC 9608 3 paragraph 2 |
| `size-ub-name` | MUST | **fatal** | RFC 5280 A.1 paragraphs 28, 162 and 163 |
| `size-ub-common-name` | MUST | **fatal** | RFC 5280 A.1 paragraphs 31, 162 and 163 |
| `size-ub-locality-name` | MUST | **fatal** | RFC 5280 A.1 paragraphs 34, 162 and 163 |
| `size-ub-state-name` | MUST | **fatal** | RFC 5280 A.1 paragraphs 37, 162 and 163 |
| `size-ub-organization-name` | MUST | **fatal** | RFC 5280 A.1 paragraphs 40, 162 and 163 |
| `size-ub-organizational-unit-name` | MUST | **fatal** | RFC 5280 A.1 paragraphs 43, 162 and 163 |
| `size-ub-title` | MUST | **fatal** | RFC 5280 A.1 paragraphs 46, 162 and 163 |
| `size-ub-serial-number` | MUST | **fatal** | RFC 5280 A.1 paragraphs 55, 162 and 163 |
| `size-ub-pseudonym` | MUST | **fatal** | RFC 5280 A.1 paragraphs 58, 162 and 163 |
| `size-ub-emailaddress-length` | MUST | **fatal** | RFC 5280 A.1 paragraphs 65, 162 and 163 |
| `size-country-name` | MUST | **fatal** | RFC 5280 A.1 paragraph 52 (and ub-country-name-alpha-length, paragraph 163) |
| `key-usage-not-minimal` | MUST | **fatal** | RFC 5280 4.1 paragraph 11 and A.2 (KeyUsage); X.690 11.2.2 |
| `reason-flags-not-minimal` | MUST | **fatal** | RFC 5280 4.1 paragraph 11 and A.2 (ReasonFlags); X.690 11.2.2 |

Notes on single rows:

- The eleven `size-*` findings are the `ub-*` bounds of A.1, the rule `profile::violations` measures first. The two
  measurements agree on every attribute type, string type and length that both count
  (`profile::the_lint_and_the_own_bound_check_agree`, written when x509kit added the findings); they differ for a
  `TeletexString` (the lint counts none, the own check counts under `TeletexMapping::Latin1`) and for an empty one
  (the lint reports it, the own check does not count a Teletex value under `Refuse`). So `Reason::UpperBoundExceeded` is what a
  path with an over-long value gets, and `ProfileViolation(Size...)` is reached for an empty `TeletexString`.
- `no-rev-avail-in-ca` and `no-rev-avail-with-revocation-info` are also refused by default as
  `Reason::NoRevAvailMisused` (RFC 9608 3, `ROADMAP.md` M11); under the strict profile the profile step reports them first.
- `malformed-extension` overlaps `Reason::UndecodableExtension` and `UnparsedExtension`, which refuse the same extensions
  by default; the strict profile names the finding.
- `missing-authority-key-identifier` takes "self-issued" for "self-signed" (the lint cannot check a signature), so a
  self-issued certificate that is a key rollover and carries no authority key identifier is not reported.
- `ca-without-key-usage` approximates "a key that validates certificates or CRLs" by `cA` TRUE.
- `legacy-string-in-subject` and `-issuer` are warnings because the text allows the legacy string types where a name was
  already established; a lint cannot know.

## Evidence

- **Fixtures.** `tests/profile.rs` builds, for each of the 51 findings, a certificate that breaks exactly that rule in an
  otherwise clean end entity or CA (`Cert`, its own small DER writer: the shared `Builder` has a one-octet serial and no
  unique identifiers), checks that x509kit's lint reports the finding, and runs `validate` under the strict profile with every
  other finding waived: a fatal finding refuses with `ProfileViolation(finding)` at `Step::Profile`, a warning is accepted and
  returned in `Output::warnings`, and with all findings waived the profile step does nothing. The two clean bases have no finding.
  `the_profile_lint_is_off_by_default` runs the same fixtures with the mode off.
- **Paths.** `profile::the_lint_runs_over_every_certificate_of_the_path`: warnings carry the position and come in path order,
  the first fatal one in path order refuses, the profile step precedes the signature of the same certificate, the anchor
  certificate (with findings of its own) is not linted.
- **Policy.** `compliance::the_profile_lint_is_an_opt_in_input_to_validate` states the three facts through the public entry
  point: off by default, a refusal under the mode, a warning after a waiver.
- **Mutants.** `docs/notes/mutations-profile-ta.md`: each of the 51 mappings was flipped one at a time and each flip failed
  a test, as did each mutant of the mechanism.

## The real certificates

`profile::real_certificates_trip_the_findings_recorded_in_the_notes` reads every certificate under x509kit's
`tests/data/real` (40 public CA certificates, kept as DER), certpath's own `tests/data/chains` and its `legacy` and `hostname` directories (OpenSSL-built)
and the two RFC 5280 appendix C certificates, more than 100 in all, and requires that the findings are exactly
these and that the strict profile refuses exactly the certificates with a fatal one:

| Certificate | What it is | Findings | Strict profile |
|---|---|---|---|
| `real/09` | VeriSign International Server CA - Class 3, 1997, valid to 2016 | `basic-constraints-not-critical`, `key-usage-not-critical`, `ca-without-subject-key-identifier`, `missing-authority-key-identifier` | refused (the first fatal is `basic-constraints-not-critical`) |
| `real/10` | VeriSign Class 3 Public Primary CA, 1996, valid to 2028 | `end-entity-without-subject-key-identifier` (no basicConstraints) | accepted, warning |
| `real/11` | Thawte Premium Server CA, 1996 | `ca-without-key-usage`, `ca-without-subject-key-identifier` | refused |
| `real/12` | SECOM Trust Systems Security Communication RootCA2, 2009 | `serial-not-positive` (serial `00`) | refused |
| `real/13` | Unizeto Certum CA, 2002 | `ca-without-key-usage`, `ca-without-subject-key-identifier` | refused |
| `real/20` | SecureTrust CA, 2006 | `key-usage-not-critical` | accepted, warning |
| `real/23` | Certum Trusted Network CA 2, 2011, valid to 2046 | `validity-time-encoding` (GeneralizedTime before 2050) | refused |
| `real/33` | Microsoft Root Certificate Authority, 2001 | `key-usage-not-critical` | accepted, warning |
| `chains/int-nobc`, `int-noca` | OpenSSL intermediates built without basicConstraints or with cA false and keyCertSign | `key-cert-sign-without-ca` | refused (the same certificates fail 6.1.4 (k) by default) |
| `chains/pol-map-ca`, `pol-inhmap-ca2` | OpenSSL policy CAs | `policy-mappings-not-critical` | accepted, warning |
| `chains/legacy/lg-bmp-root`, `lg-t61-root`, `lg-t61c-root` | OpenSSL roots with BMPString and T61String names | `legacy-string-in-subject`, `legacy-string-in-issuer` | accepted, warnings |

The other 32 of the 40 real certificates, and every other certificate of `tests/data/chains`, `tests/data/chains/hostname`
and appendix C, have no finding. None of those certificates has a `size-*` finding. These are the same
findings as x509kit's own record (`docs/notes/profile.md` there, `names_more::profile_lint`); this test is the check that
certpath's use of the lint agrees with it. 8 of the 40 real certificates therefore have at least one finding and 5 of those
have a fatal one: a caller that turned the mode on for the 40 real certificates of this set would refuse five of them
(9, 11, 12, 13, 23) without waivers, which is the argument for the default.

## Not done

- The X.411 bounds of the ORAddress types of A.1 (the lint records them as an open row; no name attribute uses them).
- Profile rules for CRLs and OCSP responses: the lint reads certificates only.
- Linting the trust anchor certificate. It is not part of the path, and a caller who wants it linted can run
  `x509kit::profile::lint` on it.
