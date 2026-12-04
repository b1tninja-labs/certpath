# RFC 5280 section 6.1 as read

Read through `rfc_read` on 2026-12-04: section 6.1 (introduction, figure 2), 6.1.1 to 6.1.5, 6.2, with the amendments
of RFC 9618 (sections 6.1, 6.1.2 (a), 6.1.3 (d) to (f), 6.1.4 (b), 6.1.5 (g) and the last paragraph, 6.1.6), RFC 9608
section 4, RFC 6818 sections 2 and 4, RFC 9925 section 4. The RFC 5280 errata on section 6.1: 5938 (primary goal,
wording) and 9259 (6.1.5 (f) has no stated failure outcome); both verified.

## Status

RFC 5280 is PROPOSED STANDARD and current (2008-05). `rfc_info` lists nine updating documents. Those that change section 6:

| Update | Status | Effect on this crate |
|---|---|---|
| RFC 9618 (2024-08) | current | Replaces the valid_policy_tree with the valid_policy_graph; 6.1.6 outputs the user_constrained_policy_set |
| RFC 9608 (2024-06) | current | 6.1.3 (a)(3) is skipped when noRevAvail or ocsp-nocheck is present |
| RFC 6818 (2013-01) | current | Section 6.2: anchor-embedded information may be processed or ignored; section 3.2: self-issued and self-signed non-CA certificates are out of scope |
| RFC 9549 (2024-03) | current | Section 4.2.1.10 (no mailbox constraint), sections 7.2, 7.3, 7.5 (A-labels, IDNA2008); obsoletes RFC 8399 |
| RFC 9925 (2026-02) | current | id-alg-unsigned is never a valid signature in a path |
| RFC 9598 (2024-05) | current | SmtpUTF8Mailbox otherName; obsoletes RFC 8398. Not read |
| RFC 10007 (2026-06) | current | CRL issuer key usage check in 6.3: not built |
| RFC 8398, RFC 8399 | OBSOLETE | superseded by RFC 9598 and RFC 9549 |

## Facts the rows rely on (all from the text read)

- Nine inputs (6.1.1 (a) to (i)); eleven state variables (6.1.2 (a) to (k)); the target is certificate n, steps
  6.1.3 run for all i, 6.1.4 for i < n, 6.1.5 for i = n; figure 2 gives the flow.
- A certificate is self-issued if subject and issuer DNs match by the section 7.1 rules (6.1 paragraph 15). Self-issued
  certificates do not count for path length or name constraints (6.1.4 (h), (l); 6.1.3 (b), (c)).
- The anchor's name and key come from its subject and SPKI when it is a certificate; it is not part of the path
  (6.1 paragraph 13); the algorithm trusts it out of band (6.1.1 (d) paragraph 10).
- "Clients MUST reject the certificate if it contains an unsupported critical extension" (6.1 paragraph 2) and 6.1.4
  (o) / 6.1.5 (f). Paragraph 33 of 6.1.4 states the failure outcome; 6.1.5 does not (erratum 9259).
- 6.1 paragraph 3 recommends against adding profile conformity checks to the algorithm.
- 6.1 paragraph 4: validation at a time in the past is allowed; nothing can validate outside a certificate's period.

## Choices this crate makes where the text leaves one

- Version 1 and 2 intermediates: rejected by default (6.1.4 (k) allows reject or out-of-band CA proof). D5.
- A path of length zero (the target is the anchor): not defined by 6.1 (n is the path length, the anchor is not in it);
  refused by `inputs::path_is_ordered_unique_and_bounded`.
- Unknown revocation: a distinct failure. 6.1.3 (a)(3) allows CRL, status information or out-of-band means.

## Unread

RFC 5280 sections 4.1.1 to 4.1.2.4 and 4.1.2.6 to 4.1.2.9, 4.2.1.4, 4.2.1.3 after paragraph 11, section 5, 6.3, appendices A
and B. Section 6.3 is outside the scope.
