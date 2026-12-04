# Hostname verification (RFC 9525 section 6)

Read: RFC 9525 sections 2 (paragraphs 9 to 12), 4.1, 6 (all of 6.1 to 6.6). Status: RFC 9525 is PROPOSED STANDARD,
current (2023-11), obsoletes RFC 6125. One erratum on file, none verified. Not read: sections 7.1 (wildcards security), 7.3
(IDNs), 7.4 (IP addresses), 7.5 (multiple presented identifiers), appendix A (changes from RFC 6125).

- The reference identifier list is built by the client independently of the presented identifiers (6.1.1).
- DNS-ID, IP-ID, SRV-ID and URI-ID are the types. The Common Name and other subject RDNs MUST NOT identify a service
  (section 2 paragraphs 9 and 10), so there is no fallback.
- DNS match: label-wise, case-insensitive ASCII; reference IDNs are converted to A-labels first (6.3).
- Wildcards (when the technology allows them): one `*`, only as the whole left-most label, matches exactly one label; a
  presented wildcard identifier that does not fit is invalid and ignored (6.3). The text does not say whether `*` may match
  an empty label or whether a wildcard in a public-suffix position is refused: not decided here, and the row says "one
  label".
- IP-ID: octet-for-octet comparison with an iPAddress SAN entry (6.4); a DNS name is not matched against an iPAddress
  (6.2 paragraph 3 says the IP-ID must exactly match an iPAddress entry).
- Outcome: the matched reference identifier becomes the validated identity; otherwise the automated client terminates with
  a bad certificate error and "MUST NOT disable this security control by default" (6.6).

This module is independent of path validation (D8). The leaf's subjectAltName decoding comes from M1.
