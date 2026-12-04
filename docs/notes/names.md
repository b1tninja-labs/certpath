# Names (RFC 5280 section 7)

Read: RFC 5280 sections 7.1, 7.2, 7.3, 7.5; RFC 9549 sections 2.2 to 2.5; RFC 4518 `rfc_info` and outline only;
RFC 3454 `rfc_info` only. Not read: RFC 5280 7.4 (IRIs), RFC 4518 text, RFC 3454 tables, RFC 3986.

## What section 7.1 requires

DN attribute comparison "MUST use the LDAP StringPrep profile (including insignificant space handling)" of RFC 4518
for PrintableString and UTF8String, with caseIgnoreMatch, the six-step preparation, case folding from RFC 3454 B.2 in the
map step and white space compression of RFC 4518 section 2.6.1 in step 6; attributes are treated as stored values.
Two attributes match when the types are equal and the prepared values are equal; RDNs match as sets of matching
attributes; DNs match when RDN count, order and each RDN match; DN1 is within DN2 when DN2 is a prefix. TeletexString,
BMPString and UniversalString support is optional. domainComponent compares case-insensitively (7.3).
Erratum 7658 (verified, editorial) fixes a hyperlink to RFC 4518 section 2.6.1.

## The problem

Stringprep needs Unicode data (case folding, normalization KC, prohibited and bidi tables). No first-party crate in
the portfolio holds it and `no_std` without tables cannot compare non-ASCII values. RFC 3454 is OBSOLETE (RFC 7564, in turn
obsoleted by RFC 8264) while RFC 5280 and RFC 4518 still name it; RFC 4518 itself is current. Owner decision D3: generate
the tables once from a named Unicode release; until then non-ASCII attribute values are `Unsupported` (fail closed),
never byte-compared. An ASCII-only comparison would still be a stringprep implementation (case folding and space
compression apply), so even that is a row.

## Domain names and email (RFC 9549 replaces 5280 7.2 and 7.5, amends 7.3 and 4.2.1.10)

- dNSName: case-insensitive exact match of the whole name for equality, label by label for constraints; names are stored as
  A-labels; no conversion is performed by this crate (D9).
- rfc822Name: local-part exact, host-part case-insensitive ASCII; an internationalized local part goes in
  SmtpUTF8Mailbox (RFC 9598, not read); the particular-mailbox constraint form is removed by RFC 9549 2.2.
- domainComponent: label conversion to A-label, case-insensitive match.
- RFC 6818 section 5 also amends 7.3; its text was not read and the interaction with RFC 9549 section 2.4 is unverified.
