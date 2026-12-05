# Name constraints

Read: RFC 5280 4.2.1.10 in full, 6.1.1 (h), (i), 6.1.2 (b), (c), 6.1.3 (b), (c), 6.1.4 (g); RFC 9549 2.2.

- Applies to the subject DN and subject alternative names; restrictions apply only when a name of the type is present.
  Not applied to a self-issued certificate unless it is the last in the path. Excluded wins over permitted.
- Processing set operations: intersect for permitted, union for excluded, a name type not mentioned unchanged. The
  empty permitted set for a type rejects any name of that type (6.1.1 (h)).
- Required forms: directoryName MUST be processable; dNSName, rfc822Name, URI and iPAddress SHOULD. A critical constraint on
  a form that appears in a later certificate must be processed or the certificate rejected. x400Address, ediPartyName,
  registeredID: CAs SHOULD NOT constrain; otherName semantics are not defined by 5280.
- minimum MUST be zero and maximum absent; if a critical extension has other values for a form that appears,
  process or reject: certpath rejects.
- URI: the constraint applies to the host; a leading period matches subdomains, not the bare domain; a SAN URI
  without an FQDN host is rejected when a URI constraint applies.
- Email: host constraint matches all mailboxes at the host; leading period matches mailboxes in subdomains. RFC 9549
  removes the particular-mailbox form. The legacy emailAddress attribute in the subject is constrained when there is no
  SAN.
- IP: constraint is address plus mask, 8 octets for IPv4 and 32 for IPv6.
- directoryName: the section 7.1 comparison "at a minimum"; constraints should be stated identically to the encoding
  used. A subtree is a prefix of RDNs.

## Choices and gaps

- Non-contiguous masks: the RFC does not say. certpath rejects them as malformed (row, project choice).
- SmtpUTF8Mailbox constraints wait for RFC 9598 section 3 to be read.
- IP address families that differ never match.
- The `permitted`/`excluded` cost is quadratic in names times subtrees; `robustness` bounds it.
- Name constraints on the trust anchor are not applied unless mapped by the caller (RFC 6818 section 4 text).

## Built (2026-12-04, `src/name_constraints.rs`)

Re-read through `primarysource` for this build, with the line ranges `rfc_read` printed (the same ranges are in
`docs/sources.md`): RFC 5280 4.2.1.10 (2243-2407), 4.2.1.6 (1987-2148), 6.1.1 (h), (i) (4322-4362), 6.1.2 (b), (c)
(4415-4435), 6.1.3 (b), (c) (4519-4774), 6.1.4 (g) (4845-4885), 7.4 (5568-5649), 7.5 (5650-5680); RFC 9549 2.2
(168-203) and 2.3 (204-243); RFC 3986 3 to 3.2.2 (876-1219). RFC 9598 was **not** read: the SmtpUTF8Mailbox row stays open and
an `otherName` constraint is an unsupported form.

The task text names "6.1.4 (g) and (h)". In RFC 5280 only (g) (1) and (2) are name constraint steps; (h) decrements
`explicit_policy` and `policy_mapping` for a certificate that is not self-issued and belongs to the policy rows.

### The state and the two set rules

`NameConstraintState` holds, for each of dNSName, rfc822Name, URI, iPAddress and directoryName, a permitted set that is
absent (unrestricted) or present (possibly empty: 6.1.1 (h), every name of the type is then invalid) and an excluded set.
Step (g) (1) intersects, (g) (2) takes the union, and a type the extension does not list is left alone. Every subtree of a
supported type is *nested or disjoint* with every other of its type (a label suffix, an RDN prefix, an address prefix), so
the intersection of two unions is the set of subtrees of either side that lie inside a subtree of the other, and the union
is the concatenation. The examples of 6.1.4 (g) are tests: `example.com` meets `foo.example.com` in `foo.example.com`, meets
`example.net` in the empty set. A counted bound (`MAX_SUBTREES`, 512 per type) keeps the product work finite; the
robustness row `robustness::name_constraint_work_is_bounded` (names times subtrees across a path) is a separate open row.

### Matching

- **dNSName** (4.2.1.10 paragraph 8, RFC 9549 2.3): label by label, ASCII case-insensitive, any number of labels added on
  the left. The empty constraint holds every name (zero labels added to nothing). A constraint with a leading period has no
  definition for DNS names: unsupported. A name with an empty label (a trailing period too) or a byte outside letters,
  digits, hyphen and underscore (`*` is allowed in a name) is malformed: it is never normalised, because normalising
  `bad.example.` to `bad.example` is how an exclusion is bypassed, and ignoring it is how a permit is bypassed.
- **rfc822Name** (paragraph 7, RFC 9549 2.2 and 7.5 as replaced): the constraint is a host (`example.com`) or a domain with a
  leading period (`.example.com`, subdomains only). The host of a mailbox is what follows the **last** `@` (a quoted local
  part may carry one). The particular-mailbox form (a constraint containing `@`) was removed by RFC 9549 2.2: unsupported,
  as is an empty constraint. A name with no local part, no host, or a host with an empty label is malformed.
- **uniformResourceIdentifier** (paragraph 6, RFC 3986): scheme, then `//`, authority up to the first `/`, `?` or `#`, at
  most one `@` (userinfo), the host before an optional all-digit port. A bracketed IP literal, a host whose last label is
  digits only (so `192.0.2.1` and `1.2.3`), an empty label, a percent-encoded byte or anything outside letters, digits,
  hyphen and underscore, a missing authority and a relative reference are **not constrainable and rejected** when a URI
  constraint applies, as the RFC says. The same host and domain forms as rfc822Name.
- **iPAddress** (paragraph 12): a constraint is address then mask, 8 or 32 octets (x509kit enforces the lengths); the mask
  must be a run of ones then zeros (the RFC is silent: malformed otherwise, a project choice); a name is within when its
  first prefix-length bits equal the base's (bits of the base outside the mask are ignored). Families never match.
- **directoryName** (paragraphs 10, 11): the subject DN when non-empty, and every directoryName in the SAN, by
  `names::dn_within` (the 7.1 comparison, ASCII subset). A pair the comparison cannot decide (non-ASCII text in values that
  differ) is `NameConstraintUnsupported`, never a pass.
- **Legacy emailAddress** (paragraph 9): applied when email constraints are in force and the certificate has **no
  subjectAltName extension**, as written. OpenSSL applies it whatever the SAN holds; certpath does not (a deliberate
  difference, `docs/notes/oracles.md`). The attribute must be a mailbox (else malformed).

### Forms and values that are not processed (all refused, never skipped)

- `minimum` other than 0 and any `maximum` (paragraph 5), and a constraint on `otherName`, `x400Address`, `ediPartyName` or
  `registeredID` (paragraphs 4, 14): the form is flagged in the state and a **later name of that form** is refused
  (`NameConstraintBaseDistance`, `NameConstraintUnsupported`). The RFC requires this only for a critical extension;
  certpath does it whatever the criticality (the stricter reading; a non-critical name constraints extension is itself a
  CA violation, paragraph 3). Once an `otherName` constraint is in force every `otherName` in a later certificate is
  refused, whatever its type-id, since the semantics of the constraint are not defined here.
- A constraint of a *supported* type with a syntax outside the rules above is refused when the extension is processed
  (6.1.4 (g)), not when a name of that type appears.
- The initial permitted and excluded inputs (6.1.1 (h), (i)) have a state constructor (`with_initial`, `permit_nothing`);
  carrying them in `Inputs` is the open row `inputs::initial_subtree_inputs`.

### Evidence

`tests/nameconstraints.rs` (one test per row, built DER certificates), `tests/names.rs` (the four matcher rows), the
OpenSSL chains `tests/data/chains/nc-*.der` with `oracle-nc.txt` (`docs/notes/oracles.md`), and PKITS 4.13 (38 cases,
`tests/data/pkits_nc_cases.tsv`, run when `CERTPATH_PKITS_DIR` is set; all 38 agree with an accept-all verifier).
Mutants are recorded in `docs/notes/robustness.md`.
