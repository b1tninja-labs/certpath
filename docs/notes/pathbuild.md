# Path building: `certpath::path_build`

Written 2026-12-05. Owner goal (2026-12-05): full standards compliance, first-party, built in priority order; this is the
first item of that order: **caIssuers path building**. RFC 5280 section 6 says that how a path is obtained is outside its
scope; RFC 4158 (INFORMATIONAL, current, no errata as of 2026-10-29) is the guidance. `AGENTS.md` invariant 8 used to say
"no path building" in the core; it now says pure path building (`src/path_build.rs`: no I/O, no store, no fetch) is in, and
fetching is `extras/certpath-fetch` (`docs/notes/fetch.md`).

## What was read (primarysource, 2026-12-05)

RFC 4158: 3.5 paragraphs 1 to 6 and 3.5.1 to 3.5.10 up to the first paragraph of 3.5.10 (the sorting methods: which may
eliminate and which only sort), 5.1 (dead ends), 5.2 (loops), 5.3 (key identifiers), 5.4 (name encoding), 6.3 (authority
information access), 8.1 (security: untrusted data, denial of service, large keys). RFC 5280 4.2.2.1 (all of it). **Not
read**: RFC 4158 sections 1 to 2 (the decision tree and the algorithms, 2.3 and 2.4), 3.1 to 3.4 (optimising and the
tree), 3.5.10 from paragraph 4 on and 3.5.11 onwards (the rest of the sorting methods), 3.6, 4 (forward policy chaining),
6.1 and 6.2 (LDAP and certificate store access), 6.4 to 6.7, 7 (retrieval performance), 8.2. The search below is built from
what was read; it is not a transcription of RFC 4158's figures.

## The design

`path_build::find(target, pool, anchors, inputs, limits, try_path)`:

- the **pool** is untrusted candidate certificates (RFC 4158 8.1 paragraph 1: only the trust anchors need protection); an
  anchor is a [`TrustAnchor`] the caller chose; a pool certificate never becomes one (a pool certificate that equals an
  anchor's certificate is dropped, and a self-signed pool root that is not an anchor is a dead end that says so);
- the search is **depth first from the target** with **backtracking**: the dead end of RFC 4158 5.1 (figure 14) is the
  reason: the first certificate of the right name may be the wrong one;
- **chaining** is the RFC 5280 7.1 name match (`names::dn_matches_with`, the caller's `Inputs::name_options`): RFC 4158
  3.5 paragraph 3 says name chaining is what builds the tree and is not a sorting method;
- **key identifiers are hints, not eliminations** (RFC 4158 5.3 paragraph 1: "KIDs are not required to match during
  certification path validation and cannot be used to eliminate certificates"; paragraph 2: do not rely on the
  `authorityCertIssuer` and serial form as a restrictive rule). So among the candidates for one step the order is: an
  anchor before an intermediate; then `subjectKeyIdentifier` equal to the subordinate's `keyIdentifier` (or, when the
  subordinate has no `keyIdentifier`, the serial of its `authorityCertSerialNumber` equal to the candidate's), then
  nothing to compare, then a difference; then valid at the validation time (RFC 4158 3.5.4, which may eliminate: here it
  only sorts, because the validation says why it failed); then looks like a CA (3.5.1: `basicConstraints` cA, or a
  version 1 or 2 certificate, or one that does not read); then the caller's order;
- **loops** (RFC 4158 5.2): a certificate is never in a path twice and a (subject name, public key) pair is never in a
  path twice (the same key and name re-issued would lead round again). The recommendation also names the subject
  alternative name; this is not applied (it would refuse a path that is not a loop on a name that is not a path name);
- the **signature is never looked at here**. RFC 4158 8.1 paragraphs 5 and 6 (a large key in a spurious certificate costs
  time when used) are met the first way it offers: signatures are verified only after a complete path from the anchor
  exists, by the caller's `try_path`, which is normally `certpath::validate` with the revocation data of that path;
- the first candidate whose verdict is `Ok` is returned with the caller's value; when none is, the **deepest failure** is
  returned (the highest `Error::index`; the first of equals) with the typed reason of the whole search: `TargetIsAnchor`,
  `NoIssuer { position, self_signed }` (the deepest dead end), `TooLong`, `AllFailed`, `Exhausted`;
- `find` is generic over what `try_path` returns, so the command line can keep its whole attempt (report, assessments)
  and the fetching package its `Fetched`; `candidates` lists the paths without validating, for a caller that wants to.

## The work budget

RFC 4158 8.1 paragraph 4 (denial of service) is why the search is bounded, in three ways, all documented in `Limits`:

| Limit | Default | What it bounds |
|---|---|---|
| `max_depth` | 32 certificates (the target included); never more than `Inputs::max_path_len`, the lower applies | the depth |
| `max_attempts` | 64 | candidate paths handed to `try_path` (each may validate and fetch revocation information) |
| `max_steps` | 4096 | pool certificates entered over all branches |

The issuer lists are memoised per certificate, so the name comparisons of one search are at most one per ordered pair of
(certificate, anchor or pool certificate): a pool of 512 costs at most a quarter of a million comparisons, once. The test
`a_hostile_pool_of_diamonds_costs_a_bounded_search` builds fourteen levels of two certificates with the same names (2^14
paths, none reaching an anchor) and checks the search stops at exactly 4096 steps with `exhausted` set. **A budget that ran
out is never reported as "no path"**: `NotFound::exhausted` is true and, when no path was even validated, the reason is
`Exhausted`.

## What it does not do

- It does not use the revocation status to order candidates (RFC 4158 3.5.9: the caller's `try_path` has it per path).
- It does not eliminate by name constraints, path length constraints, key usage or policies while building (3.5.3, 3.5.7,
  3.5.8): the validation says which rule failed, and the typed failure of the deepest candidate is the report. Sorting by
  them is a possible optimisation (RFC 4158 3.2); none is needed for correctness.
- It does not fetch: `extras/certpath-fetch` does (`docs/notes/fetch.md`), and its fetched certificates enter the pool and
  nowhere else.
- A gap is not detected by it: an issuer that is not in the pool is a dead end; the fetching package decides which gaps to
  ask a `caIssuers` location about.
- Name rollover (RFC 4158 5.4 paragraph 2) is as the name comparison is: different encodings of one name match by RFC 5280
  7.1.

## The command line

`certpath validate` used to take the first pool certificate of the right name at every step and gave up at a dead end. It now
calls `find` with `try_path` = its whole attempt (the real verifier, the revocation data), at most 16 candidate paths; the
reports of paths that were found are unchanged (the golden outputs did not change), and for a failure the deepest one is
shown. `docs/cli.md`; the test `certpath-cli/cli::a_certificate_of_the_issuers_name_that_leads_nowhere_is_backed_out_of`
uses a decoy built once with OpenSSL (`tests/data/caissuers/gen.sh`) that the old builder took and failed on.
