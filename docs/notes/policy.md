# Policy processing

Built 2026-12-04 (`src/policy.rs`, `tests/policy.rs`, rows of M7 in `ROADMAP.md`).

Read through `primarysource`, again in this change: RFC 5280 6.1.1 (c), (e), (f), (g); 6.1.2 (a), (d), (e), (f); 6.1.3 (d)
to (f); 6.1.4 (a), (b), (h), (i), (j); 6.1.5 (a), (b), (g) and the last paragraph; 4.2.1.4, 4.2.1.5, 4.2.1.11, 4.2.1.14;
RFC 9618 sections 3, 4 and 5 in full (6 and 7 not read); RFC 6818 section 3; X.690 8.19.2 and 8.19.4. Status:
`rfc_info` says RFC 5280 is current, **updated by RFC 9618** (also 10007, 6818, 8398, 8399, 9549, 9598, 9608, 9925); RFC
9618 is PROPOSED STANDARD, current, 0 verified errata and 1 held (9260, 3.1: its list of steps omits 6.1.4 (a) and (b);
no change to the section 5 text). `docs/sources.md` has the cite labels.

## Tree versus graph

RFC 5280's valid_policy_tree can grow exponentially with path length and policy count (RFC 9618 3.2: two policies mapped
in every pair double the tree at each depth). RFC 9618 (which updates RFC 5280) replaces it with the valid_policy_graph,
a DAG with four invariants, with identical external behaviour: `user_constrained_policy_set` replaces the tree output; the
tree output is deprecated and "NOT RECOMMENDED" to compute (9618 5.6). The code follows RFC 9618's step text where it
replaces 5280's, and RFC 5280's where it does not:

| Step | Source followed |
|---|---|
| 6.1.2 (a) state | RFC 9618 5.2 |
| 6.1.3 (d)(1)(i), (d)(1)(ii), (d)(2), (d)(3), (e), (f) | RFC 9618 5.3 |
| 6.1.4 (a) | RFC 5280 |
| 6.1.4 (b)(1) to (b)(3) | RFC 9618 5.4 |
| 6.1.4 (h), (i), (j) | RFC 5280 |
| 6.1.5 (a), (b) | RFC 5280 |
| 6.1.5 (g), final paragraph | RFC 9618 5.5 |
| 6.1.6 outputs | RFC 9618 5.6 |

The differences from the RFC 5280 text, all RFC 9618's: (d)(1)(i) makes ONE child with all matching parents, not one child
per parent; (d)(2) creates a child for each value of some expected set at depth i-1 that has no node at depth i (the
tree text walked each node's expected set), "as if" (d)(1) ran with that OID and AP-Q; (b)(1) to (b)(3) say "the node, if
any" (one node per policy per depth), and (b)(2) names the anyPolicy node of depth i-1 as the parent; (g) is the new
valid_policy_node_set computation (nodes whose parent list is the single anyPolicy node, at any depth, plus the anyPolicy
node of depth n), replacing the tree intersection with the user-initial-policy-set; the success paragraph speaks of
the `user_constrained_policy_set`. No test builds a tree, so the equivalence of the two is RFC 9618 4.1's claim, not
this crate's measurement; the differential check against an exponential tree that was planned here is not written. The
PKITS policy sections and the OpenSSL chains (below) are the evidence on the behaviour.

## What the code does

- The graph is `levels[d]`, the nodes of depth `d`; a node holds its policy (`anyPolicy` or the contents octets of the
  OID, borrowed from the certificate), a qualifier-set index, its expected set and the indexes of its parents at depth
  `d-1`. NULL is `None`. After step (d) or (b) an empty depth means NULL (every node at lower depths then has no child
  either, so (d)(3) would delete them all).
- `PolicyState::process` is called once per certificate, right after 6.1.3 (a)(4): 6.1.3 (d), (e), (f) and, before the
  target, 6.1.4 (a), (b), (h), (i), (j). It runs those 6.1.4 steps before 6.1.4 (c) to (g) and (k) to (o) of the other
  modules; the steps are independent and only the order in which two failures are reported differs. `finish` is the
  wrap-up: 6.1.5 (a), (b), (g) and the outcome paragraph.
- Counters are `u64`; `n + 1` and 0 as in 6.1.2 (d), (e), (f). They are updated whether or not the graph is NULL, since
  6.1.3 (f) reads `explicit_policy` after the graph is gone.
- The result carries `authority_constrained`, `user_constrained` (each ordered by identifier, qualifiers only when
  `collect_qualifiers`) and `explicit_policy_indicator`. The indicator is certpath's reading of the X.509 output named in
  RFC 9618 4.2: true when `explicit_policy` is zero after 6.1.5 (a) and (b). X.509 itself was not available through the
  tools, so that reading is marked unverified.
- The user-initial-policy-set is a `UserPolicySet`: `Any`, or a list of arcs. A list entry that is not an object
  identifier, or is `anyPolicy`, is `Reason::InvalidPolicyInput` at `Step::Inputs` (RFC 5280 6.1.1 (c) makes any-policy a
  special value, not a member). The empty list is legal and accepts nothing.
- Qualifiers are x509kit's raw `PolicyQualifierInfo`; the (g)(4)(ii) collection (node, ancestors and descendants, each once) is
  skipped unless asked for, as RFC 9618 5.5 allows.

## Where this deviates from the letter, and why

- **6.1.4 (a) is checked for every intermediate that has a policy mappings extension**, also when the graph is NULL. RFC
  5280 6.1.2 (a) says processing ceases once the tree is NULL; but anyPolicy in a mapping is a certificate that 4.2.1.5
  forbids ("MUST NOT"), and OpenSSL rejects it regardless. Fail closed.
- **A duplicate policy OID in one certificatePolicies extension fails the path** (4.2.1.4 ¶1 "MUST NOT"), also when the graph
  is NULL (OpenSSL: error 42, `oracle-policy.txt`). The graph invariant "one node per policy per depth" needs it.
- **A critical certificatePolicies extension must be interpretable, qualifiers included** (4.2.1.4 ¶3): each qualifier must
  read as a CPS pointer or a user notice under x509kit's `PolicyQualifierInfo::typed`, or the path fails with
  `UnrecognisedCriticalExtension`. A non-critical extension keeps its qualifiers raw and uninterpreted. OpenSSL does not do
  this.
- **Policy extensions are decoded for every certificate, the target included**, and a malformed one fails the path as any
  recognised extension does. policyMappings in the target are decoded and ignored (6.1.5 has no mapping step);
  inhibitAnyPolicy in the target is ignored; policyConstraints in the target is read for 6.1.5 (b).
- **Cost limits** (`PolicyLimits`): RFC 9618 4.1 bounds the nodes by policies plus mappings, but edges grow with the
  product of two adjacent depths, and the work with them. Defaults: 20 000 nodes, 1 000 000 edges, 50 000 000 counted
  steps over the whole path; a path over a limit fails with `Reason::PolicyGraphTooLarge`. The RFC 9618 3.2 shape over 32
  certificates uses two nodes per depth (robustness test). The limits are certpath's, not the RFC's.

## Evidence

- Step rows: `tests/policy.rs` drives `PolicyState` with certificates that carry only the extensions a case needs; RFC 9618
  Figures 4, 5, 6 and 7 are reproduced with their node names.
- NIST PKITS 1.0.1 sections 4.8 to 4.12: 86 cases (44 expected valid, 42 invalid), every recorded expectation met, and each
  rejection is a policy rejection (`PolicyRequired` at position 0 to 4, `PolicyMappingAnyPolicy` twice). **The case table
  is pkix's record of PKITS.pdf and was not checked against the document here** (second-hand, see `docs/notes/conformance.md`);
  the signatures are not checked in this run (accept-all verifier), so the run says nothing about 4.8 to 4.12 with real
  signatures; the `extras` package was not extended.
- OpenSSL 3.5.6 as an oracle, once: see `docs/notes/oracles.md`. One difference is recorded there and explained: with an
  explicit policy required and no `-policy` given, `openssl verify` rejects paths whose authority set is not empty because
  it takes the absent user set as empty, not as any-policy; with `-policy 2.5.29.32.0` its verdicts equal certpath's
  (`policy::openssl_names_any_policy_as_the_rfc_any_policy_set`).

## Things to watch

- RFC 9618 5.3 (d)(2) expands anyPolicy for every OID in an expected set of depth i-1 without a depth-i node, "as if" step
  (1) ran with that OID; its figure 6 shows two parents merged (reproduced in `any_policy_expands_when_not_inhibited`).
- 6.1.4 (b)(3) deletes only "the node, if any" at depth i (the tree text deleted "each node").
- Qualifiers are only needed when returned (RFC 9618 5.2 paragraph (2) and 5.5 (g)(4)(ii)). Policy qualifier
  encoding (RFC 6818 section 3 changed explicitText) is irrelevant while qualifiers are raw octets.
- RFC 5280 4.2.1.5: policies must not be mapped to or from anyPolicy (6.1.4 (a) fails the path).
- Counters never increase; decrements apply only for non-self-issued certificates (6.1.4 (h)).
- The explicit_policy semantic at the wrap-up differs from per-certificate checks: 6.1.3 (f) is per certificate; 6.1.5
  (a) and (b) adjust at the target.
- RFC 9618's one erratum on file (9260, held, technical) was read: it only adds 6.1.4 (a) and (b) to the list of steps in
  3.1. PKITS expectations are RFC 3280-era (pkix derived them under the default settings).

## Verification plan

Each step row has its own small constructed graph (done: `tests/policy.rs`). PKITS sections 4.8 to 4.12 give the end-to-end
expectations (done, second-hand case table). A differential check against an exponential tree implementation, written in
the test only, would bound the equivalence claim on small inputs (not written: see Open).

## Dependency note

The decoders for policyMappings, policyConstraints and inhibitAnyPolicy and the typed qualifiers are x509kit's (branch `ext`,
commit edf620a, "M4 extensions", merged into x509kit's `main` before this branch merged `main`: at cd2f21f). certpath's
`Cargo.toml` is unchanged (`../x509kit`). Before that merge the policy work was built and mutation-checked against the `ext`
branch in a sibling layout of its own.

## Open

- RFC 9618 sections 6 and 7 not read (alternative mitigations; security considerations).
- The differential check of the graph against an exponential tree on small inputs.
- X.509's explicit-policy indicator not read.
- PKITS 4.8 to 4.12 with real signatures (extras package) and against PKITS.pdf itself.
