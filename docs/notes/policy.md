# Policy processing

Read: RFC 5280 6.1.2 (a), (d) to (f), 6.1.3 (d) to (f), 6.1.4 (a), (b), (h) to (j), 6.1.5 (a), (b), (g), 4.2.1.5, 4.2.1.11,
4.2.1.14; RFC 9618 section 5 in full (sections 3, 4, 6 and 7 not read; only their outline).

## Tree versus graph

RFC 5280's valid_policy_tree can grow exponentially with path length and policy count. RFC 9618 (current, updates
RFC 5280) replaces it with the valid_policy_graph, a DAG with four invariants, with identical external behaviour:
`user_constrained_policy_set` replaces the tree output; the tree output is deprecated and "NOT RECOMMENDED"
to compute (9618 5.6). The rows follow RFC 9618's step text where it replaces 5280's, and RFC 5280's where it does not:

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

## Things to watch

- RFC 9618 5.3 (d)(2) expands anyPolicy for every OID in an expected set of depth i-1 without a depth-i node, "as if" step
  (1) ran with that OID; its figure 6 shows two parents merged.
- 6.1.4 (b)(3) deletes only "the node, if any" at depth i (the tree text deleted "each node").
- Qualifiers are only needed when returned (RFC 9618 5.2 paragraph (2) and 5.5 (g)(4)(ii)). Policy qualifier
  encoding (RFC 6818 section 3 changed explicitText) is irrelevant while qualifiers are raw octets.
- RFC 5280 4.2.1.5: policies must not be mapped to or from anyPolicy (6.1.4 (a) fails the path).
- Counters never increase; decrements apply only for non-self-issued certificates (6.1.4 (h)).
- The explicit_policy semantic at the wrap-up differs from per-certificate checks: 6.1.3 (f) is per certificate; 6.1.5
  (a) and (b) adjust at the target.
- RFC 9618's one erratum on file (not verified) was not read; PKITS expectations are RFC 3280-era.

## Verification plan

Each step row has its own small constructed graph. PKITS section on policies (case ids not read) gives the end-to-end
expectations; a differential check against an exponential tree implementation, written in the test only, bounds the
equivalence claim on small inputs (a conformance row, not yet written; mention it when building M7).
