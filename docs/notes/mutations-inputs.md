# Mutants run against the inputs, order and name tests

Method as in `robustness.md`: one mutant at a time in `src/`, own `CARGO_TARGET_DIR`, 120 s cap per run, `cargo test
--no-fail-fast`, the source restored after each. A mutant is killed when a named test fails. The run of 2026-12-04; the
script is not kept.

38 mutants, all killed. Mutants of the step order that move a step before an earlier one are killed by
`steps_run_in_the_figure_2_order`. The script is outside the repository; the test binaries run were `inputs`, `initial_inputs`,
`anchor`, `anchor_constraints`, `result`, `nameconstraints`, `costbound` and `robustness`. Two candidate mutants were no-ops
(a pattern that changed nothing) and are not counted.

| # | Mutation | Killed by (first named) |
|---|---|---|
| 0 | initial permitted ignored | `anchor_certificate_extensions_are_inputs_only_when_mapped` |
| 1 | initial excluded ignored | `anchor_name_constraints_enter_the_initial_subtrees` |
| 2 | permit_nothing dropped | `bases_of_every_type_and_the_empty_permitted_set` |
| 3 | max_path_length n+1 | `anchor_path_length_becomes_max_path_length` |
| 4 | work limit not applied | `name_constraint_work_is_bounded` |
| 5 | policy inputs ignored by state | `anchor_policies_intersect_the_user_initial_policy_set` |
| 6 | state key not from anchor | `anchor_certificate_constraints_are_not_applied_by_default` |
| 7 | anchor: enforce by default | `anchor_certificate_constraints_are_not_applied_by_default` |
| 8 | anchor: name constraints not applied | `anchor_certificate_extensions_are_inputs_only_when_mapped` |
| 9 | anchor: critical not checked | `enforce_refuses_an_anchor_with_an_unrecognised_critical_extension` |
| 10 | anchor: inhibitAnyPolicy ignored | `anchor_policy_booleans_are_set_by_presence` |
| 11 | anchor: explicit policy only at zero | `anchor_policy_booleans_are_set_by_presence` |
| 12 | anchor: mapping inhibit ignored | `anchor_policy_booleans_are_set_by_presence` |
| 13 | anchor: pathLen ignored | `anchor_path_length_becomes_max_path_length` |
| 14 | anchor: anyPolicy not special | `anchor_policies_intersect_the_user_initial_policy_set` |
| 15 | anchor: only without cert source | `anchor_certificate_extensions_are_inputs_only_when_mapped` |
| 16 | order: (h)-(j) before (g) | `steps_run_in_the_figure_2_order` |
| 17 | order: (g) before policy (d)-(f) | `name_constraint_work_is_bounded` |
| 18 | order: (b),(c) after policy | `steps_run_in_the_figure_2_order` |
| 19 | order: critical before key usage | `steps_run_in_the_figure_2_order` |
| 20 | order: purpose before critical | `steps_run_in_the_figure_2_order` |
| 21 | smtp: treated as plain otherName | `smtp_utf8_mailbox_is_constrained_like_email` |
| 22 | smtp: otherName constraint not refusing | `smtp_utf8_mailbox_is_constrained_like_email` |
| 23 | smtp: undecodable value passes | `smtp_utf8_mailbox_is_constrained_like_email` |
| 24 | smtp: host check ignored | `smtp_utf8_mailbox_is_constrained_like_email` |
| 25 | smtp: distance not refused | `smtp_utf8_mailbox_is_constrained_like_email` |
| 26 | cost: permitted pass not charged | `a_spent_budget_stays_spent` |
| 27 | cost: excluded pass not charged | `name_constraint_work_is_bounded` |
| 28 | cost: fold not charged | `folding_is_charged_by_the_product_of_the_two_sets` |
| 29 | cost: fold charged once not twice | `folding_is_charged_by_the_product_of_the_two_sets` |
| 30 | cost: dn rdns not charged | `a_long_subject_dn_is_charged_by_its_rdns` |
| 31 | cost: budget saturates instead of failing | `a_long_subject_dn_is_charged_by_its_rdns` |
| 32 | cost: default limit huge | `the_budget_is_an_input_with_a_default` |
| 33 | hostile: label length unbounded | `hostile_names_never_panic_or_match` |
| 34 | hostile: name length unbounded | `hostile_names_never_panic_or_match` |
| 35 | hostile: NUL allowed in labels | `dns_name_subtree_by_labels` |
| 36 | hostile: empty label allowed | `bad_bases_and_forms_that_are_not_processed` |
| 37 | anchor: policies not intersected with user | `anchor_policies_intersect_the_user_initial_policy_set` |

