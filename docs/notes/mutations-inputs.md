# Mutants run against the inputs, order and name tests

Method as in `robustness.md`: one mutant at a time in `src/`, own `CARGO_TARGET_DIR`, 120 s cap per run, `cargo test
--no-fail-fast`, the source restored after each. A mutant is killed when a named test fails. The run of 2026-12-04; the
script is not kept.

PENDING
