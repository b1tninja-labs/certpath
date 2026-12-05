# Mutants run against the command line package

Written 2026-12-05. One mutant at a time, applied to a source file of `extras/certpath-cli`, run with `cargo test --lib --test cli --test golden` under a 120 second cap, then reverted. The runner is a scratch script outside the repository; the table is its record. Rules as in `AGENTS.md`: a test that cannot fail is not a test. The hostile sweeps (`tests/hostile.rs`, about 40 seconds) were not part of the cap; they are the evidence for the no-panic row, not for the logic below.

| # | Mutant | Result |
|---|---|---|
| 0 | issuer matching accepts every name | killed |
| 1 | UnsupportedExtension no longer cannot-decide | killed |
| 2 | cannot-decide ignores a hostname mismatch | killed |
| 3 | hostname mismatch exits 0 | killed |
| 4 | soft and hard swapped | killed |
| 5 | --revocation off still checks | killed |
| 6 | wildcards inverted | killed |
| 7 | OCSP records are dropped | killed |
| 8 | --explicit-policy ignored | killed |
| 9 | --allow-sha1 ignored | killed |
| 10 | the failing certificate reports no failure | killed |
| 11 | target-is-anchor check removed | killed |
| 12 | path length bound relaxed tenfold | survived |
| 13 | anyPolicy accepted as --policy | killed |
| 14 | policy first arcs unchecked | killed |
| 15 | private key scan disabled | killed |
| 16 | private key footer mention not refused | killed |
| 17 | file size cap relaxed | killed |
| 18 | per-file object cap relaxed | killed |
| 19 | strict PEM | killed |
| 20 | leap second accepted | killed |
| 21 | offset sign flipped | killed |
| 22 | day of month unchecked | killed |
| 23 | clip disabled | killed |
| 24 | --revocation hard parsed as soft | killed |
| 25 | --hostname with --ip allowed | killed |
| 26 | hostname command always 0 | killed |
| 27 | usage error exits 1 | killed |

## First run, and what it taught

Four mutants survived the first run and the test set grew until each died:

- 2, a cannot-decide verdict ignoring a hostname that does not verify: `cli::cannot_decide_yields_to_a_hostname_that_does_not_verify`.
- 6, the wildcard option inverted in `validate` (only the `hostname` command was tested): `cli::wildcards_are_on_by_default_and_no_wildcards_turns_them_off_in_validate`.
- 16, the private key footer check (`PRIVATE KEY-----` anywhere): `input::tests::a_footer_alone_refuses_the_file_and_text_between_blocks_is_ignored`.
- 19, strict instead of lenient PEM (text between blocks, as `openssl x509 -text` writes): the same test.
- 3 did not compile as first written (a mutant that could not be applied is not a result); it was rewritten to change the exit code of a hostname mismatch.

## What survives

Mutant 12 (the loop guard `chain.len() >= inputs.max_path_len` in the path builder relaxed tenfold) survives, and the
behaviour it guards is not observable through the command line: a path longer than `max_path_len` is refused by
`certpath::validate` itself (`Reason::PathTooLong`), and the builder cannot loop (a certificate already in the chain is not
taken twice and the pool holds at most 512). The guard bounds the work before that refusal. Testing it needs a chain of 33
certificates, which the repository's fixtures do not have. Left as it is.

Not mutated: the `fetch` module (its behaviour is certpath-fetch's, which has its own record in `mutations-fetch.md`), the
report formatting beyond the golden files (a golden file is a snapshot: a change shows as a diff, and is read before it is blessed).
