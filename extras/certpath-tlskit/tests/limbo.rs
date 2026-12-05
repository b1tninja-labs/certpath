//! x509-limbo with real signatures: the extract of `tests/data/limbo_cases.tsv` (see `docs/notes/conformance.md`) run
//! through `certpath::validate` with the tlskit adapter (strict: no SHA-1). The divergences from limbo's
//! expectations are the `real` column of `tests/data/limbo_divergences.tsv`, and the recorded set is exact.

#[path = "../../../tests/support/limbo.rs"]
mod limbo;

use certpath_tlskit::TlskitVerifier;

#[test]
fn limbo_cases_with_real_signatures() {
    let corpus = limbo::load(&limbo::data_dir());
    if !limbo::external() {
        assert_eq!(corpus.cases.len(), 677);
    }
    let results = limbo::run_all(&corpus, &TlskitVerifier::default());
    match limbo::check_record(&corpus, &results, 3) {
        Ok(n) => eprintln!("{n} recorded divergences, all seen"),
        Err(wrong) => panic!(
            "{} limbo cases differ from the record:\n{}",
            wrong.len(),
            wrong.join("\n")
        ),
    }
}

/// The testcases that check a host name (`tests/data/limbo_hostname_cases.tsv`) with real signatures: the same
/// record, the `real` column.
#[test]
fn limbo_hostname_cases_with_real_signatures() {
    let corpus = limbo::load_hostname(&limbo::data_dir());
    if !limbo::external() {
        assert_eq!(corpus.cases.len(), 25);
    }
    let results = limbo::run_all(&corpus, &TlskitVerifier::default());
    match limbo::check_record(&corpus, &results, 3) {
        Ok(n) => eprintln!("{n} recorded divergences, all seen"),
        Err(wrong) => panic!(
            "{} limbo hostname cases differ from the record:\n{}",
            wrong.len(),
            wrong.join("\n")
        ),
    }
}
