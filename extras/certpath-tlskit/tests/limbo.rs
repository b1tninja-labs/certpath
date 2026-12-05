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
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/data/limbo_divergences.tsv"
    );
    let recorded: Vec<Vec<String>> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').map(str::to_owned).collect())
        .collect();
    let results = limbo::run_all(&corpus, &TlskitVerifier::default());
    let (mut wrong, mut seen) = (Vec::new(), 0);
    for (i, got) in &results {
        let case = &corpus.cases[*i];
        let answer = match got {
            limbo::Outcome::Accepted => "accepted".to_owned(),
            limbo::Outcome::Rejected(r) => format!("rejected:{r}"),
        };
        let row = recorded.iter().find(|r| r[0] == case.id);
        let diverges = got.is_accepted() != case.expect_ok;
        match (row, diverges) {
            (None, false) => {}
            (Some(r), true) if r[3] == answer => seen += 1,
            (Some(r), false) if r[3] == "-" => {}
            _ => wrong.push(format!(
                "{}: expected ok={} got {answer}",
                case.id, case.expect_ok
            )),
        }
    }
    assert!(
        wrong.is_empty(),
        "{} limbo cases differ from the record:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(seen, recorded.iter().filter(|r| r[3] != "-").count());
}
