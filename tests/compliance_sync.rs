//! The conformance matrix under `docs/compliance` is checked against the test suite.
//!
//! One TSV per specification (`rfc5280.tsv` with the documents that amend or accompany it, `rfc9525.tsv`,
//! `rfc6960.tsv`), seven columns: `id`, `level`, `role`, `statement`, `status`, `test`, `note`. The rules, each a test
//! below:
//!
//! - every row has a status of `ok`, `partial`, `open`, `na` or `deviation`, a level and a role from the stated
//!   vocabularies, a unique id and a short statement;
//! - an `ok` row names at least one test, and every test a row names exists as a live `#[test]` (named as in
//!   `ROADMAP.md`: `module::name` for `tests/<module>.rs`, `certpath-tlskit/<file>::name` for the adapter package,
//!   `certpath-fetch/<file>::name` for the fetch package, `certpath-cli/<file>::name` for the command line);
//! - an `open` row names an `#[ignore = "not implemented: ..."]` stub, which is also the first test of an open
//!   `ROADMAP.md` row;
//! - `partial`, `open`, `na` and `deviation` rows say why in the note, and a `deviation` names an owner decision
//!   that `ROADMAP.md` records;
//! - the counts in `docs/compliance/README.md` are the counts of the tables.
//!
//! The checker is itself tested on crafted bad tables, so that it cannot pass by checking nothing.

use std::collections::BTreeSet;
use std::path::Path;

const TABLES: [(&str, &str); 3] = [
    (
        "rfc5280.tsv",
        include_str!("../docs/compliance/rfc5280.tsv"),
    ),
    (
        "rfc9525.tsv",
        include_str!("../docs/compliance/rfc9525.tsv"),
    ),
    (
        "rfc6960.tsv",
        include_str!("../docs/compliance/rfc6960.tsv"),
    ),
];
const README: &str = include_str!("../docs/compliance/README.md");
const ROADMAP: &str = include_str!("../ROADMAP.md");

const COLUMNS: [&str; 7] = ["id", "level", "role", "statement", "status", "test", "note"];
const STATUSES: [&str; 5] = ["ok", "partial", "open", "na", "deviation"];
const LEVELS: [&str; 12] = [
    "MUST",
    "MUST NOT",
    "SHOULD",
    "SHOULD NOT",
    "REQUIRED",
    "RECOMMENDED",
    "NOT RECOMMENDED",
    "SHALL",
    "SHALL NOT",
    "STEP",
    "OPTIONAL",
    "MAY",
];
/// A statement is a short paraphrase, not a copy of a paragraph.
const MAX_STATEMENT: usize = 300;

struct Row {
    id: String,
    level: String,
    role: String,
    statement: String,
    status: String,
    tests: Vec<String>,
    note: String,
}

/// The rows of one table, or the problems with its shape.
fn parse(text: &str) -> (Vec<Row>, Vec<String>) {
    let mut rows = Vec::new();
    let mut problems = Vec::new();
    let mut lines = text.lines();
    match lines.next() {
        Some(h) if h.split('\t').eq(COLUMNS) => {}
        other => problems.push(format!("header is not the seven columns: {other:?}")),
    }
    for (n, line) in lines.enumerate() {
        let n = n + 2;
        if line.trim().is_empty() {
            problems.push(format!("line {n}: blank line"));
            continue;
        }
        let c: Vec<&str> = line.split('\t').collect();
        if c.len() != COLUMNS.len() {
            problems.push(format!("line {n}: {} columns, not 7", c.len()));
            continue;
        }
        rows.push(Row {
            id: c[0].to_owned(),
            level: c[1].to_owned(),
            role: c[2].to_owned(),
            statement: c[3].to_owned(),
            status: c[4].to_owned(),
            tests: c[5]
                .split(';')
                .filter(|t| !t.is_empty())
                .map(str::to_owned)
                .collect(),
            note: c[6].to_owned(),
        });
    }
    (rows, problems)
}

/// What the tests directory says about `module::name`: `Some(ignored)` when a `#[test] fn name` exists there.
fn test_state(test: &str) -> Option<bool> {
    let (module, name) = test.split_once("::")?;
    let path = ["certpath-tlskit", "certpath-fetch", "certpath-cli"]
        .iter()
        .find_map(|package| {
            module
                .strip_prefix(&format!("{package}/"))
                .map(|file| (package, file))
        })
        .map_or_else(
            || format!("{}/tests/{module}.rs", env!("CARGO_MANIFEST_DIR")),
            |(package, file)| {
                format!(
                    "{}/extras/{package}/tests/{file}.rs",
                    env!("CARGO_MANIFEST_DIR")
                )
            },
        );
    let source = std::fs::read_to_string(Path::new(&path)).ok()?;
    state_in_source(&source, name)
}

/// `Some(ignored)` when `source` has a `#[test] fn name`; split out so that a crafted source can check the reading.
fn state_in_source(source: &str, name: &str) -> Option<bool> {
    let mut attrs: Vec<&str> = Vec::new();
    for line in source.lines() {
        let t = line.trim();
        if t.starts_with("#[") {
            attrs.push(t);
        } else if let Some(rest) = t.strip_prefix("fn ") {
            let found = rest.split('(').next().is_some_and(|f| f == name);
            if found && attrs.contains(&"#[test]") {
                return Some(attrs.iter().any(|a| a.starts_with("#[ignore")));
            }
            attrs.clear();
        } else if !t.starts_with("///") && !t.starts_with("//") {
            attrs.clear();
        }
    }
    None
}

/// The first test of each open row of `ROADMAP.md`: an ignored stub must be one of them.
fn open_row_stubs() -> BTreeSet<String> {
    ROADMAP
        .lines()
        .filter(|l| l.starts_with("| [open]"))
        .filter_map(|l| {
            let test_cell = l.rsplit('|').nth(1)?;
            let first = test_cell.split(';').next()?.trim().trim_matches('`');
            Some(first.to_owned())
        })
        .collect()
}

fn decisions() -> BTreeSet<String> {
    ROADMAP
        .lines()
        .filter_map(|l| l.strip_prefix("- **D"))
        .filter_map(|rest| {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            (!digits.is_empty()).then(|| format!("D{digits}"))
        })
        .collect()
}

/// The rules about the shape of a table: columns, vocabularies, ids, notes and decisions.
fn check_shape(name: &str, text: &str, decided: &BTreeSet<String>) -> Vec<String> {
    let (rows, mut problems) = parse(text);
    let mut ids = BTreeSet::new();
    for r in &rows {
        let who = format!("{name} {}", r.id);
        if r.id.is_empty() || !ids.insert(r.id.clone()) {
            problems.push(format!("{who}: empty or repeated id"));
        }
        if !STATUSES.contains(&r.status.as_str()) {
            problems.push(format!("{who}: status {:?}", r.status));
        }
        if !LEVELS.contains(&r.level.as_str()) {
            problems.push(format!("{who}: level {:?}", r.level));
        }
        if r.role.trim().is_empty() {
            problems.push(format!("{who}: no role"));
        }
        if r.statement.trim().is_empty() || r.statement.len() > MAX_STATEMENT {
            problems.push(format!("{who}: statement is empty or not short"));
        }
        if r.status != "ok" && r.note.trim().is_empty() {
            problems.push(format!("{who}: {} row without a note", r.status));
        }
        if r.status == "deviation" {
            let named = decided.iter().any(|d| {
                r.note
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|w| w == d)
            });
            if !named {
                problems.push(format!("{who}: deviation names no recorded decision"));
            }
        }
    }
    problems
}

/// The rules about the tests a table names, which `state` looks up and `stubs` are the open roadmap rows' first tests.
fn check_tests(
    name: &str,
    text: &str,
    state: &dyn Fn(&str) -> Option<bool>,
    stubs: &BTreeSet<String>,
) -> Vec<String> {
    let (rows, _) = parse(text);
    let mut problems = Vec::new();
    for r in &rows {
        let who = format!("{name} {}", r.id);
        if matches!(r.status.as_str(), "ok" | "open") && r.tests.is_empty() {
            problems.push(format!("{who}: {} row names no test", r.status));
        }
        for t in &r.tests {
            match (state(t), r.status.as_str()) {
                (None, _) => problems.push(format!("{who}: test {t} does not exist")),
                (Some(true), "open") if !stubs.contains(t) => {
                    problems.push(format!(
                        "{who}: {t} is the first test of no open roadmap row"
                    ));
                }
                (Some(true), "open") => {}
                (Some(false), "open") => {
                    problems.push(format!("{who}: open row, but {t} is live"));
                }
                (Some(true), _) => {
                    problems.push(format!("{who}: {} row names the ignored {t}", r.status));
                }
                (Some(false), _) => {}
            }
        }
    }
    problems
}

fn check(
    name: &str,
    text: &str,
    state: &dyn Fn(&str) -> Option<bool>,
    stubs: &BTreeSet<String>,
    decided: &BTreeSet<String>,
) -> Vec<String> {
    let mut problems = check_shape(name, text, decided);
    problems.extend(check_tests(name, text, state, stubs));
    problems
}

fn real_test_problems() -> Vec<String> {
    let stubs = open_row_stubs();
    // Every backlog row is built (2026-12-05): no open row, hence no stub, remains. The set is still read so that a
    // future open row is checked the day it is added.
    TABLES
        .iter()
        .flat_map(|(name, text)| check_tests(name, text, &test_state, &stubs))
        .collect()
}

#[test]
fn every_row_has_a_status_and_the_tables_are_well_formed() {
    let decided = decisions();
    let problems: Vec<String> = TABLES
        .iter()
        .flat_map(|(name, text)| check_shape(name, text, &decided))
        .collect();
    assert!(problems.is_empty(), "{problems:#?}");
    assert!(decided.contains("D9"), "the decision list is read");
}

#[test]
fn every_named_test_exists_and_every_ok_row_names_a_live_one() {
    let problems = real_test_problems();
    assert!(problems.is_empty(), "{problems:#?}");
    // The tables are not empty: the checker looked at something.
    for (name, text) in TABLES {
        let (rows, _) = parse(text);
        assert!(rows.len() > 20, "{name} has {} rows", rows.len());
        assert!(rows.iter().any(|r| r.status == "ok" && !r.tests.is_empty()));
    }
}

fn counts(text: &str) -> [usize; 6] {
    let (rows, _) = parse(text);
    let by = |s: &str| rows.iter().filter(|r| r.status == s).count();
    [
        rows.len(),
        by("ok"),
        by("partial"),
        by("open"),
        by("na"),
        by("deviation"),
    ]
}

#[test]
fn the_readme_counts_are_the_counts_of_the_tables() {
    let mut seen = BTreeSet::new();
    for line in README.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let Some(name) = cells.get(1).and_then(|c| c.strip_suffix(".tsv")) else {
            continue;
        };
        let table = TABLES
            .iter()
            .find(|(f, _)| f.strip_suffix(".tsv") == Some(name))
            .unwrap_or_else(|| panic!("README names a table that does not exist: {name}"));
        let stated: Vec<usize> = cells[2..8]
            .iter()
            .map(|c| c.parse().unwrap_or(usize::MAX))
            .collect();
        assert_eq!(stated, counts(table.1).to_vec(), "{name}");
        seen.insert(name.to_owned());
    }
    assert_eq!(
        seen.len(),
        TABLES.len(),
        "a table has no counts row: {seen:?}"
    );
}

#[test]
fn the_checker_reports_what_it_should() {
    let state = |t: &str| match t {
        "m::live" => Some(false),
        "m::stub" => Some(true),
        _ => None,
    };
    let stubs: BTreeSet<String> = ["m::stub".to_owned()].into();
    let decided: BTreeSet<String> = ["D9".to_owned()].into();
    let header = COLUMNS.join("\t");
    let run = |row: &str| check("t", &format!("{header}\n{row}\n"), &state, &stubs, &decided);
    let good = [
        "a\tMUST\tvalidator\tx\tok\tm::live\t",
        "a\tMUST\tvalidator\tx\topen\tm::stub\tbacklog",
        "a\tMUST\tvalidator\tx\tna\t\tnot a validator duty",
        "a\tMUST\tvalidator\tx\tdeviation\tm::live\tD9 says so",
        "a\tMUST\tvalidator\tx\tpartial\tm::live\tin part",
    ];
    for g in good {
        assert!(run(g).is_empty(), "{g}: {:?}", run(g));
    }
    let bad = [
        "a\tMUST\tvalidator\tx\tok\t\t",
        "a\tMUST\tvalidator\tx\tok\tm::gone\t",
        "a\tMUST\tvalidator\tx\tok\tm::stub\t",
        "a\tMUST\tvalidator\tx\topen\tm::live\tbacklog",
        "a\tMUST\tvalidator\tx\topen\t\tbacklog",
        "a\tMUST\tvalidator\tx\tna\t\t",
        "a\tMUST\tvalidator\tx\tdeviation\tm::live\tno decision",
        "a\tMUST\tvalidator\tx\tdeviation\tm::live\tD99",
        "a\tMUST\tvalidator\tx\tdone\tm::live\t",
        "a\tSHOULDISH\tvalidator\tx\tok\tm::live\t",
        "a\tMUST\t\tx\tok\tm::live\t",
        "a\tMUST\tvalidator\t\tok\tm::live\t",
        "a\tMUST\tvalidator\tx\tok\tm::live",
    ];
    for b in bad {
        assert!(!run(b).is_empty(), "accepted: {b}");
    }
    // A stub that no open roadmap row names first is not a stub of this matrix.
    let none = BTreeSet::new();
    let t = format!("{header}\na\tMUST\tvalidator\tx\topen\tm::stub\tbacklog\n");
    assert_ne!(check("t", &t, &state, &none, &decided).len(), 0);
    // Repeated ids and a wrong header are reported.
    let t = format!("{header}\na\tMUST\tv\tx\tna\t\tn\na\tMUST\tv\tx\tna\t\tn\n");
    assert_ne!(check("t", &t, &state, &stubs, &decided).len(), 0);
    let wrong_header = "id\tlevel\n";
    assert_ne!(check("t", wrong_header, &state, &stubs, &decided).len(), 0);
}

#[test]
fn the_state_lookup_reads_the_attributes_of_the_named_function() {
    // A live test reads as `Some(false)` (not ignored); the lookup reading `Some(true)` for an ignored one is
    // covered by the crafted-source test of the checker.
    assert_eq!(
        test_state("compliance::the_profile_lint_is_an_opt_in_input_to_validate"),
        Some(false)
    );
    assert_eq!(
        test_state("certpath-fetch/http::a_get_carries_the_fields_of_rfc_9112_and_nothing_else"),
        Some(false)
    );
    assert_eq!(test_state("certpath-fetch/no_such_file::a"), None);
    assert_eq!(
        test_state("certpath-cli/cli::the_four_exit_codes_through_the_real_binary"),
        Some(false)
    );
    assert_eq!(test_state("certpath-cli/no_such_file::a"), None);
    assert_eq!(
        test_state("compliance::oids_at_the_appendix_b_limits_are_handled"),
        Some(false)
    );
    assert_eq!(test_state("compliance::no_such_test"), None);
    assert_eq!(test_state("no_such_file::a"), None);
    assert_eq!(
        test_state("certpath-tlskit/adapter::tlskit_adapter_maps_x509_algorithms"),
        Some(false)
    );
    // A helper that is not a test is not found.
    assert_eq!(test_state("compliance::validate_one"), None);
}

#[test]
fn the_state_lookup_sees_an_ignored_test_and_a_live_one() {
    // The marker is spelled out at run time so that no line of this file starts with the attribute (the roadmap
    // check reads every such line of tests/ as a stub).
    let src = "#[test]\n@IGN = \"not implemented: x\"]\nfn stub() {}\n\n#[test]\nfn live() {}\n\nfn helper() {}\n"
        .replace("@IGN", &["#[", "ignore"].concat());
    assert_eq!(state_in_source(&src, "stub"), Some(true));
    assert_eq!(state_in_source(&src, "live"), Some(false));
    assert_eq!(state_in_source(&src, "helper"), None);
    assert_eq!(state_in_source(&src, "absent"), None);
}
