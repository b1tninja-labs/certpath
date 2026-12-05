//! The x509-limbo harness: the testcases of `tests/data/limbo_cases.tsv` (certificates in `limbo_certs.tsv`), run
//! through `certpath::validate`. Shared by the core crate (accept-everything verifier) and by `extras/certpath-tlskit`
//! (real signatures).
//!
//! limbo hands a validator an unordered pool (trusted certificates, untrusted intermediates, a peer certificate), not
//! a path, and `certpath` builds no paths. This harness therefore does the path building a caller would do: from the
//! peer, follow issuer name to subject name (`certpath::names::dn_matches`) through the pool to a trusted
//! certificate, try each chain it finds (bounded) and call the case accepted when any chain validates. It is test
//! code and not part of the library.
//!
//! The TSV files are extracts of `limbo.json` (C2SP/x509-limbo, Apache-2.0), see `docs/notes/conformance.md` for the
//! pinned commit and the conversion. `CERTPATH_LIMBO_DIR` names a directory holding a larger extract of the same
//! shape (the whole corpus is 24 MB of base64, which is not committed).
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use certpath::{AssumeNotRevoked, CertView, Inputs, SignatureVerifier, TrustAnchor, validate};

/// 2026-12-04T00:00:00Z: the validation time of the testcases that carry none (limbo's own harnesses use the clock;
/// this crate reads none, so the date of the run stands in).
pub const NOW: i64 = 1_796_342_400;

pub struct Case {
    pub id: String,
    /// `SERVER` or `CLIENT`.
    pub kind: String,
    pub expect_ok: bool,
    pub time: Option<i64>,
    /// `DNS:name` or `IP:addr` (the expected peer name, checked with `certpath::hostname`); `-` when absent.
    pub peer_name: String,
    pub features: Vec<String>,
    pub ekus: Vec<Vec<u64>>,
    pub max_depth: Option<usize>,
    pub trusted: Vec<String>,
    pub untrusted: Vec<String>,
    pub peer: String,
}

pub struct Corpus {
    pub certs: HashMap<String, Vec<u8>>,
    pub cases: Vec<Case>,
}

/// What the harness found: accepted, or the first error of the first chain tried (`Step/Reason@index`), or `NoPath`
/// when no chain from the peer to a trusted certificate could be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    Rejected(String),
}

impl Outcome {
    pub fn is_accepted(&self) -> bool {
        *self == Outcome::Accepted
    }
}

/// The directory of the extract: `CERTPATH_LIMBO_DIR`, else `tests/data` of this crate, or of the core crate when
/// run from `extras/certpath-tlskit`.
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("CERTPATH_LIMBO_DIR") {
        return PathBuf::from(d);
    }
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    if here.join("limbo_cases.tsv").exists() {
        here
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/data")
    }
}

/// `true` when `CERTPATH_LIMBO_DIR` is set: the run is over an extract the repository does not hold.
pub fn external() -> bool {
    std::env::var_os("CERTPATH_LIMBO_DIR").is_some()
}

fn b64(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => panic!("base64: {c}"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(acc >> bits).unwrap());
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn list(field: &str) -> Vec<String> {
    if field == "-" {
        Vec::new()
    } else {
        field.split(',').map(str::to_owned).collect()
    }
}

/// The path validation testcases (`limbo_cases.tsv`).
pub fn load(dir: &Path) -> Corpus {
    load_file(dir, "limbo_cases.tsv")
}

/// The testcases that check a host name (`limbo_hostname_cases.tsv`), over the same certificate table.
pub fn load_hostname(dir: &Path) -> Corpus {
    load_file(dir, "limbo_hostname_cases.tsv")
}

fn load_file(dir: &Path, case_file: &str) -> Corpus {
    let read = |name: &str| {
        let p = dir.join(name);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    };
    let certs = read("limbo_certs.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (id, body) = l.split_once('\t').unwrap();
            (id.to_owned(), b64(body))
        })
        .collect();
    let cases = read(case_file)
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            assert_eq!(f.len(), 12, "{l}");
            Case {
                id: f[0].to_owned(),
                kind: f[1].to_owned(),
                expect_ok: f[2] == "S",
                time: (f[3] != "-").then(|| {
                    // A fractional validation time is cut to the second: certificate times are whole seconds.
                    f[3].trim_end_matches(".5").parse().unwrap()
                }),
                peer_name: f[4].to_owned(),
                features: list(f[5]),
                ekus: list(f[6])
                    .iter()
                    .map(|o| o.split('.').map(|a| a.parse().unwrap()).collect())
                    .collect(),
                max_depth: (f[8] != "-").then(|| f[8].parse().unwrap()),
                trusted: list(f[9]),
                untrusted: list(f[10]),
                peer: f[11].to_owned(),
            }
        })
        .collect();
    Corpus { certs, cases }
}

/// Chains tried per case, and graph nodes visited per case: the harness is bounded like a caller's builder would be.
const MAX_CHAINS: usize = 64;
const MAX_NODES: usize = 20_000;

struct Pool<'a> {
    certs: Vec<(&'a [u8], CertView<'a>)>,
}

fn pool<'a>(corpus: &'a Corpus, ids: &[String]) -> Pool<'a> {
    let policy = x509kit::Policy::STRICT;
    let mut certs: Vec<(&[u8], CertView<'_>)> = Vec::new();
    for id in ids {
        let der = corpus.certs[id].as_slice();
        // An unreadable pool member is unusable; it is the peer that decides a malformed case.
        if let Ok(v) = CertView::read(der, &policy) {
            if !certs.iter().any(|(d, _)| *d == der) {
                certs.push((der, v));
            }
        }
    }
    Pool { certs }
}

fn issued_by(cert: &CertView<'_>, candidate: &CertView<'_>) -> bool {
    certpath::names::dn_matches(cert.issuer(), candidate.subject()).unwrap_or(false)
}

fn describe(e: &certpath::Error) -> String {
    format!("{:?}/{:?}@{}", e.step, e.reason, e.index)
}

/// Build the chains from `peer` to a trusted certificate: `(anchor index, intermediates leaf-side first)`.
fn chains(
    peer: &CertView<'_>,
    peer_der: &[u8],
    trusted: &Pool<'_>,
    inter: &Pool<'_>,
    max_len: usize,
    max_logical: Option<usize>,
) -> Vec<(usize, Vec<usize>)> {
    // limbo's `max_chain_depth` bounds the logical intermediates: a self-issued certificate does not count.
    let logical = |chain: &[usize]| {
        chain
            .iter()
            .filter(|&&i| {
                let c = &inter.certs[i].1;
                !certpath::names::self_issued(c.subject(), c.issuer()).unwrap_or(false)
            })
            .count()
    };
    let mut found = Vec::new();
    let mut nodes = 0;
    let mut stack: Vec<(Vec<usize>, usize)> = vec![(Vec::new(), 0)];
    // Depth first, anchors before intermediates at each step, in pool order.
    while let Some((chain, _)) = stack.pop() {
        if found.len() >= MAX_CHAINS {
            break;
        }
        let cur = chain.last().map_or(peer, |&i| &inter.certs[i].1);
        for (ai, (der, a)) in trusted.certs.iter().enumerate() {
            if *der != peer_der && issued_by(cur, a) {
                found.push((ai, chain.clone()));
            }
        }
        if chain.len() + 1 >= max_len {
            continue;
        }
        // Push in reverse so that the first pool member is explored first.
        for (ii, (der, c)) in inter.certs.iter().enumerate().rev() {
            nodes += 1;
            if nodes > MAX_NODES {
                return found;
            }
            if *der == peer_der || chain.contains(&ii) || !issued_by(cur, c) {
                continue;
            }
            let mut next = chain.clone();
            next.push(ii);
            if max_logical.is_some_and(|m| logical(&next) > m) {
                continue;
            }
            stack.push((next, 0));
        }
    }
    found
}

/// The expected peer name against the peer's `subjectAltName` with `certpath::hostname::verify` (RFC 9525 section 6),
/// wildcards allowed (a Web PKI server name check, which is what limbo's `expected_peer_name` is). The text of an IP
/// address is turned into octets here: that is the caller's job (RFC 9525 2 paragraph 3). A testcase with no peer name
/// is not checked.
pub fn name_check(peer: &CertView<'_>, expected: &str) -> Result<(), certpath::hostname::Error> {
    use certpath::hostname::{Options, Reference, verify};
    let Some((kind, value)) = expected.split_once(':') else {
        return Ok(());
    };
    let options = Options { wildcards: true };
    match kind {
        "DNS" => verify(peer, &[Reference::Dns(value)], options).map(|_| ()),
        "IP" => {
            let octets: Vec<u8> = match value.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(a)) => a.octets().to_vec(),
                Ok(std::net::IpAddr::V6(a)) => a.octets().to_vec(),
                Err(_) => return Err(certpath::hostname::Error::InvalidReference(0)),
            };
            verify(peer, &[Reference::Ip(&octets)], options).map(|_| ())
        }
        other => panic!("peer name kind {other} is not claimed by the harness"),
    }
}

fn name_failure(e: certpath::hostname::Error) -> String {
    format!("Hostname/{e:?}")
}

pub fn run(corpus: &Corpus, case: &Case, verifier: &dyn SignatureVerifier) -> Outcome {
    let policy = x509kit::Policy::STRICT;
    let peer_der = corpus.certs[&case.peer].as_slice();
    let Ok(peer) = CertView::read(peer_der, &policy) else {
        return Outcome::Rejected("Reading/Unreadable@leaf".to_owned());
    };
    let trusted = pool(corpus, &case.trusted);
    let inter = pool(corpus, &case.untrusted);
    let mut inputs = Inputs::new(case.time.unwrap_or(NOW));
    if let Some(eku) = case.ekus.first() {
        inputs.purpose.extended_key_usage = Some(eku);
    }
    let found = chains(
        &peer,
        peer_der,
        &trusted,
        &inter,
        inputs.max_path_len,
        case.max_depth,
    );
    let mut first = None;
    for (ai, via) in &found {
        let anchor = TrustAnchor::from_certificate(&trusted.certs[*ai].1);
        let mut path: Vec<&[u8]> = via.iter().rev().map(|&i| inter.certs[i].0).collect();
        path.push(peer_der);
        match validate(&path, &anchor, &inputs, verifier, &AssumeNotRevoked) {
            Ok(_) => match name_check(&peer, &case.peer_name) {
                Ok(()) => return Outcome::Accepted,
                Err(e) => {
                    first.get_or_insert_with(|| name_failure(e));
                }
            },
            Err(e) => {
                first.get_or_insert_with(|| describe(&e));
            }
        }
    }
    Outcome::Rejected(first.unwrap_or_else(|| "NoPath".to_owned()))
}

/// Run every case. The tally keys are `expected/got` pairs.
pub fn run_all(corpus: &Corpus, verifier: &dyn SignatureVerifier) -> Vec<(usize, Outcome)> {
    corpus
        .cases
        .iter()
        .enumerate()
        .map(|(i, c)| (i, run(corpus, c, verifier)))
        .collect()
}

/// The answer of one run as it is written in `limbo_divergences.tsv`.
pub fn answer(o: &Outcome) -> String {
    match o {
        Outcome::Accepted => "accepted".to_owned(),
        Outcome::Rejected(r) => format!("rejected:{r}"),
    }
}

/// The rows of `tests/data/limbo_divergences.tsv`: id, expected, core answer, real answer, class.
pub fn recorded() -> Vec<[String; 5]> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/limbo_divergences.tsv");
    let path = if here.exists() {
        here
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/data/limbo_divergences.tsv")
    };
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<String> = l.split('\t').map(str::to_owned).collect();
            f.try_into().unwrap()
        })
        .collect()
}

/// Compare a run with the record, column `col` (2 for the accept-all run of the core crate, 3 for the real
/// signatures): a case that diverges needs its row with that answer and its expectation, a case that agrees needs
/// no row or `-`, and every row of that column that belongs to a case of `corpus` must have been seen. Returns the
/// number of divergences found, or the list of mismatches.
pub fn check_record(
    corpus: &Corpus,
    results: &[(usize, Outcome)],
    col: usize,
) -> Result<usize, Vec<String>> {
    let recorded = recorded();
    let (mut wrong, mut seen) = (Vec::new(), 0);
    for (i, got) in results {
        let case = &corpus.cases[*i];
        let got_answer = answer(got);
        let row = recorded.iter().find(|r| r[0] == case.id);
        let diverges = got.is_accepted() != case.expect_ok;
        let expected = if case.expect_ok { "S" } else { "F" };
        match (row, diverges) {
            (Some(r), true) if r[col] == got_answer && r[1] == expected => seen += 1,
            (None, false) => {}
            (Some(r), false) if r[col] == "-" => {}
            _ => wrong.push(format!(
                "{}: expected ok={} got {got_answer}",
                case.id, case.expect_ok
            )),
        }
    }
    let ids: std::collections::HashSet<&str> = corpus.cases.iter().map(|c| c.id.as_str()).collect();
    let rows = recorded
        .iter()
        .filter(|r| r[col] != "-" && ids.contains(r[0].as_str()))
        .count();
    if seen != rows {
        wrong.push(format!("{seen} divergences seen, {rows} recorded"));
    }
    if wrong.is_empty() {
        Ok(seen)
    } else {
        Err(wrong)
    }
}

/// Cases where the answer differs from the expectation, as `id<TAB>expected<TAB>got`.
pub fn divergences(corpus: &Corpus, results: &[(usize, Outcome)]) -> Vec<String> {
    results
        .iter()
        .filter(|(i, o)| o.is_accepted() != corpus.cases[*i].expect_ok)
        .map(|(i, o)| {
            let c = &corpus.cases[*i];
            let got = match o {
                Outcome::Accepted => "accepted".to_owned(),
                Outcome::Rejected(r) => format!("rejected:{r}"),
            };
            format!("{}\t{}\t{got}", c.id, if c.expect_ok { "S" } else { "F" })
        })
        .collect()
}
