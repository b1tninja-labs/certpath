//! Hostile input: truncated and corrupted certificates in a path fail closed.
#![allow(clippy::too_many_lines)]
mod common;
#[path = "support/pathkit.rs"]
mod pathkit;
#[path = "support/polcerts.rs"]
mod polcerts;

use std::panic::{AssertUnwindSafe, catch_unwind};

use certpath::policy::{PolicyInputs, PolicyLimits, PolicyState};
use certpath::{AssumeNotRevoked, CertView, Inputs, Reason, Step, validate};
use common::{
    Builder, CN, ORG, T2027, UTF8, anchor_of, attr, fixture, name, seq, set, table_for, tlv,
};
use pathkit::nc_value;

/// Every single-octet corruption (four different XOR masks), every truncation and one trailing octet of each
/// certificate of a built path: the result is a typed error, never a panic and never an acceptance. The verifier
/// is a table of the original signatures, so an acceptance could only come from a corruption the checks missed.
fn sweep(root_name: &str, names: &[&str]) -> usize {
    let root = fixture(root_name);
    let certs: Vec<Vec<u8>> = names.iter().map(|n| fixture(n)).collect();
    let anchor = anchor_of(&root);
    let originals: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let table = table_for(&root, &originals);
    let inputs = Inputs::new(T2027);
    let go = |path: &[&[u8]]| {
        catch_unwind(AssertUnwindSafe(|| {
            validate(path, &anchor, &inputs, &table, &AssumeNotRevoked).is_ok()
        }))
    };
    assert!(
        go(&originals).is_ok_and(|v| v),
        "the unmodified path validates"
    );
    let mut cases = 0;
    for which in 0..certs.len() {
        let original = &certs[which];
        let mut run = |mutated: &[u8], what: &str| {
            let mut path = originals.clone();
            path[which] = mutated;
            cases += 1;
            let result = go(&path);
            assert!(
                result.is_ok(),
                "{root_name}: certificate {which} panicked after {what}"
            );
            assert!(
                result.is_ok_and(|accepted| !accepted),
                "{root_name}: certificate {which} accepted after {what}"
            );
        };
        for p in 0..original.len() {
            for mask in [0x01u8, 0x80, 0xff, 0x55] {
                let mut m = original.clone();
                m[p] ^= mask;
                run(&m, &format!("xor {mask:#04x} at {p}"));
            }
        }
        for len in 0..original.len() {
            run(&original[..len], &format!("truncation to {len}"));
        }
        let mut longer = original.clone();
        longer.push(0);
        run(&longer, "a trailing octet");
    }
    cases
}

#[test]
fn built_path_mutations_fail_closed() {
    let ec = sweep("root", &["int-ca", "leaf"]);
    let rsa = sweep("rroot", &["rleaf"]);
    // About 1 100 octets of EC certificates and 840 of RSA, four masks each, plus the truncations.
    assert!(ec > 4000 && rsa > 3000, "{ec} {rsa}");
}

/// The sweep of [`sweep`] over any path: `certs` ordered from the certificate issued by the anchor to the target,
/// every single-octet corruption (four masks), every truncation and one trailing octet of each, at `time`. The verifier
/// is a table of the original signatures, so an acceptance could only come from a corruption the checks missed.
/// Returns the number of cases run.
fn sweep_path(label: &str, anchor_der: &[u8], certs: &[Vec<u8>], time: i64) -> usize {
    let anchor = anchor_of(anchor_der);
    let originals: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let table = table_for(anchor_der, &originals);
    let inputs = Inputs::new(time);
    let go = |path: &[&[u8]]| {
        catch_unwind(AssertUnwindSafe(|| {
            validate(path, &anchor, &inputs, &table, &AssumeNotRevoked).map(|_| ())
        }))
    };
    assert!(
        go(&originals).is_ok_and(|r| r.is_ok()),
        "{label}: the unmodified path validates"
    );
    let mut cases = 0;
    for which in 0..certs.len() {
        let original = &certs[which];
        let mut run = |mutated: &[u8], what: &str| {
            let mut path = originals.clone();
            path[which] = mutated;
            cases += 1;
            // No panic, and a typed result: an `Err` naming a step and a position inside the path, never an `Ok`.
            match go(&path) {
                Err(payload) => {
                    drop(payload);
                    panic!("{label}: certificate {which} panicked after {what}")
                }
                Ok(Ok(())) => panic!("{label}: certificate {which} accepted after {what}"),
                Ok(Err(e)) => assert!(e.index < path.len(), "{label}: {e} after {what}"),
            }
        };
        for p in 0..original.len() {
            for mask in [0x01u8, 0x80, 0xff, 0x55] {
                let mut m = original.clone();
                m[p] ^= mask;
                run(&m, &format!("xor {mask:#04x} at {p}"));
            }
        }
        for len in 0..original.len() {
            run(&original[..len], &format!("truncation to {len}"));
        }
        let mut longer = original.clone();
        longer.push(0);
        run(&longer, "a trailing octet");
    }
    cases
}

fn appendix_c(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/data/rfc5280/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A three-certificate path under `Anchor` whose first CA carries name constraints and policy mappings, whose second
/// carries a policy constraint and whose target names a host and a policy: the constraint and policy code is reached
/// by the unmodified path and by every corruption that survives parsing.
fn constrained_path() -> (Vec<u8>, Vec<Vec<u8>>) {
    use common::{ID_NAME_CONSTRAINTS, ext, seq, tlv};
    let dns = |s: &str| tlv(0x82, s.as_bytes());
    let subtree = |s: &str| seq(&[&dns(s)]);
    let nc_value = seq(&[
        &tlv(0xa0, &subtree("example.com")),
        &tlv(0xa1, &subtree("bad.example.com")),
    ]);
    let san = ext(&[2, 5, 29, 17], false, &seq(&[&dns("host.example.com")]));
    let exts: [Vec<Vec<u8>>; 3] = [
        vec![
            ext(ID_NAME_CONSTRAINTS, true, &nc_value),
            polcerts::cpol(&["p1"]),
            polcerts::pmap(&[("p1", "p2")]),
        ],
        vec![polcerts::cpol(&["p2"]), polcerts::pcons(Some(0), None)],
        vec![san, polcerts::cpol(&["p2"])],
    ];
    let certs = exts
        .into_iter()
        .enumerate()
        .map(|(i, e)| polcerts::path_cert(i, 3, e))
        .collect();
    (polcerts::path_anchor(), certs)
}

/// 2005-01-01T00:00:00Z, inside the validity of the Appendix C certificates.
const T2005: i64 = 1_104_537_600;

#[test]
fn mutation_sweep_fails_closed() {
    // RFC 5280 appendix C: the end entity under the self-signed CA, and the longer path in which the self-signed
    // certificate is also a member (RSA with SHA-1 certificates, 578 and 629 octets).
    let (c1, c2) = (appendix_c("c1"), appendix_c("c2"));
    let minimal = sweep_path("appendix C", &c1, std::slice::from_ref(&c2), T2005);
    let longer = sweep_path("appendix C, both", &c1, &[c1.clone(), c2], T2005);
    assert_eq!((minimal, longer), (5 * 629 + 1, 5 * 629 + 1 + 5 * 578 + 1));
    // A built path with name constraints, policy mappings and a policy constraint.
    let (anchor, certs) = constrained_path();
    let built = sweep_path("constrained path", &anchor, &certs, T2027);
    assert_eq!(built, 4523);
    // The same path with an accept-everything verifier so that the signature step cannot end every case: no panic,
    // a typed result, and a name outside the permitted subtree and a failed policy outcome are among the ends of some corruptions
    // (the sweep reaches the code it is meant to cover). A corruption of an octet no step reads (a serial number) is
    // accepted here and is not an error; with the table above every one of them is refused.
    let anchor_cert = anchor_of(&anchor);
    let originals: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let inputs = Inputs::new(T2027);
    let mut steps = std::collections::BTreeSet::new();
    for which in 0..certs.len() {
        for p in 0..certs[which].len() {
            for mask in [0x01u8, 0x80, 0xff, 0x55] {
                let mut m = certs[which].clone();
                m[p] ^= mask;
                let mut path = originals.clone();
                path[which] = &m;
                let r = catch_unwind(AssertUnwindSafe(|| {
                    validate(
                        &path,
                        &anchor_cert,
                        &inputs,
                        &common::AcceptAll,
                        &AssumeNotRevoked,
                    )
                    .map(|_| ())
                }));
                if let Ok(Err(e)) = r {
                    steps.insert(format!("{:?}/{:?}", e.step, e.reason));
                } else {
                    assert!(
                        r.is_ok(),
                        "certificate {which} panicked after xor {mask:#04x} at {p}"
                    );
                }
            }
        }
    }
    for reached in [
        "NameConstraints/NameNotPermitted",
        "Policy/PolicyRequired",
        "Reading/Unreadable",
        "Validity/Expired",
    ] {
        assert!(
            steps.contains(reached),
            "no corruption ended at {reached}: {steps:?}"
        );
    }
}

/// `k` policies per certificate, mapped to each other in every pair: the shape of RFC 9618 3.2 for `k = 2`.
fn cartesian(n: usize, k: usize) -> Vec<Vec<u8>> {
    let names: Vec<String> = (1..=k).map(|i| format!("p{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let pairs: Vec<(&str, &str)> = refs
        .iter()
        .flat_map(|a| refs.iter().map(move |b| (*a, *b)))
        .collect();
    let mid = polcerts::bare_big(&[polcerts::cpol_big(&refs), polcerts::pmap_big(&pairs)]);
    let last = polcerts::bare_big(&[polcerts::cpol_big(&refs)]);
    (0..n)
        .map(|i| if i + 1 < n { mid.clone() } else { last.clone() })
        .collect()
}

fn run_state(
    certs: &[Vec<u8>],
    limits: PolicyLimits,
) -> Result<certpath::policy::GraphStats, certpath::policy::PolicyFailure> {
    let mut inputs = PolicyInputs::new();
    inputs.limits = limits;
    let mut st = PolicyState::new(certs.len(), &inputs, x509kit::Policy::STRICT)?;
    for der in certs {
        let view = CertView::read(der, &x509kit::Policy::STRICT).unwrap();
        st.process(&view, false)?;
    }
    let stats = st.stats();
    st.finish()?;
    Ok(stats)
}

#[test]
fn policy_graph_size_is_polynomial() {
    // RFC 9618 3.2: two policies mapped in every pair over 32 certificates. The tree has 2^32 leaves; the graph has two
    // nodes per depth, and the counted work stays a small multiple of the input.
    let certs = cartesian(32, 2);
    let stats = run_state(&certs, PolicyLimits::DEFAULT).unwrap();
    assert!(stats.nodes <= 3 * 32, "{stats:?}");
    assert!(stats.edges <= 4 * 32 + 2, "{stats:?}");
    assert!(stats.work <= 40 * 32, "{stats:?}");
    // Wider: k policies and k * k mappings per certificate. Nodes grow with n * k, edges and work with n * k * k.
    for k in [5usize, 10, 20, 40] {
        let n = 12;
        let stats = run_state(&cartesian(n, k), PolicyLimits::DEFAULT).unwrap();
        assert!(stats.nodes <= n * (k + 1), "k {k}: {stats:?}");
        assert!(stats.edges <= n * (k * k + k), "k {k}: {stats:?}");
        assert!(
            stats.work <= 8 * (n * (k * k + k)) as u64,
            "k {k}: {stats:?}"
        );
    }
    // A hostile width exceeds the limits and fails closed instead of building the graph: 200 policies, 40 000 pairs
    // and as many edges per depth, over 30 certificates.
    let f = run_state(&cartesian(30, 200), PolicyLimits::DEFAULT).unwrap_err();
    assert_eq!(
        (f.step, f.reason),
        (Step::Policy, Reason::PolicyGraphTooLarge)
    );
    // Each limit alone is enforced.
    let certs = cartesian(8, 10);
    for limits in [
        PolicyLimits {
            max_nodes: 20,
            ..PolicyLimits::DEFAULT
        },
        PolicyLimits {
            max_edges: 100,
            ..PolicyLimits::DEFAULT
        },
        PolicyLimits {
            max_work: 500,
            ..PolicyLimits::DEFAULT
        },
    ] {
        let f = run_state(&certs, limits).unwrap_err();
        assert_eq!(
            (f.step, f.reason),
            (Step::Policy, Reason::PolicyGraphTooLarge)
        );
    }
    assert!(run_state(&certs, PolicyLimits::DEFAULT).is_ok());
}

#[test]
fn policy_paths_never_panic_and_stay_bounded() {
    // Every single-octet corruption (four masks) and truncation of each certificate of a path that carries policies,
    // mappings, constraints and inhibitAnyPolicy, run through `validate` with an accept-everything verifier so that
    // the policy code is reached: a typed result, never a panic. (With real signatures every corruption would stop at
    // the signature step and the policy code would not be exercised.)
    let anchor_der = polcerts::path_anchor();
    let anchor = anchor_of(&anchor_der);
    let exts: [Vec<Vec<u8>>; 3] = [
        vec![
            polcerts::cpol_infos(
                &[
                    polcerts::pinfo("p1", &[polcerts::cps("http://example.test/")]),
                    polcerts::pinfo("p2", &[]),
                ],
                false,
            ),
            polcerts::pmap(&[("p1", "p3"), ("p2", "p3")]),
            polcerts::pcons(Some(2), Some(1)),
            polcerts::inhany(3),
        ],
        vec![polcerts::cpol(&["any"]), polcerts::pmap(&[("p3", "p4")])],
        vec![polcerts::cpol(&["p3", "p4"])],
    ];
    let certs: Vec<Vec<u8>> = exts
        .iter()
        .enumerate()
        .map(|(i, e)| polcerts::path_cert(i, 3, e.clone()))
        .collect();
    let originals: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let mut inputs = Inputs::new(T2027);
    inputs.policy.collect_qualifiers = true;
    let go = |path: &[&[u8]]| {
        catch_unwind(AssertUnwindSafe(|| {
            validate(
                path,
                &anchor,
                &inputs,
                &common::AcceptAll,
                &AssumeNotRevoked,
            )
            .is_ok()
        }))
    };
    assert!(
        go(&originals).is_ok_and(|v| v),
        "the unmodified path validates"
    );
    let mut cases = 0;
    for which in 0..certs.len() {
        let original = &certs[which];
        let mut check = |bytes: Vec<u8>| {
            let mut path = originals.clone();
            path[which] = &bytes;
            assert!(
                go(&path).is_ok(),
                "panic: cert {which}, {} octets",
                bytes.len()
            );
            cases += 1;
        };
        for at in 0..original.len() {
            for mask in [0x01u8, 0x80, 0xff, 0x55] {
                let mut bytes = original.clone();
                bytes[at] ^= mask;
                check(bytes);
            }
        }
        for cut in 0..original.len() {
            check(original[..cut].to_vec());
        }
    }
    assert!(cases > 4000, "{cases}");
}

/// Thousands of subjectAltName entries against hundreds of subtrees are bounded by a counted budget: a path that
/// needs more than the caller allows is refused with `NameConstraintLimit` instead of being worked through, and one
/// within the budget is processed. The accounting itself is in `tests/costbound.rs`.
#[test]
fn name_constraint_work_is_bounded() {
    use certpath::name_constraints::MAX_SUBTREES;
    // 511 permitted subtrees that name nothing in the leaf, then the one that does: every name scans the whole set.
    let mut permitted: Vec<String> = (0..MAX_SUBTREES - 1)
        .map(|i| format!("s{i}.test"))
        .collect();
    permitted.push("example.com".to_owned());
    let permitted_refs: Vec<&str> = permitted.iter().map(String::as_str).collect();
    let names: Vec<Vec<u8>> = (0..3000)
        .map(|i| pathkit::dns(&format!("h{i}.example.com")))
        .collect();
    let c = pathkit::chain(&[], &[pathkit::nc_dns(&permitted_refs, &[])], &names);
    let cost = 3000 * (MAX_SUBTREES as u64 + 1);
    let mut inputs = Inputs::new(T2027);
    inputs.name_work_limit = cost / 2;
    assert_eq!(
        pathkit::check(&c, &inputs),
        Err((Step::NameConstraints, 1, Reason::NameConstraintLimit))
    );
    inputs.name_work_limit = 2 * cost;
    assert_eq!(pathkit::check(&c, &inputs), Ok(()));
    // The same path with the same names but a constraint that excludes instead is bounded the same way.
    let elsewhere: Vec<String> = (0..MAX_SUBTREES).map(|i| format!("s{i}.test")).collect();
    let elsewhere_refs: Vec<&str> = elsewhere.iter().map(String::as_str).collect();
    let c = pathkit::chain(&[], &[pathkit::nc_dns(&[], &elsewhere_refs)], &names);
    inputs.name_work_limit = cost / 2;
    assert_eq!(
        pathkit::check(&c, &inputs),
        Err((Step::NameConstraints, 1, Reason::NameConstraintLimit))
    );
    inputs.name_work_limit = 2 * cost;
    assert_eq!(
        pathkit::check(&c, &inputs),
        Ok(()),
        "excluded is a pass over the set too"
    );
    // The default budget admits this path (1.5 million units) and a hostile one is not far above it.
    assert_eq!(pathkit::check(&c, &Inputs::new(T2027)), Ok(()));
    // The state itself is bounded: one more subtree than the cap is refused when the constraint is read.
    let too_many: Vec<String> = (0..=MAX_SUBTREES).map(|i| format!("s{i}.test")).collect();
    let too_many_refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
    let c = pathkit::chain(&[], &[pathkit::nc_dns(&too_many_refs, &[])], &names[..1]);
    assert_eq!(
        pathkit::check(&c, &Inputs::new(T2027)),
        Err((Step::NameConstraints, 0, Reason::NameConstraintLimit))
    );
}

/// Hostile names: embedded NULs, empty and over-long labels, non-ASCII text, wrong-length addresses and deep or long
/// DNs never panic, and a name that is not a well-formed name of its type never matches (is never `Ok(true)` and never
/// passes a permitted subtree it only resembles).
#[test]
fn hostile_names_never_panic_or_match() {
    use certpath::name_constraints::{
        NameConstraintState, dns_within, ip_within, rfc822_host, rfc822_within, uri_host,
        uri_within,
    };
    let long_label = "a".repeat(64);
    let max_label = "a".repeat(63);
    let long_name = format!("{max_label}.{max_label}.{max_label}.{max_label}.example.com");
    let hostile: Vec<String> = vec![
        String::new(),
        ".".into(),
        "..".into(),
        ".example.com".into(),
        "example.com.".into(),
        "example..com".into(),
        "example.com\0".into(),
        "example.com\0.evil.com".into(),
        "\0example.com".into(),
        "exa\0mple.com".into(),
        format!("{long_label}.example.com"),
        long_name,
        "a.".repeat(200),
        "b\u{fc}cher.example.com".into(),
        "\u{202e}moc.elpmaxe".into(),
        "example.com\n".into(),
        " example.com".into(),
        "exa mple.com".into(),
        "ex%61mple.com".into(),
        "-".repeat(300),
        "\u{ff}\u{fe}".into(),
    ];
    let constraints = ["", "example.com", "evil.com", ".example.com", "a", "com"];
    let mut calls = 0;
    for name in &hostile {
        for constraint in constraints {
            let outcomes = std::panic::catch_unwind(|| {
                [
                    dns_within(name, constraint),
                    rfc822_within(&format!("user@{name}"), constraint),
                    uri_within(&format!("https://{name}/"), constraint),
                    rfc822_within(name, constraint),
                    uri_within(name, constraint),
                ]
            });
            let outcomes =
                outcomes.unwrap_or_else(|_| panic!("panicked on {name:?} {constraint:?}"));
            calls += outcomes.len();
            // None of them is a name of its type, so none matches. The one exception is the host of a URI with a
            // percent-encoded unreserved octet, which RFC 5280 7.4 paragraph 9 (RFC 3986 6.2.2.2) makes the character:
            // `https://ex%61mple.com/` is `https://example.com/` (`names::uri::normalize_host`).
            for (k, o) in outcomes.iter().enumerate() {
                if name == "ex%61mple.com" && k == 2 && constraint == "example.com" {
                    assert_eq!(*o, Ok(true));
                    continue;
                }
                assert_ne!(*o, Ok(true), "{name:?} within {constraint:?} by form {k}");
            }
        }
        assert!(rfc822_host(&format!("u@{name}")).is_err(), "{name:?}");
        assert!(uri_host(&format!("https://{name}/")).is_err(), "{name:?}");
    }
    assert!(calls > 500);
    // The well-formed neighbours still match, so the refusals above are the names' and not the matcher's.
    assert_eq!(dns_within("a.example.com", "example.com"), Ok(true));
    assert_eq!(dns_within(&max_label_name(), "example.com"), Ok(true));
    // Addresses and masks of every wrong length are malformed, never a match.
    for len in [0usize, 1, 3, 5, 8, 15, 17, 31, 33, 64] {
        let address = vec![0u8; len];
        for constraint_len in [0usize, 4, 7, 8, 9, 16, 31, 32, 33] {
            let constraint = vec![0u8; constraint_len];
            let r = ip_within(&address, &constraint);
            if !matches!((len, constraint_len), (4, 8) | (16, 32)) {
                assert!(r != Ok(true), "{len} in {constraint_len}");
            }
        }
    }

    // Through a certificate: every hostile dNSName and mailbox under a permitted subtree is refused or unreadable,
    // never accepted; and under an exclusion of the trailing part it resembles, too.
    let mut accepted = 0;
    let mut tried = 0;
    for name in &hostile {
        // Each form with the constraints of its own type: permitted `example.com`, and excluded `evil.com`.
        let forms = [
            (
                pathkit::dns(name),
                pathkit::dns("example.com"),
                pathkit::dns("evil.com"),
            ),
            (
                pathkit::mail(&format!("u@{name}")),
                pathkit::mail("example.com"),
                pathkit::mail("evil.com"),
            ),
        ];
        for (form, permit, exclude) in forms {
            let leaf = Builder::new("Int", "Leaf", 3)
                .with(pathkit::san(&[form]))
                .build();
            let Ok(view) = CertView::read(&leaf, &x509kit::Policy::STRICT) else {
                continue;
            };
            for value in [nc_value(&[permit], &[]), nc_value(&[], &[exclude])] {
                let nc =
                    x509kit::extvals::NameConstraints::decode(&value, &x509kit::Policy::STRICT)
                        .unwrap();
                let mut state = NameConstraintState::new();
                state.apply_extension(&nc).unwrap();
                let verdict =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.check(&view)))
                        .unwrap_or_else(|_| panic!("panicked on {name:?}"));
                tried += 1;
                if verdict.is_ok() {
                    accepted += 1;
                }
            }
        }
    }
    assert!(tried > 60, "{tried}");
    assert_eq!(accepted, 0, "a hostile name passed a name constraint");
    // Deep and long distinguished names: thousands of RDNs, one RDN of thousands of attributes, a 60 000 octet value.
    let many_rdns: Vec<Vec<u8>> = (0..4000)
        .map(|i| attr(CN, UTF8, &format!("p{}", i % 10)))
        .collect();
    let wide_rdn = {
        let attrs: Vec<Vec<u8>> = (0..3000)
            .map(|i| attr(CN, UTF8, &format!("w{i:05}")))
            .collect();
        let refs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
        seq(&[&set(&refs)])
    };
    let long_value = name(&[attr(CN, UTF8, &"x".repeat(60_000))]);
    let base = name(&[attr(ORG, UTF8, "Org")]);
    let value = nc_value(&[tlv(0xa4, &base)], &[]);
    for subject in [name(&many_rdns), wide_rdn, long_value] {
        let mut b = Builder::new("Int", "Leaf", 3);
        b.subject = subject;
        let leaf = b.build();
        let view = CertView::read(&leaf, &x509kit::Policy::STRICT).unwrap();
        let nc =
            x509kit::extvals::NameConstraints::decode(&value, &x509kit::Policy::STRICT).unwrap();
        let mut state = NameConstraintState::new();
        state.apply_extension(&nc).unwrap();
        let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.check(&view)))
            .expect("a long or deep DN does not panic");
        assert!(verdict.is_err(), "a DN outside the subtree was accepted");
    }
}

fn max_label_name() -> String {
    format!("{}.example.com", "a".repeat(63))
}
