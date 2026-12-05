//! The inputs of RFC 5280 6.1.1 that are built: the path, and the time.
mod common;
#[path = "support/polcerts.rs"]
mod polcerts;

#[path = "support/pathkit.rs"]
mod pathkit;

use certpath::name_constraints::NameKind;
use certpath::policy::{PolicyLimits, UserPolicySet};
use certpath::{AssumeNotRevoked, Inputs, PathState, Reason, Step, validate};
use common::{AcceptAll, T2027, anchor_of, cn, fixture, run, table_for};
use pathkit::{chain, check, dns, ip, mail};
use x509kit::{GeneralName, Name, Policy};

#[test]
fn path_is_ordered_unique_and_bounded() {
    let root = fixture("root");
    let (int, leaf) = (fixture("int-ca"), fixture("leaf"));
    let anchor = anchor_of(&root);
    let ok = run(
        &[&int, &leaf],
        &anchor,
        T2027,
        &table_for(&root, &[&int, &leaf]),
    )
    .unwrap();
    assert_eq!(ok.path_len, 2);
    // n at least 1.
    let e = run(&[], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Inputs, 0, Reason::EmptyPath)
    );
    // The order is anchor-side first: the reverse chains to nothing and is refused at the first certificate.
    let e = run(&[&leaf, &int], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::IssuerName, 0, Reason::IssuerMismatch)
    );
    // The same certificate never twice.
    let e = run(&[&int, &int, &leaf], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Inputs, 1, Reason::DuplicateCertificate)
    );
    // An explicit upper bound on n, checked before any certificate is read.
    let mut inputs = Inputs::new(T2027);
    inputs.max_path_len = 1;
    let e = validate(
        &[&int, &leaf],
        &anchor,
        &inputs,
        &AcceptAll,
        &AssumeNotRevoked,
    )
    .unwrap_err();
    assert_eq!((e.step, e.reason), (Step::Inputs, Reason::PathTooLong));
    inputs.max_path_len = 2;
    assert!(
        validate(
            &[&int, &leaf],
            &anchor,
            &inputs,
            &table_for(&root, &[&int, &leaf]),
            &AssumeNotRevoked
        )
        .is_ok()
    );
    // initial-explicit-policy is processed (M7): a path whose certificates carry no policy fails at the first one.
    let mut inputs = Inputs::new(T2027);
    inputs.policy.initial_explicit_policy = true;
    let e = validate(
        &[&int, &leaf],
        &anchor,
        &inputs,
        &AcceptAll,
        &AssumeNotRevoked,
    )
    .unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Policy, 0, Reason::PolicyRequired)
    );
}

/// Fails when a source file under `dir` names a time source.
fn scan_for_clock(dir: &std::path::Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            scan_for_clock(&path);
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for word in ["SystemTime", "Instant", "UNIX_EPOCH", "::now("] {
            assert!(!text.contains(word), "src names {word}");
        }
    }
}

#[test]
fn time_is_an_input_and_no_clock_is_read() {
    let root = fixture("root");
    let (int, leaf) = (fixture("int-ca"), fixture("leaf"));
    let anchor = anchor_of(&root);
    let table = table_for(&root, &[&int, &leaf]);
    // The same path at three times: before, inside, after the 2026 to 2036 validity. Only the input decides.
    let before = 1_700_000_000; // 2023-11
    let after = 2_100_000_000; // 2036-07
    assert!(run(&[&int, &leaf], &anchor, T2027, &table).is_ok());
    let e = run(&[&int, &leaf], &anchor, before, &table).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Validity, 0, Reason::NotYetValid)
    );
    let e = run(&[&int, &leaf], &anchor, after, &table).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Validity, 0, Reason::Expired)
    );
    // No clock: the library names no time source. (`no_std` already rules `std::time` out; this also rules out a
    // platform crate's clock by name.)
    scan_for_clock(std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src"
    )));
}

#[test]
fn initial_policy_inputs() {
    // RFC 5280 6.1.1 (c), (e), (f), (g): the defaults, and each input changes the outcome of a built path.
    let d = Inputs::new(T2027).policy;
    assert_eq!(d.user_initial_policy_set, UserPolicySet::Any);
    assert!(!d.initial_explicit_policy && !d.initial_policy_mapping_inhibit);
    assert!(!d.initial_any_policy_inhibit && !d.collect_qualifiers);
    assert_eq!(d.limits, PolicyLimits::DEFAULT);
    let anchor_der = polcerts::path_anchor();
    let anchor = anchor_of(&anchor_der);
    let run = |exts: [Vec<Vec<u8>>; 2], inputs: &Inputs<'_>| {
        let certs: Vec<Vec<u8>> = exts
            .into_iter()
            .enumerate()
            .map(|(i, e)| polcerts::path_cert(i, 2, e))
            .collect();
        let path: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
        validate(&path, &anchor, inputs, &AcceptAll, &AssumeNotRevoked)
            .map(|o| o.policy.user_constrained.len())
            .map_err(|e| (e.step, e.index, e.reason))
    };
    let mapped = || {
        [
            vec![polcerts::cpol(&["p1"]), polcerts::pmap(&[("p1", "p2")])],
            vec![polcerts::cpol(&["p2"])],
        ]
    };
    let with_any = || {
        [
            vec![polcerts::cpol(&["any"])],
            vec![polcerts::cpol(&["p1"])],
        ]
    };
    let plain = Inputs::new(T2027);
    assert_eq!(run(mapped(), &plain), Ok(1));
    assert_eq!(run(with_any(), &plain), Ok(1));
    // (c) user-initial-policy-set: a set that does not meet the authority set leaves nothing.
    let p9 = polcerts::arcs_of("p9");
    let list: [&[u64]; 1] = [&p9];
    let mut user = Inputs::new(T2027);
    user.policy.user_initial_policy_set = UserPolicySet::Set(&list);
    assert_eq!(run(mapped(), &user), Ok(0));
    // (f) initial-explicit-policy turns that into a failure at the target.
    user.policy.initial_explicit_policy = true;
    assert_eq!(
        run(mapped(), &user),
        Err((Step::Policy, 1, Reason::PolicyRequired))
    );
    // (e) initial-policy-mapping-inhibit: the mapping is not applied, so the graph is NULL, which an explicit policy
    // then refuses at the next certificate (6.1.3 (f) runs before the mapping step of the certificate that maps).
    let mut inhibit_map = Inputs::new(T2027);
    inhibit_map.policy.initial_policy_mapping_inhibit = true;
    assert_eq!(run(mapped(), &inhibit_map), Ok(0));
    inhibit_map.policy.initial_explicit_policy = true;
    assert_eq!(
        run(mapped(), &inhibit_map),
        Err((Step::Policy, 1, Reason::PolicyRequired))
    );
    // (g) initial-any-policy-inhibit: anyPolicy in the first certificate is ignored.
    let mut inhibit_any = Inputs::new(T2027);
    inhibit_any.policy.initial_any_policy_inhibit = true;
    assert_eq!(run(with_any(), &inhibit_any), Ok(0));
    inhibit_any.policy.initial_explicit_policy = true;
    assert_eq!(
        run(with_any(), &inhibit_any),
        Err((Step::Policy, 0, Reason::PolicyRequired))
    );
}

/// RFC 5280 6.1.1 (h), (i): the initial permitted and excluded subtrees restrict every certificate of the path, the
/// empty permitted set of a type refuses every name of the type, and an unusable base is an input error.
#[test]
fn initial_subtree_inputs() {
    let c = chain(
        &[],
        &[],
        &[dns("www.example.com"), mail("a@mail.example.com")],
    );
    let run = |inputs: &Inputs<'_>| check(&c, inputs);
    assert_eq!(run(&Inputs::new(T2027)), Ok(()));

    // (h) a permitted subtree: names of the type outside it are refused at the certificate that carries them.
    let mut inputs = Inputs::new(T2027);
    let permitted = [GeneralName::DnsName("example.com")];
    inputs.names.initial_permitted_subtrees = &permitted;
    assert_eq!(run(&inputs), Ok(()));
    let elsewhere = [GeneralName::DnsName("example.net")];
    inputs.names.initial_permitted_subtrees = &elsewhere;
    assert_eq!(
        run(&inputs),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );
    // A type with no base stays unrestricted: the mailbox passes while the DNS name is what fails.
    let mail_only = [GeneralName::Rfc822Name("mail.example.com")];
    inputs.names.initial_permitted_subtrees = &mail_only;
    assert_eq!(run(&inputs), Ok(()));
    let other_host = [GeneralName::Rfc822Name("other.example.org")];
    inputs.names.initial_permitted_subtrees = &other_host;
    assert_eq!(
        run(&inputs),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );

    // (i) an excluded subtree wins over a permitted one.
    let mut inputs = Inputs::new(T2027);
    let excluded = [GeneralName::DnsName("example.com")];
    inputs.names.initial_excluded_subtrees = &excluded;
    assert_eq!(
        run(&inputs),
        Err((Step::NameConstraints, 1, Reason::NameExcluded))
    );
    inputs.names.initial_permitted_subtrees = &permitted;
    assert_eq!(
        run(&inputs),
        Err((Step::NameConstraints, 1, Reason::NameExcluded))
    );
    let sibling = [GeneralName::DnsName("example.org")];
    inputs.names.initial_excluded_subtrees = &sibling;
    assert_eq!(run(&inputs), Ok(()));

    // 6.1.1 (h): the empty permitted set of a type refuses any name of that type and no other.
    let mut inputs = Inputs::new(T2027);
    let kinds = [NameKind::Dns];
    inputs.names.permit_no_names_of = &kinds;
    assert_eq!(
        run(&inputs),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );
    let no_dns = chain(&[], &[], &[mail("a@mail.example.com")]);
    assert_eq!(check(&no_dns, &inputs), Ok(()));
    let kinds = [NameKind::Email];
    inputs.names.permit_no_names_of = &kinds;
    assert_eq!(
        check(&no_dns, &inputs),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );

    // The inputs bind the certificate issued by the anchor too: its subject DN is a directoryName.
    let int_name = cn("Int");
    let int_dn = Name::decode(&int_name, &Policy::STRICT).unwrap();
    let mut inputs = Inputs::new(T2027);
    let dn_excluded = [GeneralName::DirectoryName(int_dn)];
    inputs.names.initial_excluded_subtrees = &dn_excluded;
    assert_eq!(
        run(&inputs),
        Err((Step::NameConstraints, 0, Reason::NameExcluded))
    );

    // iPAddress bases are an address and a mask.
    let v4 = chain(&[], &[], &[ip(&[192, 0, 2, 5])]);
    let net = [192, 0, 2, 0, 255, 255, 255, 0];
    let mut inputs = Inputs::new(T2027);
    let in_net = [GeneralName::IpAddress(&net)];
    inputs.names.initial_permitted_subtrees = &in_net;
    assert_eq!(check(&v4, &inputs), Ok(()));
    let other = [198, 51, 100, 0, 255, 255, 255, 0];
    let out_net = [GeneralName::IpAddress(&other)];
    inputs.names.initial_permitted_subtrees = &out_net;
    assert_eq!(
        check(&v4, &inputs),
        Err((Step::NameConstraints, 1, Reason::NameNotPermitted))
    );

    // A base the matching rules do not define is an input error, before any certificate is read.
    let mut inputs = Inputs::new(T2027);
    let leading_dot = [GeneralName::DnsName(".example.com")];
    inputs.names.initial_permitted_subtrees = &leading_dot;
    assert_eq!(
        run(&inputs),
        Err((Step::Inputs, 0, Reason::NameConstraintUnsupported))
    );
    let bad_mask = [10, 0, 0, 0, 255, 0, 255, 0];
    let non_prefix = [GeneralName::IpAddress(&bad_mask)];
    inputs.names.initial_permitted_subtrees = &non_prefix;
    assert_eq!(run(&inputs), Err((Step::Inputs, 0, Reason::NameMalformed)));
}

/// RFC 5280 6.1.2: one struct holds every state variable, built from the inputs and the anchor.
#[test]
fn state_variables_are_initialised_from_the_inputs() {
    let c = chain(&[], &[], &[dns("www.example.com")]);
    let anchor = anchor_of(&c.root);
    let n = 3;
    let plain = Inputs::new(T2027);
    let state = PathState::initialise(n, &anchor, &plain).unwrap();
    // (d), (e), (f): n + 1 when the initial input is not set, a graph that is not NULL (a) and no restriction (b), (c).
    let counters = state.policy.counters();
    assert_eq!(
        (
            counters.explicit_policy,
            counters.policy_mapping,
            counters.inhibit_any_policy
        ),
        (4, 4, 4)
    );
    assert!(!state.policy.graph_is_null());
    assert!(state.name_constraints.is_unconstrained());
    // (g) to (k): the key and the issuer name are the anchor's, and max_path_length is n.
    assert_eq!(
        state.working_key.spki.encoding,
        anchor.key().encoding,
        "working_public_key"
    );
    assert_eq!(state.working_issuer_name.content(), anchor.name().content());
    assert_eq!(state.max_path_length, n);
    assert_eq!(
        PathState::initialise(7, &anchor, &plain)
            .unwrap()
            .max_path_length,
        7
    );
    assert_eq!(
        PathState::initialise(7, &anchor, &plain)
            .unwrap()
            .policy
            .counters()
            .explicit_policy,
        8
    );

    // Each initial input moves its own variable and no other: 0 when set.
    let mut inputs = Inputs::new(T2027);
    inputs.policy.initial_explicit_policy = true;
    let k = PathState::initialise(n, &anchor, &inputs)
        .unwrap()
        .policy
        .counters();
    assert_eq!(
        (k.explicit_policy, k.policy_mapping, k.inhibit_any_policy),
        (0, 4, 4)
    );
    let mut inputs = Inputs::new(T2027);
    inputs.policy.initial_policy_mapping_inhibit = true;
    let k = PathState::initialise(n, &anchor, &inputs)
        .unwrap()
        .policy
        .counters();
    assert_eq!(
        (k.explicit_policy, k.policy_mapping, k.inhibit_any_policy),
        (4, 0, 4)
    );
    let mut inputs = Inputs::new(T2027);
    inputs.policy.initial_any_policy_inhibit = true;
    let k = PathState::initialise(n, &anchor, &inputs)
        .unwrap()
        .policy
        .counters();
    assert_eq!(
        (k.explicit_policy, k.policy_mapping, k.inhibit_any_policy),
        (4, 4, 0)
    );

    // (b), (c): the initial subtrees are the starting sets; the empty permitted set is present and empty.
    let mut inputs = Inputs::new(T2027);
    let permitted = [
        GeneralName::DnsName("example.com"),
        GeneralName::DnsName("example.org"),
    ];
    let excluded = [GeneralName::Rfc822Name("bad.example.com")];
    let none = [NameKind::Ip];
    inputs.names.initial_permitted_subtrees = &permitted;
    inputs.names.initial_excluded_subtrees = &excluded;
    inputs.names.permit_no_names_of = &none;
    let nc = PathState::initialise(n, &anchor, &inputs)
        .unwrap()
        .name_constraints;
    assert_eq!(nc.permitted_count(NameKind::Dns), Some(2));
    assert_eq!(nc.permitted_count(NameKind::Email), None);
    assert_eq!(nc.excluded_count(NameKind::Email), 1);
    assert_eq!(nc.permitted_count(NameKind::Ip), Some(0));
    assert!(nc.constrains(NameKind::Ip) && !nc.constrains(NameKind::Uri));

    // An anchor built from a bare name and key gives the same variables.
    let view = certpath::CertView::read(&c.root, &Policy::STRICT).unwrap();
    let bare = certpath::TrustAnchor::new(view.subject(), view.spki());
    let from_bare = PathState::initialise(n, &bare, &plain).unwrap();
    assert_eq!(
        from_bare.working_key.spki.encoding,
        state.working_key.spki.encoding
    );
    assert_eq!(from_bare.max_path_length, n);
}
