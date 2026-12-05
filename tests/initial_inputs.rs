//! The initial name inputs of RFC 5280 6.1.1 (h), (i), beyond the basic row test in `tests/inputs.rs`: every name type,
//! the empty permitted set of each, the meeting with the constraints of the certificates, the cap and the forms that are
//! not processed.
#![allow(clippy::too_many_lines)]
mod common;
#[path = "support/pathkit.rs"]
mod pathkit;

use certpath::name_constraints::{MAX_SUBTREES, NameKind};
use certpath::{Inputs, PathState, Reason, Step};
use common::{T2027, anchor_of, cn, tlv};
use pathkit::{chain, check, dns, ip, mail, nc_dns, other_name};
use x509kit::{GeneralName, Name, Policy};

fn uri(s: &str) -> Vec<u8> {
    tlv(0x86, s.as_bytes())
}
fn dir(n: &[u8]) -> Vec<u8> {
    tlv(0xa4, n)
}

#[test]
fn bases_of_every_type_and_the_empty_permitted_set() {
    // One leaf with a name of each of the five processed types.
    let subject = cn("Somebody");
    let names = [
        dns("www.example.com"),
        mail("user@mail.example.com"),
        uri("https://www.example.com/path"),
        ip(&[192, 0, 2, 7]),
        dir(&subject),
    ];
    let c = chain(&[], &[], &names);
    assert_eq!(check(&c, &Inputs::new(T2027)), Ok(()));
    // The empty permitted set of one type refuses the name of that type and no other.
    for kind in [
        NameKind::Dns,
        NameKind::Email,
        NameKind::Uri,
        NameKind::Ip,
        NameKind::DirectoryName,
    ] {
        let mut inputs = Inputs::new(T2027);
        let kinds = [kind];
        inputs.names.permit_no_names_of = &kinds;
        let outcome = check(&c, &inputs);
        // The directory name of the SAN is checked at the leaf; the subject DNs of the path are directory names too,
        // so the intermediate fails first for that type.
        let index = usize::from(kind != NameKind::DirectoryName);
        assert_eq!(
            outcome,
            Err((Step::NameConstraints, index, Reason::NameNotPermitted)),
            "{kind:?}"
        );
        let anchor = anchor_of(&c.root);
        let state = PathState::initialise(2, &anchor, &inputs).unwrap();
        assert_eq!(state.name_constraints.permitted_count(kind), Some(0));
        assert!(state.name_constraints.constrains(kind));
    }
    // A base of each type admits the name of its type and refuses a name outside it.
    let dn_base = Name::decode(&subject, &Policy::STRICT).unwrap();
    let net = [192, 0, 2, 0, 255, 255, 255, 0];
    let bases = [
        GeneralName::DnsName("example.com"),
        GeneralName::Rfc822Name("mail.example.com"),
        GeneralName::Uri(".example.com"),
        GeneralName::IpAddress(&net),
    ];
    let mut inputs = Inputs::new(T2027);
    inputs.names.initial_permitted_subtrees = &bases;
    // The intermediate's subject DN is a directoryName and no directoryName base is given: unrestricted.
    assert_eq!(check(&c, &inputs), Ok(()));
    let anchor = anchor_of(&c.root);
    let state = PathState::initialise(2, &anchor, &inputs).unwrap();
    for kind in [NameKind::Dns, NameKind::Email, NameKind::Uri, NameKind::Ip] {
        assert_eq!(
            state.name_constraints.permitted_count(kind),
            Some(1),
            "{kind:?}"
        );
    }
    assert_eq!(
        state
            .name_constraints
            .permitted_count(NameKind::DirectoryName),
        None
    );
    // Each base, replaced by one the leaf is outside of, refuses the leaf.
    let outside = [
        GeneralName::DnsName("example.net"),
        GeneralName::Rfc822Name("mail.example.net"),
        GeneralName::Uri(".example.net"),
        GeneralName::IpAddress(&[198, 51, 100, 0, 255, 255, 255, 0]),
    ];
    for k in 0..4 {
        let mut one = [bases[0], bases[1], bases[2], bases[3]];
        one[k] = outside[k];
        let mut inputs = Inputs::new(T2027);
        inputs.names.initial_permitted_subtrees = &one;
        assert_eq!(
            check(&c, &inputs),
            Err((Step::NameConstraints, 1, Reason::NameNotPermitted)),
            "base {k}"
        );
    }
    // A directoryName base: the intermediate's own subject has to be inside it, and it is not.
    let mut inputs = Inputs::new(T2027);
    let dn_bases = [GeneralName::DirectoryName(dn_base)];
    inputs.names.initial_permitted_subtrees = &dn_bases;
    assert_eq!(
        check(&c, &inputs),
        Err((Step::NameConstraints, 0, Reason::NameNotPermitted))
    );
    // Excluded bases of each type refuse a name inside them, whatever else is permitted.
    for (k, excluded) in [
        GeneralName::DnsName("example.com"),
        GeneralName::Rfc822Name("mail.example.com"),
        GeneralName::Uri("www.example.com"),
        GeneralName::IpAddress(&net),
    ]
    .into_iter()
    .enumerate()
    {
        let list = [excluded];
        let mut inputs = Inputs::new(T2027);
        inputs.names.initial_excluded_subtrees = &list;
        assert_eq!(
            check(&c, &inputs),
            Err((Step::NameConstraints, 1, Reason::NameExcluded)),
            "excluded {k}"
        );
    }
}

#[test]
fn initial_subtrees_meet_the_certificate_constraints() {
    // The intermediate permits example.com and example.net and excludes a.example.com; the initial inputs permit
    // example.com and example.org and exclude b.example.com. RFC 5280 6.1.4 (g): the permitted sets intersect and the
    // excluded sets unite, so the path admits example.com minus both exclusions.
    let int_nc = [nc_dns(&["example.com", "example.net"], &["a.example.com"])];
    let case = |name: &str| chain(&[], &int_nc, &[dns(name)]);
    let permitted = [
        GeneralName::DnsName("example.com"),
        GeneralName::DnsName("example.org"),
    ];
    let excluded = [GeneralName::DnsName("b.example.com")];
    let mut inputs = Inputs::new(T2027);
    inputs.names.initial_permitted_subtrees = &permitted;
    inputs.names.initial_excluded_subtrees = &excluded;
    assert_eq!(check(&case("www.example.com"), &inputs), Ok(()));
    let refused = |reason| Err((Step::NameConstraints, 1, reason));
    assert_eq!(
        check(&case("x.a.example.com"), &inputs),
        refused(Reason::NameExcluded)
    );
    assert_eq!(
        check(&case("x.b.example.com"), &inputs),
        refused(Reason::NameExcluded)
    );
    // example.net is the intermediate's, not the caller's; example.org is the caller's, not the intermediate's.
    assert_eq!(
        check(&case("www.example.net"), &inputs),
        refused(Reason::NameNotPermitted)
    );
    assert_eq!(
        check(&case("www.example.org"), &inputs),
        refused(Reason::NameNotPermitted)
    );
    // Without the initial inputs example.net is fine and b.example.com is not excluded.
    let plain = Inputs::new(T2027);
    assert_eq!(check(&case("www.example.net"), &plain), Ok(()));
    assert_eq!(check(&case("x.b.example.com"), &plain), Ok(()));
    // The empty permitted set stays empty whatever the certificates add.
    let mut none = Inputs::new(T2027);
    let kinds = [NameKind::Dns];
    none.names.permit_no_names_of = &kinds;
    assert_eq!(
        check(&case("www.example.com"), &none),
        refused(Reason::NameNotPermitted)
    );
}

#[test]
fn bad_bases_and_forms_that_are_not_processed() {
    let c = chain(&[], &[], &[dns("www.example.com")]);
    let anchor = anchor_of(&c.root);
    // More subtrees of one type than the cap.
    let many: Vec<String> = (0..=MAX_SUBTREES)
        .map(|i| format!("s{i}.example.com"))
        .collect();
    let bases: Vec<GeneralName<'_>> = many.iter().map(|s| GeneralName::DnsName(s)).collect();
    let mut inputs = Inputs::new(T2027);
    inputs.names.initial_excluded_subtrees = &bases;
    assert_eq!(
        check(&c, &inputs),
        Err((Step::Inputs, 0, Reason::NameConstraintLimit))
    );
    assert!(PathState::initialise(2, &anchor, &inputs).is_err());
    inputs.names.initial_excluded_subtrees = &bases[..MAX_SUBTREES];
    assert_eq!(check(&c, &inputs), Ok(()));
    // A mailbox base is not a host or a domain (RFC 9549 2.2): unsupported. A malformed domain: malformed.
    let mailbox = [GeneralName::Rfc822Name("user@example.com")];
    let mut inputs = Inputs::new(T2027);
    inputs.names.initial_permitted_subtrees = &mailbox;
    assert_eq!(
        check(&c, &inputs),
        Err((Step::Inputs, 0, Reason::NameConstraintUnsupported))
    );
    let bad_host = [GeneralName::Uri("a..b")];
    inputs.names.initial_permitted_subtrees = &bad_host;
    assert_eq!(
        check(&c, &inputs),
        Err((Step::Inputs, 0, Reason::NameMalformed))
    );
    // An otherName base is a form that is not processed: a later otherName is refused, a certificate without one not.
    let base = other_name(&[1, 3, 6, 1, 4, 1, 99999, 1], &tlv(0x0c, b"x"));
    let on = [GeneralName::decode(&base, &Policy::STRICT).unwrap()];
    let mut inputs = Inputs::new(T2027);
    inputs.names.initial_excluded_subtrees = &on;
    assert_eq!(check(&c, &inputs), Ok(()));
    let with_other = chain(
        &[],
        &[],
        &[
            dns("www.example.com"),
            other_name(&[1, 3, 6, 1, 4, 1, 99999, 2], &tlv(0x0c, b"x")),
        ],
    );
    assert_eq!(
        check(&with_other, &inputs),
        Err((Step::NameConstraints, 1, Reason::NameConstraintUnsupported))
    );
}
