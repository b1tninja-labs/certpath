//! Name constraints: RFC 5280 4.2.1.10, 6.1.3 (b), (c) and 6.1.4 (g). Certificates are built with the shared DER
//! writer (names and constraints exactly as a test needs them); the OpenSSL chains are the oracle fixtures of
//! `tests/data/chains/gen-nc.sh`; PKITS 4.13 runs when its corpus is present (`tests/support/pkits.rs`).
#![allow(clippy::too_many_lines)]
mod common;
#[path = "support/pkits.rs"]
mod pkits;

use certpath::name_constraints::{MAX_SUBTREES, NameConstraintState, NameKind};
use certpath::{CertView, Error, Reason, Step};
use common::{
    AcceptAll, Builder, CN, IA5, ORG, PRINTABLE, T2027, UTF8, anchor_from_parts, anchor_of, attr,
    cat, cn, ext, fixture, name, oid, run, seq, table_for, tlv,
};
use x509kit::extvals::NameConstraints;
use x509kit::{Policy, oids};

const COUNTRY: &[u64] = &[2, 5, 4, 6];

// ----- GeneralName encodings (RFC 5280 A.2, IMPLICIT TAGS) -----

fn dns(s: &str) -> Vec<u8> {
    tlv(0x82, s.as_bytes())
}
fn mail(s: &str) -> Vec<u8> {
    tlv(0x81, s.as_bytes())
}
fn uri(s: &str) -> Vec<u8> {
    tlv(0x86, s.as_bytes())
}
fn ip(octets: &[u8]) -> Vec<u8> {
    tlv(0x87, octets)
}
fn dir(n: &[u8]) -> Vec<u8> {
    tlv(0xa4, n)
}
fn other(type_id: &[u64]) -> Vec<u8> {
    tlv(
        0xa0,
        &cat(&[&oid(type_id), &tlv(0xa0, &tlv(0x0c, b"value"))]),
    )
}
fn x400() -> Vec<u8> {
    tlv(0xa3, &seq(&[]))
}
fn registered_id(arcs: &[u64]) -> Vec<u8> {
    // [8] IMPLICIT OBJECT IDENTIFIER: the content octets of an OID under the context tag.
    let full = oid(arcs);
    tlv(0x88, &full[2..])
}
fn edi() -> Vec<u8> {
    tlv(0xa5, &tlv(0xa1, &tlv(0x0c, b"party")))
}

/// A `GeneralSubtree` with `minimum` and `maximum` only when given.
fn subtree(base: &[u8], minimum: Option<u8>, maximum: Option<u8>) -> Vec<u8> {
    let mut parts = vec![base.to_vec()];
    if let Some(m) = minimum {
        parts.push(tlv(0x80, &[m]));
    }
    if let Some(m) = maximum {
        parts.push(tlv(0x81, &[m]));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}
fn plain(base: &[u8]) -> Vec<u8> {
    subtree(base, None, None)
}

/// The DER of a `NameConstraints` value.
fn nc(permitted: &[Vec<u8>], excluded: &[Vec<u8>]) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if !permitted.is_empty() {
        let refs: Vec<&[u8]> = permitted.iter().map(Vec::as_slice).collect();
        parts.push(tlv(0xa0, &cat(&refs)));
    }
    if !excluded.is_empty() {
        let refs: Vec<&[u8]> = excluded.iter().map(Vec::as_slice).collect();
        parts.push(tlv(0xa1, &cat(&refs)));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

fn nc_permit(bases: &[Vec<u8>]) -> Vec<u8> {
    nc(&bases.iter().map(|b| plain(b)).collect::<Vec<_>>(), &[])
}
fn nc_exclude(bases: &[Vec<u8>]) -> Vec<u8> {
    nc(&[], &bases.iter().map(|b| plain(b)).collect::<Vec<_>>())
}

fn san(names: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    ext(oids::SUBJECT_ALT_NAME, false, &seq(&refs))
}

/// A certificate with `subject` and, when `names` is not empty, a subjectAltName of them.
fn cert(subject: Vec<u8>, names: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Builder::new("Issuer", "Leaf", 2);
    b.subject = subject;
    if !names.is_empty() {
        b = b.with(san(names));
    }
    b.build()
}

/// A certificate whose subject constrains nothing under test and whose alternative names are `names`.
fn with_sans(names: &[Vec<u8>]) -> Vec<u8> {
    cert(cn("Leaf"), names)
}

/// Fold the extensions into a fresh state (6.1.4 (g)), then test the certificate (6.1.3 (b), (c)).
fn judge(extensions: &[Vec<u8>], certificate: &[u8]) -> Result<(), Reason> {
    let mut state = NameConstraintState::new();
    for e in extensions {
        let decoded = NameConstraints::decode(e, &Policy::STRICT).expect("name constraints decode");
        state.apply_extension(&decoded)?;
    }
    let view = CertView::read(certificate, &Policy::STRICT).unwrap();
    state.check(&view)
}

fn state_of(extensions: &[Vec<u8>]) -> NameConstraintState<'_> {
    let mut state = NameConstraintState::new();
    for e in extensions {
        let decoded = NameConstraints::decode(e, &Policy::STRICT).expect("name constraints decode");
        state.apply_extension(&decoded).unwrap();
    }
    state
}

const NOT_PERMITTED: Result<(), Reason> = Err(Reason::NameNotPermitted);
const EXCLUDED: Result<(), Reason> = Err(Reason::NameExcluded);
const MALFORMED: Result<(), Reason> = Err(Reason::NameMalformed);
const UNSUPPORTED: Result<(), Reason> = Err(Reason::NameConstraintUnsupported);

#[test]
fn state_is_kept_per_name_type() {
    // Nothing imposed: no restriction of any kind.
    let fresh = NameConstraintState::new();
    assert!(fresh.is_unconstrained());
    for kind in [
        NameKind::Dns,
        NameKind::Email,
        NameKind::Uri,
        NameKind::Ip,
        NameKind::DirectoryName,
    ] {
        assert!(!fresh.constrains(kind));
        assert_eq!(fresh.permitted_count(kind), None);
        assert_eq!(fresh.excluded_count(kind), 0);
    }
    // One extension restricts only the types it lists, with their own counts.
    let exts = [nc(
        &[
            plain(&dns("example.com")),
            plain(&dns("example.net")),
            plain(&mail("example.org")),
        ],
        &[plain(&uri(".example.com"))],
    )];
    let s = state_of(&exts);
    assert!(!s.is_unconstrained());
    assert_eq!(s.permitted_count(NameKind::Dns), Some(2));
    assert_eq!(s.permitted_count(NameKind::Email), Some(1));
    assert_eq!(s.permitted_count(NameKind::Uri), None);
    assert_eq!(s.permitted_count(NameKind::Ip), None);
    assert_eq!(s.excluded_count(NameKind::Uri), 1);
    assert_eq!(s.excluded_count(NameKind::Dns), 0);
    assert!(s.constrains(NameKind::Uri));
    assert!(!s.constrains(NameKind::Ip));
    assert!(!s.constrains(NameKind::DirectoryName));
    // The sets are per type: an excluded URI subtree does not touch a DNS name, a DNS permit does not touch email.
    assert_eq!(judge(&exts, &with_sans(&[dns("example.net")])), Ok(()));
    assert_eq!(
        judge(&exts, &with_sans(&[dns("example.org")])),
        NOT_PERMITTED
    );
    assert_eq!(judge(&exts, &with_sans(&[mail("a@example.org")])), Ok(()));
    assert_eq!(
        judge(&exts, &with_sans(&[mail("a@example.com")])),
        NOT_PERMITTED
    );
    assert_eq!(
        judge(&exts, &with_sans(&[uri("http://a.example.com/")])),
        EXCLUDED
    );
    assert_eq!(judge(&exts, &with_sans(&[ip(&[10, 0, 0, 1])])), Ok(()));
}

#[test]
fn initial_inputs_seed_the_state_and_an_empty_set_refuses_the_type() {
    // RFC 5280 6.1.1 (h), (i): the initial sets, and "if the set for a name type is empty, then the path is invalid
    // if any certificate includes a name of that type".
    let permitted = [x509kit::GeneralName::DnsName("example.com")];
    let excluded = [x509kit::GeneralName::DnsName("bad.example.com")];
    let mut s = NameConstraintState::with_initial(&permitted, &excluded).unwrap();
    assert_eq!(s.permitted_count(NameKind::Dns), Some(1));
    assert_eq!(s.excluded_count(NameKind::Dns), 1);
    let ok = with_sans(&[dns("www.example.com")]);
    let bad = with_sans(&[dns("x.bad.example.com")]);
    let elsewhere = with_sans(&[dns("example.net")]);
    let (ok, bad, elsewhere) = (
        CertView::read(&ok, &Policy::STRICT).unwrap(),
        CertView::read(&bad, &Policy::STRICT).unwrap(),
        CertView::read(&elsewhere, &Policy::STRICT).unwrap(),
    );
    assert_eq!(s.check(&ok), Ok(()));
    assert_eq!(s.check(&bad), EXCLUDED);
    assert_eq!(s.check(&elsewhere), NOT_PERMITTED);
    // The empty set for email: any rfc822Name is refused, a DNS name is not affected.
    s.permit_nothing(NameKind::Email);
    assert_eq!(s.permitted_count(NameKind::Email), Some(0));
    let mailbox = with_sans(&[dns("www.example.com"), mail("a@example.com")]);
    let mailbox = CertView::read(&mailbox, &Policy::STRICT).unwrap();
    assert_eq!(s.check(&mailbox), NOT_PERMITTED);
    assert_eq!(s.check(&ok), Ok(()));
    // A base the matching rules do not define is refused at once.
    let mailbox_form = [x509kit::GeneralName::Rfc822Name("root@example.com")];
    assert_eq!(
        NameConstraintState::with_initial(&mailbox_form, &[]).err(),
        Some(Reason::NameConstraintUnsupported)
    );
}

#[test]
fn permitted_subtrees_intersect() {
    // RFC 5280 6.1.4 (g) (1): the intersection of example.com and foo.example.com is foo.example.com.
    let exts = [
        nc_permit(&[dns("example.com")]),
        nc_permit(&[dns("foo.example.com")]),
    ];
    let s = state_of(&exts);
    assert_eq!(s.permitted_count(NameKind::Dns), Some(1));
    assert_eq!(
        judge(&exts, &with_sans(&[dns("a.foo.example.com")])),
        Ok(())
    );
    assert_eq!(judge(&exts, &with_sans(&[dns("foo.example.com")])), Ok(()));
    assert_eq!(
        judge(&exts, &with_sans(&[dns("bar.example.com")])),
        NOT_PERMITTED
    );
    // The other order gives the same set.
    let rev = [exts[1].clone(), exts[0].clone()];
    assert_eq!(state_of(&rev).permitted_count(NameKind::Dns), Some(1));
    assert_eq!(
        judge(&rev, &with_sans(&[dns("bar.example.com")])),
        NOT_PERMITTED
    );
    assert_eq!(judge(&rev, &with_sans(&[dns("foo.example.com")])), Ok(()));
    // And the intersection of example.com and example.net is the empty set: every DNS name is invalid then.
    let disjoint = [
        nc_permit(&[dns("example.com")]),
        nc_permit(&[dns("example.net")]),
    ];
    assert_eq!(state_of(&disjoint).permitted_count(NameKind::Dns), Some(0));
    assert_eq!(
        judge(&disjoint, &with_sans(&[dns("example.com")])),
        NOT_PERMITTED
    );
    assert_eq!(
        judge(&disjoint, &with_sans(&[dns("example.net")])),
        NOT_PERMITTED
    );
    // A name type the second extension does not list is unchanged.
    let unchanged = [
        nc_permit(&[dns("example.com"), mail("example.com")]),
        nc_permit(&[dns("foo.example.com")]),
        nc_exclude(&[uri("evil.example")]),
    ];
    let s = state_of(&unchanged);
    assert_eq!(s.permitted_count(NameKind::Email), Some(1));
    assert_eq!(s.permitted_count(NameKind::Dns), Some(1));
    assert_eq!(
        judge(&unchanged, &with_sans(&[mail("u@example.com")])),
        Ok(())
    );
    // Sets with several subtrees: {a.com, b.com} meet {sub.a.com, c.com} in {sub.a.com}.
    let many = [
        nc_permit(&[dns("a.com"), dns("b.com")]),
        nc_permit(&[dns("sub.a.com"), dns("c.com")]),
    ];
    assert_eq!(state_of(&many).permitted_count(NameKind::Dns), Some(1));
    assert_eq!(judge(&many, &with_sans(&[dns("x.sub.a.com")])), Ok(()));
    assert_eq!(judge(&many, &with_sans(&[dns("a.com")])), NOT_PERMITTED);
    assert_eq!(judge(&many, &with_sans(&[dns("b.com")])), NOT_PERMITTED);
    assert_eq!(judge(&many, &with_sans(&[dns("c.com")])), NOT_PERMITTED);
    // Equal subtrees are kept once, and nested subtrees keep the inner one on each side.
    let equal = [nc_permit(&[dns("a.com")]), nc_permit(&[dns("a.com")])];
    assert_eq!(state_of(&equal).permitted_count(NameKind::Dns), Some(1));
    let nested = [
        nc_permit(&[dns("a.com"), dns("x.b.com")]),
        nc_permit(&[dns("y.a.com"), dns("b.com")]),
    ];
    assert_eq!(state_of(&nested).permitted_count(NameKind::Dns), Some(2));
    assert_eq!(judge(&nested, &with_sans(&[dns("y.a.com")])), Ok(()));
    assert_eq!(judge(&nested, &with_sans(&[dns("x.b.com")])), Ok(()));
    assert_eq!(judge(&nested, &with_sans(&[dns("z.a.com")])), NOT_PERMITTED);
    assert_eq!(judge(&nested, &with_sans(&[dns("z.b.com")])), NOT_PERMITTED);
    // The same rule for every type: IP ranges, email hosts and domains, directory names.
    let ips = [
        nc_permit(&[ip(&[10, 0, 0, 0, 255, 0, 0, 0])]),
        nc_permit(&[ip(&[10, 1, 0, 0, 255, 255, 0, 0])]),
    ];
    assert_eq!(state_of(&ips).permitted_count(NameKind::Ip), Some(1));
    assert_eq!(judge(&ips, &with_sans(&[ip(&[10, 1, 2, 3])])), Ok(()));
    assert_eq!(
        judge(&ips, &with_sans(&[ip(&[10, 2, 2, 3])])),
        NOT_PERMITTED
    );
    let hosts = [
        nc_permit(&[mail(".example.com"), mail("other.org")]),
        nc_permit(&[mail("a.example.com"), mail(".b.example.com")]),
    ];
    assert_eq!(state_of(&hosts).permitted_count(NameKind::Email), Some(2));
    assert_eq!(
        judge(&hosts, &with_sans(&[mail("u@a.example.com")])),
        Ok(())
    );
    assert_eq!(
        judge(&hosts, &with_sans(&[mail("u@x.b.example.com")])),
        Ok(())
    );
    assert_eq!(
        judge(&hosts, &with_sans(&[mail("u@c.example.com")])),
        NOT_PERMITTED
    );
    assert_eq!(
        judge(&hosts, &with_sans(&[mail("u@other.org")])),
        NOT_PERMITTED
    );
    let dirs = [
        nc_permit(&[dir(&name(&[attr(COUNTRY, PRINTABLE, "US")]))]),
        nc_permit(&[dir(&name(&[
            attr(COUNTRY, PRINTABLE, "US"),
            attr(ORG, UTF8, "Test"),
        ]))]),
    ];
    assert_eq!(
        state_of(&dirs).permitted_count(NameKind::DirectoryName),
        Some(1)
    );
}

#[test]
fn excluded_subtrees_union() {
    // RFC 5280 6.1.4 (g) (2): the union of example.com and foo.example.com is example.com, and of example.com and
    // example.net is both name spaces.
    let nested = [
        nc_exclude(&[dns("example.com")]),
        nc_exclude(&[dns("foo.example.com")]),
    ];
    assert_eq!(
        judge(&nested, &with_sans(&[dns("foo.example.com")])),
        EXCLUDED
    );
    assert_eq!(
        judge(&nested, &with_sans(&[dns("bar.example.com")])),
        EXCLUDED
    );
    assert_eq!(judge(&nested, &with_sans(&[dns("example.org")])), Ok(()));
    let both = [
        nc_exclude(&[dns("example.com")]),
        nc_exclude(&[dns("example.net")]),
    ];
    assert_eq!(state_of(&both).excluded_count(NameKind::Dns), 2);
    assert_eq!(judge(&both, &with_sans(&[dns("example.com")])), EXCLUDED);
    assert_eq!(judge(&both, &with_sans(&[dns("a.example.net")])), EXCLUDED);
    assert_eq!(judge(&both, &with_sans(&[dns("example.org")])), Ok(()));
    // A type the later extension does not list keeps its excluded subtrees; an absent excludedSubtrees adds none.
    let kept = [
        nc_exclude(&[dns("example.com"), mail("example.com")]),
        nc_exclude(&[dns("example.net")]),
        nc_permit(&[uri(".example.org")]),
    ];
    let s = state_of(&kept);
    assert_eq!(s.excluded_count(NameKind::Email), 1);
    assert_eq!(s.excluded_count(NameKind::Dns), 2);
    assert_eq!(s.excluded_count(NameKind::Uri), 0);
    assert_eq!(judge(&kept, &with_sans(&[mail("u@example.com")])), EXCLUDED);
    // An exclusion does not touch the permitted sets.
    assert_eq!(s.permitted_count(NameKind::Dns), None);
}

#[test]
fn excluded_overrides_permitted() {
    // RFC 5280 4.2.1.10 paragraph 3: a name matching an excluded subtree is invalid whatever the permitted subtrees
    // say, in the same extension and across extensions.
    let one = [nc(
        &[plain(&dns("example.com"))],
        &[plain(&dns("bad.example.com"))],
    )];
    assert_eq!(judge(&one, &with_sans(&[dns("www.example.com")])), Ok(()));
    assert_eq!(judge(&one, &with_sans(&[dns("bad.example.com")])), EXCLUDED);
    assert_eq!(
        judge(&one, &with_sans(&[dns("x.bad.example.com")])),
        EXCLUDED
    );
    // Permitted by one subtree and excluded by another: excluded wins.
    let across = [
        nc_permit(&[dns("example.com")]),
        nc_exclude(&[dns("example.com")]),
    ];
    assert_eq!(judge(&across, &with_sans(&[dns("example.com")])), EXCLUDED);
    // Not permitted and not excluded is the other failure.
    assert_eq!(
        judge(&one, &with_sans(&[dns("example.net")])),
        NOT_PERMITTED
    );
    // Restrictions apply only when a name of the type is present: a certificate with no DNS name passes.
    assert_eq!(judge(&one, &with_sans(&[mail("a@example.net")])), Ok(()));
    assert_eq!(judge(&one, &cert(cn("Leaf"), &[])), Ok(()));
    // Every alternative name is checked, not only the first.
    assert_eq!(
        judge(
            &one,
            &with_sans(&[dns("www.example.com"), dns("www.example.net")])
        ),
        NOT_PERMITTED
    );
    // Critical or not makes no difference to the subjectAltName (6.1.3 (b), (c)): `san` writes it non-critical.
    let critical = Builder::new("Issuer", "Leaf", 2)
        .with(ext(
            oids::SUBJECT_ALT_NAME,
            true,
            &seq(&[&dns("www.example.net")]),
        ))
        .build();
    assert_eq!(judge(&one, &critical), NOT_PERMITTED);
}

#[test]
fn directory_name_constrains_subject_and_san() {
    let us_test = name(&[attr(COUNTRY, PRINTABLE, "US"), attr(ORG, UTF8, "Test")]);
    let permit = [nc_permit(&[dir(&us_test)])];
    let subject = |country: &str, org: &str, tail: bool| {
        let mut attrs = vec![attr(COUNTRY, PRINTABLE, country), attr(ORG, UTF8, org)];
        if tail {
            attrs.push(attr(CN, UTF8, "leaf"));
        }
        name(&attrs)
    };
    // The subject DN: within when the permitted RDNs are a prefix (trailing RDNs are ignored).
    assert_eq!(
        judge(&permit, &cert(subject("US", "Test", true), &[])),
        Ok(())
    );
    assert_eq!(
        judge(&permit, &cert(subject("US", "Test", false), &[])),
        Ok(())
    );
    assert_eq!(
        judge(&permit, &cert(subject("DE", "Test", true), &[])),
        NOT_PERMITTED
    );
    assert_eq!(
        judge(&permit, &cert(subject("US", "Other", true), &[])),
        NOT_PERMITTED
    );
    // Compared by the 7.1 rules: case-insensitive, space-insensitive.
    assert_eq!(
        judge(&permit, &cert(subject("us", " TEST ", true), &[])),
        Ok(())
    );
    // A subject shorter than the subtree is not within it.
    let short = name(&[attr(COUNTRY, PRINTABLE, "US")]);
    assert_eq!(judge(&permit, &cert(short, &[])), NOT_PERMITTED);
    // An empty subject is not checked (4.2.1.10 paragraph 10: "when the certificate includes a non-empty subject").
    assert_eq!(
        judge(&permit, &cert(name(&[]), &[dns("x.example")])),
        Ok(())
    );
    // Every directoryName in the SAN is checked as well.
    let in_san = cert(
        subject("US", "Test", true),
        &[dir(&subject("DE", "Test", true))],
    );
    assert_eq!(judge(&permit, &in_san), NOT_PERMITTED);
    let good_san = cert(
        subject("US", "Test", true),
        &[dir(&subject("US", "Test", false))],
    );
    assert_eq!(judge(&permit, &good_san), Ok(()));
    // An empty subject with only a SAN directoryName: the SAN decides.
    let san_only = cert(name(&[]), &[dir(&subject("DE", "Test", true))]);
    assert_eq!(judge(&permit, &san_only), NOT_PERMITTED);
    // Excluded DN subtrees win over the permitted ones.
    let exclude = [nc(
        &[plain(&dir(&name(&[attr(COUNTRY, PRINTABLE, "US")])))],
        &[plain(&dir(&us_test))],
    )];
    assert_eq!(
        judge(&exclude, &cert(subject("US", "Test", true), &[])),
        EXCLUDED
    );
    assert_eq!(
        judge(&exclude, &cert(subject("US", "Other", true), &[])),
        Ok(())
    );
    // A directoryName the comparison cannot decide (a string type this crate does not transcode, in a differing value) is
    // unsupported, never a pass.
    let non_ascii = name(&[attr(COUNTRY, PRINTABLE, "US"), attr(ORG, 0x14, "T\u{e9}st")]);
    assert_eq!(judge(&permit, &cert(non_ascii, &[])), UNSUPPORTED);
    // A UTF8String is prepared (RFC 4518): the same text in another case and composition is a decided mismatch.
    let decided = name(&[attr(COUNTRY, PRINTABLE, "US"), attr(ORG, UTF8, "T\u{e9}st")]);
    assert_eq!(judge(&permit, &cert(decided, &[])), NOT_PERMITTED);
    // The order of the RDNs matters.
    let reversed = name(&[attr(ORG, UTF8, "Test"), attr(COUNTRY, PRINTABLE, "US")]);
    assert_eq!(judge(&permit, &cert(reversed, &[])), NOT_PERMITTED);
}

#[test]
fn dns_name_subtree_by_labels() {
    // RFC 5280 4.2.1.10 paragraph 8: www.host.example.com satisfies host.example.com, host1.example.com does not.
    let permit = [nc_permit(&[dns("host.example.com")])];
    for (name, expected) in [
        ("www.host.example.com", Ok(())),
        ("host.example.com", Ok(())),
        ("WWW.Host.EXAMPLE.com", Ok(())),
        ("a.b.host.example.com", Ok(())),
        ("host1.example.com", NOT_PERMITTED),
        ("xhost.example.com", NOT_PERMITTED),
        ("example.com", NOT_PERMITTED),
        ("host.example.com.evil.org", NOT_PERMITTED),
        ("host.example.org", NOT_PERMITTED),
    ] {
        assert_eq!(judge(&permit, &with_sans(&[dns(name)])), expected, "{name}");
    }
    // Excluded works on the same labels.
    let exclude = [nc_exclude(&[dns("example.com")])];
    assert_eq!(judge(&exclude, &with_sans(&[dns("Example.COM")])), EXCLUDED);
    assert_eq!(
        judge(&exclude, &with_sans(&[dns("notexample.com")])),
        Ok(())
    );
    // The empty constraint holds every name: zero labels added to the left of nothing.
    assert_eq!(
        judge(&[nc_permit(&[dns("")])], &with_sans(&[dns("any.where")])),
        Ok(())
    );
    assert_eq!(
        judge(&[nc_exclude(&[dns("")])], &with_sans(&[dns("any.where")])),
        EXCLUDED
    );
    // A constraint with a leading period is not defined for DNS names: refused when the extension is processed.
    assert_eq!(
        judge(&[nc_permit(&[dns(".example.com")])], &with_sans(&[])),
        UNSUPPORTED
    );
    // A malformed name is refused, not skipped: an empty label (a trailing period too) would otherwise slip past
    // an exclusion of the same name without the period.
    for bad in [
        "bad.example.com.",
        ".example.com",
        "a..example.com",
        "bad example.com",
        "a\0.com",
    ] {
        assert_eq!(
            judge(&exclude, &with_sans(&[dns(bad)])),
            MALFORMED,
            "{bad:?}"
        );
        assert_eq!(
            judge(&permit, &with_sans(&[dns(bad)])),
            MALFORMED,
            "{bad:?}"
        );
    }
    // A DNS name present with no DNS constraint in force is not parsed.
    assert_eq!(
        judge(
            &[nc_permit(&[mail("example.com")])],
            &with_sans(&[dns("a..b")])
        ),
        Ok(())
    );
}

#[test]
fn email_constraints_by_host_and_domain() {
    // RFC 5280 4.2.1.10 paragraph 7 as updated by RFC 9549 2.2.
    let host = [nc_permit(&[mail("example.com")])];
    let domain = [nc_permit(&[mail(".example.com")])];
    for (mailbox, on_host, on_domain) in [
        ("user@example.com", Ok(()), NOT_PERMITTED),
        ("User@EXAMPLE.Com", Ok(()), NOT_PERMITTED),
        ("user@mail.example.com", NOT_PERMITTED, Ok(())),
        ("user@a.b.example.com", NOT_PERMITTED, Ok(())),
        ("user@notexample.com", NOT_PERMITTED, NOT_PERMITTED),
        ("user@example.com.evil.org", NOT_PERMITTED, NOT_PERMITTED),
        // The last @ separates the host: a quoted local part may carry one.
        ("\"a@b\"@example.com", Ok(()), NOT_PERMITTED),
    ] {
        assert_eq!(
            judge(&host, &with_sans(&[mail(mailbox)])),
            on_host,
            "{mailbox} host"
        );
        assert_eq!(
            judge(&domain, &with_sans(&[mail(mailbox)])),
            on_domain,
            "{mailbox} domain"
        );
    }
    // Excluded host and domain forms.
    let excl = [nc_exclude(&[mail("example.com"), mail(".example.org")])];
    assert_eq!(judge(&excl, &with_sans(&[mail("a@example.com")])), EXCLUDED);
    assert_eq!(judge(&excl, &with_sans(&[mail("a@x.example.com")])), Ok(()));
    assert_eq!(
        judge(&excl, &with_sans(&[mail("a@x.example.org")])),
        EXCLUDED
    );
    assert_eq!(judge(&excl, &with_sans(&[mail("a@example.org")])), Ok(()));
    // The particular-mailbox form is gone (RFC 9549 2.2), and an empty constraint names nothing: unsupported.
    assert_eq!(
        judge(&[nc_permit(&[mail("root@example.com")])], &with_sans(&[])),
        UNSUPPORTED
    );
    assert_eq!(
        judge(&[nc_exclude(&[mail("root@example.com")])], &with_sans(&[])),
        UNSUPPORTED
    );
    assert_eq!(
        judge(&[nc_permit(&[mail("")])], &with_sans(&[])),
        UNSUPPORTED
    );
    // A mailbox with no host or no local part, or an empty label in the host, is malformed.
    for bad in [
        "nohost",
        "user@",
        "@example.com",
        "user@example..com",
        "user@example.com.",
    ] {
        assert_eq!(judge(&host, &with_sans(&[mail(bad)])), MALFORMED, "{bad:?}");
        assert_eq!(
            judge(
                &[nc_exclude(&[mail("example.com")])],
                &with_sans(&[mail(bad)])
            ),
            MALFORMED,
            "{bad:?}"
        );
    }
}

/// RFC 5280 4.2.1.6 paragraph 4: an `rfc822Name` is a `Mailbox` of RFC 5321 4.1.2 (`Local-part "@" ( Domain /
/// address-literal )`, a Dot-string or Quoted-string local part, no phrase, comment or angle brackets). A name that is
/// not one is malformed once an rfc822Name constraint applies, never read as "the host after the last at sign": the
/// x509-limbo testcase `rfc5280::nc::nc-permits-invalid-email-san` (`invalid@address@example.com` under a permitted
/// `example.com`) is the one that found it.
#[test]
fn rfc822_name_must_be_a_syntactically_valid_mailbox() {
    use certpath::name_constraints::{MatchError, rfc822_host};
    let host = [nc_permit(&[mail("example.com")])];
    let excl = [nc_exclude(&[mail("example.org")])];
    // Valid: Dot-string with every atext character class, a Quoted-string (empty, with quoted pairs, with an at sign,
    // a period or a space), a Domain and the three address-literal forms.
    for (good, host_of) in [
        ("user@example.com", "example.com"),
        ("first.last@example.com", "example.com"),
        ("a!#$%&'*+-/=?^_`{|}~9@example.com", "example.com"),
        ("\"\"@example.com", "example.com"),
        ("\"a b\"@example.com", "example.com"),
        ("\"a@b\"@example.com", "example.com"),
        ("\"a\\\"b\"@example.com", "example.com"),
        ("\"a..b\"@example.com", "example.com"),
        ("user@a-b.example.com", "a-b.example.com"),
        ("user@[192.0.2.1]", "[192.0.2.1]"),
        ("user@[IPv6:2001:db8::1]", "[IPv6:2001:db8::1]"),
        ("user@[tag:x~y]", "[tag:x~y]"),
    ] {
        assert_eq!(rfc822_host(good), Ok(host_of), "{good:?}");
    }
    // Not a Mailbox: each is malformed at the function and under a permitted and under an excluded constraint (a
    // name that cannot be parsed is not "outside" the excluded subtree).
    for bad in [
        "invalid@address@example.com",
        "a@b@example.com",
        "user@example.com@evil.org",
        "@example.com",
        "user@",
        "user",
        ".user@example.com",
        "user.@example.com",
        "us..er@example.com",
        "us er@example.com",
        "us(er)@example.com",
        "us,er@example.com",
        "us<er>@example.com",
        "User <user@example.com>",
        "<user@example.com>",
        "\"unterminated@example.com",
        "\"a\"b\"@example.com",
        "\"a\"x@example.com",
        "\"a\\\u{7f}\"@example.com",
        "\"tab\there\"@example.com",
        "\"caf\u{e9}\"@example.com",
        "caf\u{e9}@example.com",
        "user@exa_mple.com",
        "user@-example.com",
        "user@example-.com",
        "user@example.com.",
        "user@exam ple.com",
        "user@[192.0.2.256]",
        "user@[192.0.2]",
        "user@[IPv6:zz]",
        "user@[tag:]",
        "user@[:x]",
        "user@[tag:a]b]",
        "user@192.0.2.1]",
        "user@[192.0.2.1",
        "user@example.com ",
    ] {
        assert_eq!(rfc822_host(bad), Err(MatchError::Malformed), "{bad:?}");
        // An IA5String holds no octet above 0x7F: those never get as far as the name check.
        if bad.is_ascii() {
            assert_eq!(judge(&host, &with_sans(&[mail(bad)])), MALFORMED, "{bad:?}");
            assert_eq!(judge(&excl, &with_sans(&[mail(bad)])), MALFORMED, "{bad:?}");
        }
    }
    // The subject's emailAddress attribute is read the same way when there is no subjectAltName (4.2.1.10 paragraph 9).
    let bad_attr = name(&[attr(
        oids::EMAIL_ADDRESS,
        IA5,
        "invalid@address@example.com",
    )]);
    assert_eq!(judge(&host, &cert(bad_attr, &[])), MALFORMED);
}

#[test]
fn email_address_attribute_is_constrained_without_san() {
    // RFC 5280 4.2.1.10 paragraph 9: with rfc822Name constraints and no subjectAltName, the constraint applies to
    // the emailAddress attribute of the subject.
    let email_attr = |v: &str| attr(oids::EMAIL_ADDRESS, IA5, v);
    let subject = |v: &str| name(&[attr(CN, UTF8, "Person"), email_attr(v)]);
    let permit = [nc_permit(&[mail("example.com")])];
    assert_eq!(judge(&permit, &cert(subject("p@example.com"), &[])), Ok(()));
    assert_eq!(
        judge(&permit, &cert(subject("p@example.org"), &[])),
        NOT_PERMITTED
    );
    let exclude = [nc_exclude(&[mail("example.org")])];
    assert_eq!(
        judge(&exclude, &cert(subject("p@example.org"), &[])),
        EXCLUDED
    );
    assert_eq!(
        judge(&exclude, &cert(subject("p@example.com"), &[])),
        Ok(())
    );
    // A value that is not a mailbox is malformed, not skipped.
    assert_eq!(judge(&permit, &cert(subject("no-at-sign"), &[])), MALFORMED);
    // With a subjectAltName present the attribute is not constrained (the SAN is the identity), and the SAN names
    // are.
    assert_eq!(
        judge(
            &permit,
            &cert(subject("p@example.org"), &[dns("www.example.org")])
        ),
        Ok(())
    );
    assert_eq!(
        judge(
            &permit,
            &cert(subject("p@example.com"), &[mail("p@example.org")])
        ),
        NOT_PERMITTED
    );
    // With no email constraint in force the attribute is ignored.
    assert_eq!(
        judge(
            &[nc_permit(&[dns("example.com")])],
            &cert(subject("p@example.org"), &[])
        ),
        Ok(())
    );
    // Every emailAddress attribute counts, in any RDN.
    let two = name(&[email_attr("a@example.com"), email_attr("b@example.org")]);
    assert_eq!(judge(&permit, &cert(two, &[])), NOT_PERMITTED);
}

#[test]
fn uri_constraints_apply_to_the_host() {
    // RFC 5280 4.2.1.10 paragraph 6: the domain form is satisfied by host.example.com and my.host.example.com, not
    // by example.com; without the period it names a host.
    let domain = [nc_permit(&[uri(".example.com")])];
    let host = [nc_permit(&[uri("host.example.com")])];
    for (u, on_domain, on_host) in [
        ("http://host.example.com/", Ok(()), Ok(())),
        ("http://my.host.example.com/path?q#f", Ok(()), NOT_PERMITTED),
        ("http://example.com/", NOT_PERMITTED, NOT_PERMITTED),
        ("HTTP://HOST.Example.COM", Ok(()), Ok(())),
        ("https://user:pw@host.example.com:8443/x", Ok(()), Ok(())),
        ("ldap://host.example.com", Ok(()), Ok(())),
        // userinfo that looks like a permitted host does not make the real host permitted.
        (
            "http://host.example.com@evil.org/",
            NOT_PERMITTED,
            NOT_PERMITTED,
        ),
        (
            "http://evil.org/host.example.com",
            NOT_PERMITTED,
            NOT_PERMITTED,
        ),
        (
            "http://evil.org?x=host.example.com",
            NOT_PERMITTED,
            NOT_PERMITTED,
        ),
        (
            "http://evil.org#host.example.com",
            NOT_PERMITTED,
            NOT_PERMITTED,
        ),
        // No fully qualified host: rejected when a URI constraint applies.
        ("http://192.0.2.1/", MALFORMED, MALFORMED),
        ("http://[2001:db8::1]/", MALFORMED, MALFORMED),
        ("http://localhost.1/", MALFORMED, MALFORMED),
        ("mailto:user@host.example.com", MALFORMED, MALFORMED),
        ("urn:isbn:0451450523", MALFORMED, MALFORMED),
        ("/relative/path", MALFORMED, MALFORMED),
        ("http:///path", MALFORMED, MALFORMED),
        ("http://", MALFORMED, MALFORMED),
        ("http://host.example.com./", MALFORMED, MALFORMED),
        // RFC 5280 7.4 paragraph 9, RFC 3986 6.2.2.2: a percent-encoded unreserved character is the character, so
        // `%2e` is a period and `%48` an `H` (`names::uri::normalize_host`); an encoded reserved character, a
        // malformed triplet and octets that are not UTF-8 are not a name (docs/notes/idna.md).
        ("http://host%2eexample.com/", Ok(()), Ok(())),
        ("http://%48ost.example.com/", Ok(()), Ok(())),
        ("http://my.host%2Eexample.com/", Ok(()), NOT_PERMITTED),
        ("http://host%2Fexample.com/", MALFORMED, MALFORMED),
        ("http://host%zz.example.com/", MALFORMED, MALFORMED),
        ("http://%FF.host.example.com/", MALFORMED, MALFORMED),
        ("http://a@b@host.example.com/", MALFORMED, MALFORMED),
        ("http://host.example.com:80x/", MALFORMED, MALFORMED),
        ("1http://host.example.com/", MALFORMED, MALFORMED),
    ] {
        assert_eq!(
            judge(&domain, &with_sans(&[uri(u)])),
            on_domain,
            "{u} domain"
        );
        assert_eq!(judge(&host, &with_sans(&[uri(u)])), on_host, "{u} host");
    }
    // Excluded: the same host extraction.
    let excl = [nc_exclude(&[uri("bad.example.com")])];
    assert_eq!(
        judge(&excl, &with_sans(&[uri("http://BAD.example.com/x")])),
        EXCLUDED
    );
    assert_eq!(
        judge(&excl, &with_sans(&[uri("http://good.example.com/x")])),
        Ok(())
    );
    assert_eq!(
        judge(&excl, &with_sans(&[uri("http://192.0.2.1/x")])),
        MALFORMED
    );
    // With no URI constraint in force a URI is not parsed.
    assert_eq!(
        judge(
            &[nc_permit(&[dns("example.com")])],
            &with_sans(&[uri("mailto:x")])
        ),
        Ok(())
    );
    // An empty constraint, or one that names a mailbox, is unsupported.
    assert_eq!(
        judge(&[nc_permit(&[uri("")])], &with_sans(&[])),
        UNSUPPORTED
    );
    assert_eq!(
        judge(&[nc_permit(&[uri("a@b.com")])], &with_sans(&[])),
        UNSUPPORTED
    );
}

#[test]
fn ip_constraints_by_address_and_mask() {
    // RFC 5280 4.2.1.10 paragraph 12: C0 00 02 00 FF FF FF 00 is 192.0.2.0/24.
    let c = ip(&[0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00]);
    let permit = [nc_permit(std::slice::from_ref(&c))];
    assert_eq!(judge(&permit, &with_sans(&[ip(&[192, 0, 2, 0])])), Ok(()));
    assert_eq!(judge(&permit, &with_sans(&[ip(&[192, 0, 2, 255])])), Ok(()));
    assert_eq!(
        judge(&permit, &with_sans(&[ip(&[192, 0, 3, 0])])),
        NOT_PERMITTED
    );
    assert_eq!(
        judge(&permit, &with_sans(&[ip(&[193, 0, 2, 5])])),
        NOT_PERMITTED
    );
    // An IPv6 address is never within an IPv4 subtree, and the other way round.
    let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(judge(&permit, &with_sans(&[ip(&v6)])), NOT_PERMITTED);
    let mut v6c = vec![0x20, 0x01, 0x0d, 0xb8];
    v6c.extend([0u8; 12]);
    v6c.extend([0xff; 4]);
    v6c.extend([0u8; 12]);
    let permit6 = [nc_permit(&[ip(&v6c)])];
    assert_eq!(judge(&permit6, &with_sans(&[ip(&v6)])), Ok(()));
    let mut other6 = v6;
    other6[3] = 0xb9;
    assert_eq!(judge(&permit6, &with_sans(&[ip(&other6)])), NOT_PERMITTED);
    assert_eq!(
        judge(&permit6, &with_sans(&[ip(&[192, 0, 2, 1])])),
        NOT_PERMITTED
    );
    // Excluded: the family mismatch excludes nothing.
    let exclude = [nc_exclude(std::slice::from_ref(&c))];
    assert_eq!(
        judge(&exclude, &with_sans(&[ip(&[192, 0, 2, 9])])),
        EXCLUDED
    );
    assert_eq!(judge(&exclude, &with_sans(&[ip(&v6)])), Ok(()));
    assert_eq!(judge(&exclude, &with_sans(&[ip(&[192, 0, 4, 9])])), Ok(()));
    // A mask that is not a bit prefix is refused as malformed (project choice; the RFC is silent).
    let holes = ip(&[10, 0, 0, 0, 255, 0, 255, 0]);
    assert_eq!(judge(&[nc_permit(&[holes])], &with_sans(&[])), MALFORMED);
    let backwards = ip(&[10, 0, 0, 0, 0, 255, 255, 255]);
    assert_eq!(
        judge(&[nc_exclude(&[backwards])], &with_sans(&[])),
        MALFORMED
    );
    // A mask with a partial last octet: 10.0.0.0/31 holds 10.0.0.0 and 10.0.0.1.
    let slash31 = [nc_permit(&[ip(&[10, 0, 0, 0, 255, 255, 255, 254])])];
    assert_eq!(judge(&slash31, &with_sans(&[ip(&[10, 0, 0, 1])])), Ok(()));
    assert_eq!(
        judge(&slash31, &with_sans(&[ip(&[10, 0, 0, 2])])),
        NOT_PERMITTED
    );
    // The all-zero mask holds every address of the family; the all-one mask holds one.
    let all = [nc_permit(&[ip(&[0, 0, 0, 0, 0, 0, 0, 0])])];
    assert_eq!(judge(&all, &with_sans(&[ip(&[203, 0, 113, 1])])), Ok(()));
    assert_eq!(judge(&all, &with_sans(&[ip(&v6)])), NOT_PERMITTED);
    let one = [nc_permit(&[ip(&[10, 0, 0, 7, 255, 255, 255, 255])])];
    assert_eq!(judge(&one, &with_sans(&[ip(&[10, 0, 0, 7])])), Ok(()));
    assert_eq!(
        judge(&one, &with_sans(&[ip(&[10, 0, 0, 6])])),
        NOT_PERMITTED
    );
}

#[test]
fn nonzero_minimum_or_present_maximum_is_rejected() {
    // RFC 5280 4.2.1.10 paragraph 5: other values are processed or the certificate is rejected; certpath rejects,
    // for the name form that appears.
    for (min, max) in [(Some(1), None), (None, Some(0)), (Some(2), Some(3))] {
        let exts = [nc(&[subtree(&dns("example.com"), min, max)], &[])];
        assert_eq!(
            judge(&exts, &with_sans(&[dns("www.example.com")])),
            Err(Reason::NameConstraintBaseDistance),
            "{min:?} {max:?}"
        );
        // Whether the name would have been inside or outside, the form is refused.
        assert_eq!(
            judge(&exts, &with_sans(&[dns("other.org")])),
            Err(Reason::NameConstraintBaseDistance)
        );
        // A form that does not appear is unaffected.
        assert_eq!(judge(&exts, &with_sans(&[mail("a@example.com")])), Ok(()));
        assert_eq!(judge(&exts, &cert(cn("Leaf"), &[])), Ok(()));
    }
    // The same for every supported form, in excluded subtrees too, and it persists through later extensions.
    let cases: [(Vec<u8>, Vec<u8>); 5] = [
        (mail("example.com"), with_sans(&[mail("a@example.com")])),
        (uri("example.com"), with_sans(&[uri("http://example.com/")])),
        (
            ip(&[10, 0, 0, 0, 255, 0, 0, 0]),
            with_sans(&[ip(&[10, 0, 0, 1])]),
        ),
        (
            dir(&name(&[attr(ORG, UTF8, "Test")])),
            cert(name(&[attr(ORG, UTF8, "Test")]), &[]),
        ),
        (dns("example.com"), with_sans(&[dns("example.com")])),
    ];
    for (base, leaf) in cases {
        let ext_p = nc(&[subtree(&base, Some(1), None)], &[]);
        let ext_x = nc(&[], &[subtree(&base, None, Some(5))]);
        assert_eq!(
            judge(std::slice::from_ref(&ext_p), &leaf),
            Err(Reason::NameConstraintBaseDistance)
        );
        assert_eq!(
            judge(&[ext_x], &leaf),
            Err(Reason::NameConstraintBaseDistance)
        );
        let later = nc_permit(&[dns("example.org")]);
        assert_eq!(
            judge(&[ext_p, later], &leaf),
            Err(Reason::NameConstraintBaseDistance)
        );
    }
    // A zero minimum written out is refused by the decoder (DER default), so it never reaches the state.
    let explicit_zero = nc(&[subtree(&dns("example.com"), Some(0), None)], &[]);
    assert!(NameConstraints::decode(&explicit_zero, &Policy::STRICT).is_err());
}

#[test]
fn unsupported_constrained_name_forms_are_rejected() {
    // RFC 5280 4.2.1.10 paragraphs 4, 14: a constraint on a form this crate does not process, when a name of that
    // form appears in a later certificate, rejects the certificate; it is never ignored.
    let type_id = [1, 3, 6, 1, 4, 1, 99999, 1];
    let forms: [(&str, Vec<u8>); 4] = [
        ("otherName", other(&type_id)),
        ("x400Address", x400()),
        ("ediPartyName", edi()),
        ("registeredID", registered_id(&[1, 2, 3, 4])),
    ];
    for (label, form) in forms {
        for ext in [
            nc_permit(std::slice::from_ref(&form)),
            nc_exclude(std::slice::from_ref(&form)),
        ] {
            let exts = [ext];
            assert_eq!(
                judge(&exts, &with_sans(&[dns("www.example.com"), form.clone()])),
                UNSUPPORTED,
                "{label}"
            );
            // A certificate with no name of the form passes.
            assert_eq!(
                judge(&exts, &with_sans(&[dns("www.example.com")])),
                Ok(()),
                "{label}"
            );
            assert_eq!(judge(&exts, &cert(cn("Leaf"), &[])), Ok(()), "{label}");
        }
        // A constraint that did not mention the form never refuses it.
        assert_eq!(
            judge(
                &[nc_permit(&[dns("example.com")])],
                &with_sans(&[dns("www.example.com"), form.clone()])
            ),
            Ok(()),
            "{label} without a constraint"
        );
    }
    // Even a different otherName type-id is refused when an otherName constraint is in force: its semantics are not
    // defined here.
    let exts = [nc_permit(&[other(&type_id)])];
    assert_eq!(
        judge(&exts, &with_sans(&[other(&[1, 3, 6, 1, 4, 1, 99999, 2])])),
        UNSUPPORTED
    );
    // The refusal persists in the state past later extensions.
    let later = [nc_permit(&[x400()]), nc_permit(&[dns("example.com")])];
    assert_eq!(
        judge(&later, &with_sans(&[dns("example.com"), x400()])),
        UNSUPPORTED
    );
}

/// A path anchor and the intermediate that carries the constraints.
fn constrained_int(extension_value: &[u8]) -> Vec<u8> {
    Builder::new("Anchor", "Int", 1)
        .ca(None)
        .with(ext(oids::NAME_CONSTRAINTS, true, extension_value))
        .build()
}

#[test]
fn self_issued_certificates_are_skipped_except_the_target() {
    // RFC 5280 6.1.3 (b), (c): a self-issued certificate that is not the last is skipped, and its name constraints
    // (6.1.4 (g)) still take effect. The target is checked even when it is self-issued.
    let ca = constrained_int(&nc_permit(&[dns("example.com")]));
    let anchor_name = cn("Anchor");
    let spki = common::spki(9);
    let anchor = anchor_from_parts(&anchor_name, &spki);
    let leaf = Builder::new("Int", "Leaf", 4)
        .with(san(&[dns("www.example.com")]))
        .build();
    // The self-issued intermediate carries a name outside the permitted subtree and is skipped.
    let skipped = Builder::new("Int", "Int", 3)
        .ca(None)
        .with(san(&[dns("www.example.net")]))
        .build();
    let path: [&[u8]; 3] = [&ca, &skipped, &leaf];
    assert!(run(&path, &anchor, T2027, &AcceptAll).is_ok());
    // A non-self-issued intermediate with the same name is checked.
    let checked = Builder::new("Int", "Int2", 3)
        .ca(None)
        .with(san(&[dns("www.example.net")]))
        .build();
    let leaf2 = Builder::new("Int2", "Leaf", 4)
        .with(san(&[dns("www.example.com")]))
        .build();
    let path: [&[u8]; 3] = [&ca, &checked, &leaf2];
    let e = run(&path, &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::NameConstraints, 1, Reason::NameNotPermitted)
    );
    // The target is checked even when it is self-issued.
    let target = Builder::new("Int", "Int", 3)
        .with(san(&[dns("www.example.net")]))
        .build();
    let path: [&[u8]; 2] = [&ca, &target];
    let e = run(&path, &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::NameConstraints, 1, Reason::NameNotPermitted)
    );
    // A self-issued intermediate's own name constraints still apply to what follows it.
    let skipped_with_nc = Builder::new("Int", "Int", 3)
        .ca(None)
        .with(ext(
            oids::NAME_CONSTRAINTS,
            true,
            &nc_exclude(&[dns("example.com")]),
        ))
        .build();
    let path: [&[u8]; 3] = [&ca, &skipped_with_nc, &leaf];
    let e = run(&path, &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::NameConstraints, 2, Reason::NameExcluded)
    );
}

#[test]
fn validate_applies_constraints_to_later_certificates_only() {
    // A certificate's own name constraints do not constrain itself (4.2.1.10 paragraph 1: "subsequent certificates").
    let ca = Builder::new("Anchor", "Int", 1)
        .ca(None)
        .with(san(&[dns("www.example.net")]))
        .with(ext(
            oids::NAME_CONSTRAINTS,
            true,
            &nc_permit(&[dns("example.com")]),
        ))
        .build();
    let anchor_name = cn("Anchor");
    let spki = common::spki(9);
    let anchor = anchor_from_parts(&anchor_name, &spki);
    let good = Builder::new("Int", "Leaf", 4)
        .with(san(&[dns("www.example.com")]))
        .build();
    let path: [&[u8]; 2] = [&ca, &good];
    assert!(run(&path, &anchor, T2027, &AcceptAll).is_ok());
    let bad = Builder::new("Int", "Leaf", 4)
        .with(san(&[dns("www.example.net")]))
        .build();
    let path: [&[u8]; 2] = [&ca, &bad];
    let e = run(&path, &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::NameConstraints, 1, Reason::NameNotPermitted)
    );
    // Constraints accumulate down the path: the second CA narrows the first, the leaf must satisfy both.
    let ca2 = Builder::new("Int", "Int2", 5)
        .ca(None)
        .with(ext(
            oids::NAME_CONSTRAINTS,
            true,
            &nc_permit(&[dns("sub.example.com")]),
        ))
        .build();
    let leaf_ok = Builder::new("Int2", "Leaf", 4)
        .with(san(&[dns("www.sub.example.com")]))
        .build();
    let leaf_wide = Builder::new("Int2", "Leaf", 4)
        .with(san(&[dns("www.example.com")]))
        .build();
    let path: [&[u8]; 3] = [&ca, &ca2, &leaf_ok];
    assert!(run(&path, &anchor, T2027, &AcceptAll).is_ok());
    let path: [&[u8]; 3] = [&ca, &ca2, &leaf_wide];
    let e = run(&path, &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::NameConstraints, 2, Reason::NameNotPermitted)
    );
    // A name constraints extension that does not decode fails the path at step (g).
    let broken = constrained_int(&seq(&[]));
    let path: [&[u8]; 2] = [&broken, &good];
    let e = run(&path, &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::NameConstraints, 0, Reason::UndecodableExtension)
    );
    // The target's name constraints constrain nothing but must decode.
    let target_nc = Builder::new("Int", "Leaf", 4)
        .with(ext(
            oids::NAME_CONSTRAINTS,
            false,
            &nc_exclude(&[dns("www.example.com")]),
        ))
        .with(san(&[dns("www.example.com")]))
        .build();
    let path: [&[u8]; 2] = [&ca, &target_nc];
    assert!(run(&path, &anchor, T2027, &AcceptAll).is_ok());
}

#[test]
fn state_size_is_bounded() {
    // A set of subtrees past MAX_SUBTREES is refused with a typed error, not processed.
    let names: Vec<String> = (0..=MAX_SUBTREES)
        .map(|i| format!("h{i}.example.com"))
        .collect();
    let bases: Vec<Vec<u8>> = names.iter().map(|n| dns(n)).collect();
    let big = nc_exclude(&bases);
    let decoded = NameConstraints::decode(&big, &Policy::STRICT).unwrap();
    let mut s = NameConstraintState::new();
    assert_eq!(
        s.apply_extension(&decoded),
        Err(Reason::NameConstraintLimit)
    );
    // At the limit it is processed, and a second extension of the same size is refused.
    let at_limit = nc_exclude(&bases[..MAX_SUBTREES]);
    let decoded = NameConstraints::decode(&at_limit, &Policy::STRICT).unwrap();
    let mut s = NameConstraintState::new();
    assert_eq!(s.apply_extension(&decoded), Ok(()));
    assert_eq!(s.excluded_count(NameKind::Dns), MAX_SUBTREES);
    assert_eq!(
        s.apply_extension(&decoded),
        Err(Reason::NameConstraintLimit)
    );
}

// ----- differential and hostile sweeps -----

/// Every string over `alphabet` of length 0 to `max`.
fn strings(alphabet: &[char], max: usize) -> Vec<String> {
    let mut all = vec![String::new()];
    let mut layer = vec![String::new()];
    for _ in 0..max {
        let mut next = Vec::new();
        for s in &layer {
            for &c in alphabet {
                let mut t = s.clone();
                t.push(c);
                next.push(t);
            }
        }
        all.extend(next.iter().cloned());
        layer = next;
    }
    all
}

/// A name of non-empty labels, in the order of the reference's own reading of RFC 5280 4.2.1.10 paragraph 8.
fn reference_labels(s: &str) -> Option<Vec<&str>> {
    if s.is_empty() {
        return None;
    }
    let l: Vec<&str> = s.split('.').collect();
    l.iter().all(|x| !x.is_empty()).then_some(l)
}

#[test]
fn dns_and_host_matchers_agree_with_a_label_reference_on_every_short_input() {
    use certpath::name_constraints::{MatchError, dns_within, rfc822_within};
    let all = strings(&['a', 'B', '.'], 5);
    for name in &all {
        for constraint in &all {
            // dNSName.
            let expected = match reference_labels(name) {
                None => Err(MatchError::Malformed),
                Some(nl) => {
                    if constraint.is_empty() {
                        Ok(true)
                    } else if constraint.starts_with('.') {
                        Err(MatchError::Unsupported)
                    } else if let Some(cl) = reference_labels(constraint) {
                        let (nl, cl): (Vec<String>, Vec<String>) = (
                            nl.iter().map(|x| x.to_ascii_lowercase()).collect(),
                            cl.iter().map(|x| x.to_ascii_lowercase()).collect(),
                        );
                        Ok(nl.len() >= cl.len() && nl[nl.len() - cl.len()..] == cl[..])
                    } else {
                        Err(MatchError::Malformed)
                    }
                }
            };
            assert_eq!(
                dns_within(name, constraint),
                expected,
                "dns {name:?} {constraint:?}"
            );
            // rfc822Name host and domain forms, with the name as the host of a mailbox.
            let mailbox = format!("u@{name}");
            let expected = match reference_labels(name) {
                None => Err(MatchError::Malformed),
                Some(nl) => {
                    if constraint.is_empty() {
                        Err(MatchError::Unsupported)
                    } else {
                        let domain = constraint.starts_with('.');
                        let body = constraint.strip_prefix('.').unwrap_or(constraint);
                        match reference_labels(body) {
                            None => Err(MatchError::Malformed),
                            Some(cl) => {
                                let (nl, cl): (Vec<String>, Vec<String>) = (
                                    nl.iter().map(|x| x.to_ascii_lowercase()).collect(),
                                    cl.iter().map(|x| x.to_ascii_lowercase()).collect(),
                                );
                                Ok(if domain {
                                    nl.len() > cl.len() && nl[nl.len() - cl.len()..] == cl[..]
                                } else {
                                    nl == cl
                                })
                            }
                        }
                    }
                }
            };
            assert_eq!(
                rfc822_within(&mailbox, constraint),
                expected,
                "email {mailbox:?} {constraint:?}"
            );
        }
    }
}

/// A deterministic xorshift generator: the sweeps need no external randomness.
struct Xs(u64);
impl Xs {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

#[test]
fn ip_containment_agrees_with_a_bit_by_bit_reference() {
    use certpath::name_constraints::{MatchError, ip_within};
    let mut rng = Xs(0x9E37_79B9_7F4A_7C15);
    let bit = |bytes: &[u8], i: usize| (bytes[i / 8] >> (7 - i % 8)) & 1;
    for round in 0..6000 {
        let len = if round % 2 == 0 { 4 } else { 16 };
        let prefix = rng.below(len * 8 + 1);
        let base: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[0]).collect();
        // Half the time make the address share the base's prefix, so the "within" side is exercised.
        let mut address: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[1]).collect();
        if round % 3 != 0 {
            for i in 0..prefix {
                let b = bit(&base, i);
                address[i / 8] = (address[i / 8] & !(0x80 >> (i % 8))) | (b << (7 - i % 8));
            }
        }
        let mut mask = vec![0u8; len];
        for i in 0..prefix {
            mask[i / 8] |= 0x80 >> (i % 8);
        }
        let constraint = [base.clone(), mask.clone()].concat();
        let expected = (0..prefix).all(|i| bit(&address, i) == bit(&base, i));
        assert_eq!(ip_within(&address, &constraint), Ok(expected), "{round}");
        // The other family is never within.
        let other_len = if len == 4 { 16 } else { 4 };
        assert_eq!(ip_within(&vec![0; other_len], &constraint), Ok(false));
        // A mask with a hole, when the prefix leaves room for one, is malformed.
        if prefix + 2 < len * 8 {
            let mut holey = mask.clone();
            let i = prefix + 1;
            holey[i / 8] |= 0x80 >> (i % 8);
            let c = [base, holey].concat();
            assert_eq!(
                ip_within(&address, &c),
                Err(MatchError::Malformed),
                "{round}"
            );
        }
    }
}

#[test]
fn hostile_text_never_panics_and_hosts_stay_inside_their_alphabet() {
    use certpath::name_constraints::{
        dns_within, rfc822_host, rfc822_names_equal, rfc822_within, uri_host, uri_within,
    };
    let alphabet: Vec<char> = "ab1.-_@:/?#[]%*\0 \u{e9}\u{202e}xn--".chars().collect();
    let mut rng = Xs(0x1234_5678_9ABC_DEF1);
    for _ in 0..30_000 {
        let len = rng.below(14);
        let a: String = (0..len)
            .map(|_| alphabet[rng.below(alphabet.len())])
            .collect();
        let b: String = (0..rng.below(8))
            .map(|_| alphabet[rng.below(alphabet.len())])
            .collect();
        let r = std::panic::catch_unwind(|| {
            let _ = dns_within(&a, &b);
            let _ = rfc822_within(&a, &b);
            let _ = rfc822_names_equal(&a, &b);
            let _ = uri_within(&a, &b);
            if let Ok(h) = uri_host(&a) {
                assert!(a.contains(h), "{a:?} {h:?}");
                assert!(
                    !h.contains(['/', '?', '#', '@', ':', '[', ']', '%', '\0', ' ']),
                    "{a:?} {h:?}"
                );
                assert!(
                    !h.ends_with('.') && !h.starts_with('.') && !h.contains(".."),
                    "{a:?} {h:?}"
                );
                assert!(
                    h.rsplit('.')
                        .next()
                        .unwrap()
                        .bytes()
                        .any(|c| !c.is_ascii_digit()),
                    "{a:?} {h:?}"
                );
            }
            if let Ok(h) = rfc822_host(&a) {
                assert!(
                    a.ends_with(h) && a[..a.len() - h.len()].ends_with('@'),
                    "{a:?} {h:?}"
                );
            }
        });
        assert!(r.is_ok(), "panicked on {a:?} {b:?}");
    }
}

#[test]
fn corrupted_paths_with_name_constraints_fail_closed_without_panicking() {
    // A path whose CA constrains every supported form and whose leaf names one of each.
    let constraints = nc(
        &[
            plain(&dns("example.com")),
            plain(&mail("example.com")),
            plain(&uri(".example.com")),
            plain(&ip(&[192, 0, 2, 0, 255, 255, 255, 0])),
            plain(&dir(&name(&[attr(COUNTRY, PRINTABLE, "US")]))),
        ],
        &[
            plain(&dns("bad.example.com")),
            plain(&ip(&[192, 0, 2, 128, 255, 255, 255, 128])),
        ],
    );
    let ca = constrained_int(&constraints);
    let anchor_name = cn("Anchor");
    let spki = common::spki(9);
    let anchor = anchor_from_parts(&anchor_name, &spki);
    let mut b = Builder::new("Int", "Leaf", 4);
    b.subject = name(&[attr(COUNTRY, PRINTABLE, "US"), attr(CN, UTF8, "leaf")]);
    let leaf = b
        .with(san(&[
            dns("www.example.com"),
            mail("u@example.com"),
            uri("http://a.example.com/x"),
            ip(&[192, 0, 2, 5]),
            dir(&name(&[attr(COUNTRY, PRINTABLE, "US")])),
            other(&[1, 3, 6, 1, 4, 1, 99999, 3]),
        ]))
        .build();
    // The whole path is refused only for the otherName (no constraint on it: accepted).
    let path: [&[u8]; 2] = [&ca, &leaf];
    assert!(run(&path, &anchor, T2027, &AcceptAll).is_ok());
    let mut tried = 0usize;
    for (which, original) in [&ca, &leaf].into_iter().enumerate() {
        let mut variants: Vec<Vec<u8>> = Vec::new();
        for i in 0..original.len() {
            for flip in [0xFFu8, 0x01, 0x80] {
                let mut v = original.clone();
                v[i] ^= flip;
                variants.push(v);
            }
            variants.push(original[..i].to_vec());
        }
        for v in variants {
            let (a, l) = if which == 0 { (&v, &leaf) } else { (&ca, &v) };
            let r = std::panic::catch_unwind(|| {
                let path: [&[u8]; 2] = [a, l];
                run(&path, &anchor, T2027, &AcceptAll).map(|_| ())
            });
            assert!(r.is_ok(), "panic corrupting certificate {which}");
            tried += 1;
        }
    }
    assert!(tried > 1000, "{tried}");
}

#[test]
fn many_names_against_many_subtrees_finish() {
    // 1 500 names against 512 excluded subtrees and 512 permitted ones: the work is names times subtrees and bounded by
    // MAX_SUBTREES on the constraint side.
    let excluded: Vec<Vec<u8>> = (0..MAX_SUBTREES)
        .map(|i| dns(&format!("x{i}.bad")))
        .collect();
    let permitted: Vec<Vec<u8>> = (0..MAX_SUBTREES)
        .map(|i| dns(&format!("p{i}.example")))
        .collect();
    let exts = [nc_permit(&permitted), nc_exclude(&excluded)];
    let names: Vec<Vec<u8>> = (0..1500)
        .map(|i| dns(&format!("h{i}.p{}.example", i % MAX_SUBTREES)))
        .collect();
    assert_eq!(judge(&exts, &with_sans(&names)), Ok(()));
    let mut with_bad = names.clone();
    with_bad.push(dns("www.x511.bad"));
    assert_eq!(judge(&exts, &with_sans(&with_bad)), NOT_PERMITTED);
}

/// The OpenSSL oracle fixtures: `tests/data/chains/gen-nc.sh` built them and `oracle-nc.txt` holds `openssl verify`
/// of every leaf, run once (docs/notes/oracles.md). certpath's verdict must be the oracle's.
#[test]
fn openssl_name_constraint_chains_agree_with_the_oracle() {
    let (root, ca) = (fixture("nc-root"), fixture("nc-ca"));
    let anchor = anchor_of(&root);
    let oracle = std::fs::read_to_string(format!(
        "{}/tests/data/chains/oracle-nc.txt",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut seen = 0;
    for line in oracle.lines() {
        let (leaf_name, verdict) = line.split_once(": ").unwrap();
        let leaf = fixture(leaf_name);
        let path: [&[u8]; 2] = [&ca, &leaf];
        let got = run(&path, &anchor, T2027, &table_for(&root, &path));
        let openssl_ok = verdict.trim_end().ends_with(": OK");
        assert_eq!(
            got.is_ok(),
            openssl_ok,
            "{leaf_name}: openssl said {verdict:?}, certpath said {got:?}"
        );
        seen += 1;
    }
    assert_eq!(seen, 14);
    // Where OpenSSL rejects, certpath names the step and the reason of the form.
    let reason = |leaf: &str| {
        let leaf = fixture(leaf);
        let path: [&[u8]; 2] = [&ca, &leaf];
        let e: Error = run(&path, &anchor, T2027, &table_for(&root, &path)).unwrap_err();
        (e.step, e.index, e.reason)
    };
    let nc = Step::NameConstraints;
    assert_eq!(
        reason("nc-leaf-dns-other"),
        (nc, 1, Reason::NameNotPermitted)
    );
    assert_eq!(
        reason("nc-leaf-dns-excluded"),
        (nc, 1, Reason::NameExcluded)
    );
    assert_eq!(
        reason("nc-leaf-ip-outside"),
        (nc, 1, Reason::NameNotPermitted)
    );
    assert_eq!(reason("nc-leaf-ip-excluded"), (nc, 1, Reason::NameExcluded));
    assert_eq!(
        reason("nc-leaf-email-sub"),
        (nc, 1, Reason::NameNotPermitted)
    );
    assert_eq!(
        reason("nc-leaf-uri-bare"),
        (nc, 1, Reason::NameNotPermitted)
    );
    assert_eq!(reason("nc-leaf-uri-ip"), (nc, 1, Reason::NameMalformed));
    assert_eq!(
        reason("nc-leaf-dn-other"),
        (nc, 1, Reason::NameNotPermitted)
    );
}

/// PKITS 4.13 (name constraints): the cases of `tests/data/pkits_nc_cases.tsv` with the corpus extracted. Skips
/// without `CERTPATH_PKITS_DIR`.
#[test]
fn pkits_4_13_name_constraints() {
    let Some(dir) = pkits::corpus() else { return };
    let tsv = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/pkits_nc_cases.tsv");
    let results = pkits::run_all(&dir, std::path::Path::new(tsv), &AcceptAll, |_| false);
    let wrong: Vec<String> = results
        .iter()
        .filter(|(c, got)| got.is_ok() != c.expect_valid)
        .map(|(c, got)| {
            format!(
                "{} {}: expected valid={} got {got:?}",
                c.id, c.title, c.expect_valid
            )
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {} differ:\n{}",
        wrong.len(),
        results.len(),
        wrong.join("\n")
    );
    assert_eq!(results.len(), 38);
}

/// An `otherName` of type `id-on-SmtpUTF8Mailbox` (RFC 9598 3, `id-on` is 1.3.6.1.5.5.7.8) whose value is the
/// `UTF8String` `mailbox`.
fn smtp(mailbox: &str) -> Vec<u8> {
    smtp_raw(&tlv(UTF8, mailbox.as_bytes()))
}
/// The same type with `value` as the element inside the explicit `[0]`.
fn smtp_raw(value: &[u8]) -> Vec<u8> {
    tlv(
        0xa0,
        &cat(&[&oid(&[1, 3, 6, 1, 5, 5, 7, 8, 9]), &tlv(0xa0, value)]),
    )
}

/// RFC 9598 6: the rfc822Name constraints of 4.2.1.10 (host and domain forms) cover an `SmtpUTF8Mailbox`
/// subjectAltName by its domain part, the local part (which holds non-ASCII text) being stripped. Both name forms are
/// tested against the same constraints; a constraint on the otherName itself is still an unsupported form.
#[test]
fn smtp_utf8_mailbox_is_constrained_like_email() {
    let student = "\u{5B66}\u{751F}"; // the local part of RFC 9598 figure 1
    let at = |host: &str| format!("{student}@{host}");
    let host_form = [nc_permit(&[mail("example.com")])];
    // Host form: every mailbox at the host, and no other host or subdomain (RFC 9598 6 paragraph 3).
    assert_eq!(
        judge(&host_form, &with_sans(&[smtp(&at("example.com"))])),
        Ok(())
    );
    assert_eq!(
        judge(&host_form, &with_sans(&[smtp(&at("EXAMPLE.com"))])),
        Ok(()),
        "domain labels are lower-cased before the comparison"
    );
    assert_eq!(
        judge(&host_form, &with_sans(&[smtp(&at("sub.example.com"))])),
        NOT_PERMITTED
    );
    assert_eq!(
        judge(&host_form, &with_sans(&[smtp(&at("example.org"))])),
        NOT_PERMITTED
    );
    // Domain form: the subdomains and not the bare host.
    let domain_form = [nc_permit(&[mail(".example.com")])];
    assert_eq!(
        judge(&domain_form, &with_sans(&[smtp(&at("sub.example.com"))])),
        Ok(())
    );
    assert_eq!(
        judge(&domain_form, &with_sans(&[smtp(&at("example.com"))])),
        NOT_PERMITTED
    );
    // Excluded subtrees apply, and excluded wins over permitted.
    let excluded = [nc_exclude(&[mail("example.com")])];
    assert_eq!(
        judge(&excluded, &with_sans(&[smtp(&at("example.com"))])),
        EXCLUDED
    );
    assert_eq!(
        judge(&excluded, &with_sans(&[smtp(&at("example.org"))])),
        Ok(())
    );
    let both = [
        nc_permit(&[mail(".example.com")]),
        nc_exclude(&[mail("bad.example.com")]),
    ];
    assert_eq!(
        judge(&both, &with_sans(&[smtp(&at("bad.example.com"))])),
        EXCLUDED
    );
    // The A-label domain of RFC 9598 figure 1, case 2.
    let alabel = [nc_permit(&[mail("xn--pss25c.example.com")])];
    assert_eq!(
        judge(&alabel, &with_sans(&[smtp(&at("xn--pss25c.example.com"))])),
        Ok(())
    );
    // A U-label domain is not an SmtpUTF8Mailbox (3 paragraph 4): malformed once an email constraint applies.
    assert_eq!(
        judge(&host_form, &with_sans(&[smtp(&at("\u{533B}.example.com"))])),
        MALFORMED
    );
    // The host is what follows the last `@`: a quoted local part may carry one.
    let quoted = "\"\u{5B66}@\u{751F}\"@example.com";
    assert_eq!(judge(&host_form, &with_sans(&[smtp(quoted)])), Ok(()));
    // Not a mailbox, or a value that is not a UTF8String: malformed, never a pass, under an email constraint.
    for bad in ["no-at-sign", "@example.com", "\u{5B66}@", "\u{5B66}@a..b"] {
        assert_eq!(
            judge(&host_form, &with_sans(&[smtp(bad)])),
            MALFORMED,
            "{bad:?}"
        );
    }
    let printable = smtp_raw(&tlv(PRINTABLE, b"student@example.com"));
    assert_eq!(judge(&host_form, &with_sans(&[printable])), MALFORMED);
    let empty = smtp_raw(&tlv(UTF8, b""));
    assert_eq!(judge(&host_form, &with_sans(&[empty])), MALFORMED);
    // Without an email constraint the name is not examined, and a DNS constraint is no email constraint.
    let dns_only = [nc_permit(&[dns("example.com")])];
    assert_eq!(
        judge(
            &dns_only,
            &with_sans(&[dns("a.example.com"), smtp(&at("example.org"))])
        ),
        Ok(())
    );
    assert_eq!(judge(&[], &with_sans(&[smtp("no-at-sign")])), Ok(()));
    // An rfc822Name and an SmtpUTF8Mailbox are two names under one constraint: each is tested.
    assert_eq!(
        judge(
            &host_form,
            &with_sans(&[mail("student@example.com"), smtp(&at("example.com"))])
        ),
        Ok(())
    );
    assert_eq!(
        judge(
            &host_form,
            &with_sans(&[mail("student@example.com"), smtp(&at("example.org"))])
        ),
        NOT_PERMITTED
    );
    assert_eq!(
        judge(
            &host_form,
            &with_sans(&[mail("student@example.org"), smtp(&at("example.com"))])
        ),
        NOT_PERMITTED
    );
    // An email subtree with a minimum is not processed: the name is refused, as an rfc822Name is.
    let distance = [nc(&[subtree(&mail("example.com"), Some(1), None)], &[])];
    assert_eq!(
        judge(&distance, &with_sans(&[smtp(&at("example.com"))])),
        Err(Reason::NameConstraintBaseDistance)
    );
    // A constraint on the otherName itself keeps being an unsupported form (its semantics are not defined here), and
    // an SmtpUTF8Mailbox name is then refused with every other otherName.
    let on_other_name = [nc_permit(&[smtp(&at("example.com"))])];
    assert_eq!(
        judge(&on_other_name, &with_sans(&[smtp(&at("example.com"))])),
        UNSUPPORTED
    );
    assert_eq!(
        judge(&on_other_name, &with_sans(&[dns("example.com")])),
        Ok(())
    );
    // The value of any other otherName type is not an email address.
    let other_type = tlv(
        0xa0,
        &cat(&[
            &oid(&[1, 3, 6, 1, 4, 1, 99999, 5]),
            &tlv(
                0xa0,
                &tlv(UTF8, format!("{student}@example.org").as_bytes()),
            ),
        ]),
    );
    assert_eq!(judge(&host_form, &with_sans(&[other_type])), Ok(()));
}
