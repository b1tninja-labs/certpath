//! URLs and the addresses a certificate may make the client connect to: RFC 3986 syntax and reference resolution
//! (5.2.2, 5.4), the userinfo rule of RFC 9110 4.2.4, and the special-purpose address registries of RFC 6890.

#![allow(clippy::too_many_lines)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use certpath_fetch::addr::is_global;
use certpath_fetch::url::{Host, Scheme, Url, UrlError};

fn parse(s: &str) -> Url {
    Url::parse(s).unwrap_or_else(|e| panic!("{s}: {e:?}"))
}

#[test]
fn urls_are_parsed_normalized_and_refused_by_the_rules() {
    let u = parse("HTTP://Crl.Example.COM:80/a/./b/../c.crl?x=1#frag");
    assert_eq!(u.scheme(), Scheme::Http);
    assert_eq!(u.host(), &Host::Name("crl.example.com".to_owned()));
    assert_eq!(u.port(), 80);
    assert_eq!(u.path(), "/a/c.crl");
    assert_eq!(u.query(), Some("x=1"));
    assert_eq!(u.text(), "http://crl.example.com/a/c.crl?x=1");
    assert_eq!(u.authority(), "crl.example.com");
    assert_eq!(u.request_target(), "/a/c.crl?x=1");
    // The empty path of an http URL is "/" (RFC 9112 3.2.1 paragraph 3), a non-default port is kept.
    let u = parse("https://ocsp.example:8443");
    assert_eq!((u.scheme(), u.port(), u.path()), (Scheme::Https, 8443, "/"));
    assert_eq!(u.authority(), "ocsp.example:8443");
    assert_eq!(parse("https://ocsp.example:443/").port(), 443);
    // IP literals.
    assert_eq!(
        parse("http://192.0.2.7/x").host(),
        &Host::V4(Ipv4Addr::new(192, 0, 2, 7))
    );
    let v6 = parse("http://[2001:db8::1]:8080/x");
    assert_eq!(v6.host(), &Host::V6("2001:db8::1".parse().unwrap()));
    assert_eq!(v6.authority(), "[2001:db8::1]:8080");
    // An internationalized host is an A-label (RFC 5280 7.4 with RFC 9549 2.3, IDNA2008).
    assert_eq!(
        parse("http://b%C3%BCcher.example/").host(),
        &Host::Name("xn--bcher-kva.example".to_owned())
    );
    // Refusals.
    assert_eq!(
        Url::parse("ldap://ldap.example/cn=CA"),
        Err(UrlError::Scheme)
    );
    assert_eq!(Url::parse("ftp://ftp.example/x.crl"), Err(UrlError::Scheme));
    assert_eq!(Url::parse("file:///etc/passwd"), Err(UrlError::Scheme));
    // userinfo is an error (RFC 9110 4.2.4 paragraph 4), whether or not it hides the real host.
    assert_eq!(
        Url::parse("http://user:pw@crl.example/x"),
        Err(UrlError::UserInfo)
    );
    assert_eq!(
        Url::parse("http://crl.example@evil.example/x"),
        Err(UrlError::UserInfo)
    );
    assert_eq!(Url::parse("http:///x"), Err(UrlError::NoHost));
    assert_eq!(Url::parse("http://h:0/x"), Err(UrlError::Port));
    assert_eq!(Url::parse("http://h:65536/x"), Err(UrlError::Port));
    assert!(matches!(
        Url::parse("http://h/a b"),
        Err(UrlError::Syntax(_))
    ));
    assert!(matches!(
        Url::parse("http://h/\r\nX: y"),
        Err(UrlError::Syntax(_))
    ));
    assert!(matches!(
        Url::parse("not a url"),
        Err(UrlError::Syntax(_) | UrlError::Scheme)
    ));
    assert!(matches!(
        Url::parse(&format!("http://h/{}", "a".repeat(9000))),
        Err(UrlError::Syntax(_))
    ));
}

#[test]
fn locations_are_resolved_as_rfc_3986_5_4_says() {
    let base = parse("http://a/b/c/d;p?q");
    // RFC 3986 5.4.1 and 5.4.2; the fragments are dropped (never sent), and "//g" has the path "/" of an http URL.
    let cases = [
        ("g", "http://a/b/c/g"),
        ("./g", "http://a/b/c/g"),
        ("g/", "http://a/b/c/g/"),
        ("/g", "http://a/g"),
        ("//g", "http://g/"),
        ("?y", "http://a/b/c/d;p?y"),
        ("g?y", "http://a/b/c/g?y"),
        ("#s", "http://a/b/c/d;p?q"),
        ("g#s", "http://a/b/c/g"),
        ("g?y#s", "http://a/b/c/g?y"),
        (";x", "http://a/b/c/;x"),
        ("g;x", "http://a/b/c/g;x"),
        ("g;x?y#s", "http://a/b/c/g;x?y"),
        ("", "http://a/b/c/d;p?q"),
        (".", "http://a/b/c/"),
        ("./", "http://a/b/c/"),
        ("..", "http://a/b/"),
        ("../", "http://a/b/"),
        ("../g", "http://a/b/g"),
        ("../..", "http://a/"),
        ("../../", "http://a/"),
        ("../../g", "http://a/g"),
        ("../../../g", "http://a/g"),
        ("../../../../g", "http://a/g"),
        ("/./g", "http://a/g"),
        ("/../g", "http://a/g"),
        ("g.", "http://a/b/c/g."),
        (".g", "http://a/b/c/.g"),
        ("g..", "http://a/b/c/g.."),
        ("..g", "http://a/b/c/..g"),
        ("./../g", "http://a/b/g"),
        ("./g/.", "http://a/b/c/g/"),
        ("g/./h", "http://a/b/c/g/h"),
        ("g/../h", "http://a/b/c/h"),
        ("g;x=1/./y", "http://a/b/c/g;x=1/y"),
        ("g;x=1/../y", "http://a/b/c/y"),
        ("g?y/./x", "http://a/b/c/g?y/./x"),
        ("g?y/../x", "http://a/b/c/g?y/../x"),
        ("g#s/./x", "http://a/b/c/g"),
        ("g#s/../x", "http://a/b/c/g"),
    ];
    for (reference, want) in cases {
        let got = base
            .resolve(reference)
            .unwrap_or_else(|e| panic!("{reference:?}: {e:?}"));
        assert_eq!(got.text(), want, "{reference:?}");
    }
    // A reference with a scheme is absolute: another scheme of ours is taken, "g:h" is not a URL of ours, and the
    // strict reading of "http:g" is refused.
    assert_eq!(
        base.resolve("https://z.example/x").unwrap().text(),
        "https://z.example/x"
    );
    assert!(base.resolve("g:h").is_err());
    assert!(base.resolve("http:g").is_err());
    // The base with an empty path ("/" for http) merges as RFC 5.2.3 says.
    let root = parse("http://a");
    assert_eq!(root.resolve("g").unwrap().text(), "http://a/g");
    // A reference with a space or a control character is no reference.
    assert_eq!(base.resolve("g h"), Err(UrlError::Reference));
    assert_eq!(base.resolve("g\r\nHost: x"), Err(UrlError::Reference));
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v6(s: &str) -> IpAddr {
    IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
}

#[test]
fn only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables() {
    // RFC 6890 2.2.2: every IPv4 block whose Global value is False, at both ends and inside.
    let refused_v4 = [
        v4(0, 0, 0, 0),
        v4(0, 255, 255, 255),
        v4(10, 0, 0, 1),
        v4(10, 255, 255, 255),
        v4(100, 64, 0, 1),
        v4(100, 127, 255, 255),
        v4(127, 0, 0, 1),
        v4(127, 255, 255, 254),
        v4(169, 254, 169, 254),
        v4(172, 16, 0, 1),
        v4(172, 31, 255, 255),
        v4(192, 0, 0, 8),
        v4(192, 0, 2, 1),
        v4(192, 88, 99, 1),
        v4(192, 168, 1, 1),
        v4(198, 18, 0, 1),
        v4(198, 19, 255, 255),
        v4(198, 51, 100, 7),
        v4(203, 0, 113, 7),
        v4(224, 0, 0, 1),
        v4(239, 255, 255, 250),
        v4(240, 0, 0, 1),
        v4(255, 255, 255, 255),
    ];
    for ip in refused_v4 {
        assert!(!is_global(ip), "{ip}");
    }
    // And the neighbours just outside each block are global.
    let global_v4 = [
        v4(1, 1, 1, 1),
        v4(8, 8, 8, 8),
        v4(9, 255, 255, 255),
        v4(11, 0, 0, 1),
        v4(100, 63, 255, 255),
        v4(100, 128, 0, 1),
        v4(126, 255, 255, 255),
        v4(128, 0, 0, 1),
        v4(169, 253, 255, 255),
        v4(169, 255, 0, 1),
        v4(172, 15, 255, 255),
        v4(172, 32, 0, 1),
        v4(192, 0, 1, 1),
        v4(192, 0, 3, 1),
        v4(192, 167, 255, 255),
        v4(192, 169, 0, 1),
        v4(198, 17, 255, 255),
        v4(198, 20, 0, 1),
        v4(198, 51, 99, 255),
        v4(198, 51, 101, 1),
        v4(203, 0, 112, 255),
        v4(203, 0, 114, 1),
        v4(223, 255, 255, 255),
    ];
    for ip in global_v4 {
        assert!(is_global(ip), "{ip}");
    }
    // RFC 6890 2.2.3.
    let refused_v6 = [
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.1.2.3",
        "::ffff:169.254.169.254",
        "64:ff9b::7f00:1",
        "64:ff9b::a00:1",
        "100::1",
        "2001::1",
        "2001:1ff:ffff::1",
        "2001:1::1",
        "2001:2::1",
        "2001:10::1",
        "2001:db8::1",
        "2002:7f00:1::1",
        "2002:a00:1::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "febf::1",
        "ff02::1",
        "ff00::",
        "fec0::1",
        "3fff::1",
        "3fff:fff:ffff::1",
        "4000::1",
        "e000::1",
    ];
    for s in refused_v6 {
        assert!(!is_global(v6(s)), "{s}");
    }
    let global_v6 = [
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "2001:200::1",
        "2a00::1",
        "2002:808:808::1",
        "64:ff9b::808:808",
        "::ffff:8.8.8.8",
        "3fff:1000::1",
    ];
    for s in global_v6 {
        assert!(is_global(v6(s)), "{s}");
    }
}
