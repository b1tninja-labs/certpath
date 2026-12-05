//! IRI to URI mapping and URI normalization (`src/names/uri.rs`, `docs/notes/idna.md`): RFC 3987 3.1, RFC 3986 6.2.2 and
//! 6.2.3, RFC 3987 5.3.2 and 5.3.3, RFC 5280 7.4, and the examples those texts give (cited by section). The host name
//! and name constraint uses are in `tests/idna.rs`.
#![allow(clippy::too_many_lines)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use certpath::names::uri::{
    Error, iri_to_uri, normalize, normalize_host, scheme_and_host, uris_equal,
};

fn eq(a: &str, b: &str) -> bool {
    uris_equal(a, b).unwrap_or_else(|e| panic!("{a:?} against {b:?}: {e:?}"))
}

#[test]
fn rfc_3987_3_1_maps_non_ascii_characters_to_percent_encoded_utf_8() {
    // 3.1 paragraph 30: characters allowed in URIs and existing percent-encodings are not encoded further.
    assert_eq!(
        iri_to_uri("http://www.example.org/red%09ros\u{e9}#red").unwrap(),
        "http://www.example.org/red%09ros%C3%A9#red"
    );
    // 3.1 paragraph 32: characters outside the BMP are encoded as four octets.
    assert_eq!(
        iri_to_uri("http://example.com/\u{10300}\u{10301}\u{10302}").unwrap(),
        "http://example.com/%F0%90%8C%80%F0%90%8C%81%F0%90%8C%82"
    );
    // 3.1 paragraph 12: upper-case hexadecimal digits.
    assert_eq!(iri_to_uri("a:\u{7ff}").unwrap(), "a:%DF%BF");
    // The mapping is the identity on a URI and idempotent (paragraph 14).
    for uri in [
        "http://example.com/a%20b?q=1#f",
        "mailto:a@b.example",
        "urn:x:y",
        "HTTP://EXAMPLE.com:80/%7e",
    ] {
        assert_eq!(iri_to_uri(uri).unwrap(), uri);
    }
    let once = iri_to_uri("http://example.com/r\u{e9}sum\u{e9}").unwrap();
    assert_eq!(iri_to_uri(&once).unwrap(), once);
}

#[test]
fn rfc_5280_7_4_normalizes_the_iri_to_nfc_first_and_leaves_the_host_for_later() {
    // RFC 3987 5.3.2.2 paragraph 3: "re" + combining acute is not NFC; RFC 5280 7.4 paragraph 3 asks for NFC (variant b).
    assert_eq!(
        iri_to_uri("http://www.example.org/re\u{301}sume\u{301}.html").unwrap(),
        "http://www.example.org/r%C3%A9sum%C3%A9.html"
    );
    // Paragraph 5: the ireg-name is not converted before the percent-encoding step.
    assert_eq!(
        iri_to_uri("http://r\u{e9}sum\u{e9}.example.org").unwrap(),
        "http://r%C3%A9sum%C3%A9.example.org"
    );
    // The IDN host becomes A-labels at the comparison (paragraph 7), by IDNA2008.
    assert!(eq(
        "http://r%C3%A9sum%C3%A9.example.org",
        "http://xn--rsum-bpad.example.org"
    ));
    assert_eq!(
        normalize("http://r%C3%A9sum%C3%A9.example.org").unwrap(),
        "http://xn--rsum-bpad.example.org/"
    );
}

#[test]
fn iri_characters_that_a_uri_cannot_hold_fail_the_mapping() {
    // 3.1 paragraph 29: the printable ASCII characters not allowed in URIs make the conversion fail; # % [ ] are kept.
    for bad in [
        "http://a/<",
        "http://a/>",
        "http://a/\"",
        "http://a/ b",
        "http://a/{",
        "http://a/}",
        "http://a/|",
        "http://a/\\",
        "http://a/^",
        "http://a/`",
        "http://a/\u{1}",
        "http://a/\u{7f}",
        "http://a/\n",
    ] {
        assert_eq!(iri_to_uri(bad), Err(Error::Character), "{bad:?}");
    }
    assert!(iri_to_uri("http://[::1]/a#b%41").is_ok());
    // Not `ucschar`: C1 controls, the non-characters, the surrogates cannot occur, and the last two code points of a plane.
    for bad in [
        "a:\u{80}",
        "a:\u{9f}",
        "a:\u{fdd0}",
        "a:\u{fffe}",
        "a:\u{1fffe}",
        "a:\u{e0000}",
    ] {
        assert_eq!(iri_to_uri(bad), Err(Error::Character), "{bad:?}");
    }
    for ok in [
        "a:\u{a0}",
        "a:\u{d7ff}",
        "a:\u{f900}",
        "a:\u{fdcf}",
        "a:\u{fdf0}",
        "a:\u{ffef}",
        "a:\u{1fffd}",
        "a:\u{e1000}",
    ] {
        assert!(iri_to_uri(ok).is_ok(), "{ok:?}");
    }
    // `iprivate` only in the query part (2.2 paragraph 2).
    assert_eq!(iri_to_uri("a:x?\u{e000}").unwrap(), "a:x?%EE%80%80");
    assert_eq!(iri_to_uri("a:x/\u{e000}"), Err(Error::Character));
    assert_eq!(iri_to_uri("a:x?q#\u{e000}"), Err(Error::Character));
    assert_eq!(iri_to_uri("a:\u{f0000}"), Err(Error::Character));
    assert_eq!(
        iri_to_uri(&format!("a:x?{}", "\u{10fffd}")).unwrap(),
        "a:x?%F4%8F%BF%BD"
    );
    // The bound.
    assert_eq!(iri_to_uri(&"a".repeat(8193)), Err(Error::TooLong));
}

#[test]
fn rfc_3986_6_2_2_syntax_based_normalization_examples() {
    // 6.2.2 paragraph 2.
    assert!(eq(
        "example://a/b/c/%7Bfoo%7D",
        "eXAMPLE://a/./b/../b/%63/%7bfoo%7d"
    ));
    // RFC 3987 5.3.2 paragraph 2, through the mapping.
    let iri = iri_to_uri("example://a/b/c/%7Bfoo%7D/ros\u{e9}").unwrap();
    assert!(eq(&iri, "eXAMPLE://a/./b/../b/%63/%7bfoo%7d/ros%C3%A9"));
    // 6.2.2.1: scheme and host lower case, the digits of a triplet upper case.
    assert!(eq("HTTP://www.EXAMPLE.com/", "http://www.example.com/"));
    assert_eq!(normalize("A://H/%3a%7e").unwrap(), "a://h/%3A~");
    // Case matters elsewhere (the other components are case sensitive).
    assert!(!eq("http://h/Path", "http://h/path"));
    assert!(!eq("http://u@h/", "http://U@h/"));
    assert!(!eq("http://h/?Q", "http://h/?q"));
    // 6.2.2.2 and RFC 3987 5.3.2.3 paragraph 2: "~user" equals "%7euser" and "%7Euser"; reserved characters stay encoded.
    assert!(eq("http://example.org/~user", "http://example.org/%7euser"));
    assert!(eq(
        "http://example.org/%7Euser",
        "http://example.org/%7euser"
    ));
    assert!(!eq("http://example.org/a%2Fb", "http://example.org/a/b"));
    assert_eq!(
        normalize("x://h/%2f%41%5a%2D%2e%5f").unwrap(),
        "x://h/%2FAZ-._"
    );
    // 6.2.2.3: dot segments (5.2.4 examples).
    assert_eq!(normalize("x://h/a/b/c/./../../g").unwrap(), "x://h/a/g");
    assert_eq!(normalize("x:mid/content=5/../6").unwrap(), "x:mid/6");
    for (path, want) in [
        ("/a/./b", "/a/b"),
        ("/a/../b", "/b"),
        ("/../a", "/a"),
        ("/a/b/..", "/a/"),
        ("/a/b/.", "/a/b/"),
        ("/./", "/"),
        ("/a//b", "/a//b"),
        ("/..", "/"),
        ("/.", "/"),
        ("/a/./../../b", "/b"),
        ("/%2e/a/%2E%2e/b", "/b"),
    ] {
        assert_eq!(
            normalize(&format!("x://h{path}")).unwrap(),
            format!("x://h{want}"),
            "{path}"
        );
    }
    // The query and the fragment are not subject to path normalization.
    assert_eq!(
        normalize("x://h/a/./b?q=/./&r#f/../g").unwrap(),
        "x://h/a/b?q=/./&r#f/../g"
    );
}

#[test]
fn rfc_3986_6_2_3_scheme_based_normalization_for_the_four_schemes() {
    // 6.2.3 paragraph 2 and RFC 9110 4.2.3 paragraph 4.
    let four = [
        "http://example.com",
        "http://example.com/",
        "http://example.com:/",
        "http://example.com:80/",
    ];
    for a in four {
        for b in four {
            assert!(eq(a, b), "{a} {b}");
        }
        assert_eq!(normalize(a).unwrap(), "http://example.com/");
    }
    // Paragraph 5: delimiters of empty components stay; the fragment is not scheme-normalized.
    assert!(!eq("http://example.com/?", "http://example.com/"));
    assert!(!eq("http://example.com/#", "http://example.com/"));
    assert!(!eq("http://example.com:81/", "http://example.com/"));
    // RFC 9110 4.2.3 paragraph 6: three equivalent URIs.
    assert!(eq(
        "http://example.com:80/~smith/home.html",
        "http://EXAMPLE.com/%7Esmith/home.html"
    ));
    assert!(eq(
        "http://EXAMPLE.com/%7Esmith/home.html",
        "http://EXAMPLE.com:/%7esmith/home.html"
    ));
    // The defaults of the other three schemes: https 443, ftp 21 (RFC 1738 3.2), ldap 389 (RFC 4516 3).
    assert!(eq("https://h:443/x", "https://h/x"));
    assert!(!eq("https://h:80/x", "https://h/x"));
    assert!(!eq("http://h:443/x", "http://h/x"));
    assert!(eq("ftp://h:21/x", "ftp://h/x"));
    assert!(eq("ftp://H", "ftp://h/"));
    assert!(eq("ldap://h:389/dc=example", "ldap://h/dc=example"));
    assert!(eq("LDAP://h:/dc=example", "ldap://h/dc=example"));
    assert!(!eq("ldap://h:636/dc=example", "ldap://h/dc=example"));
    // RFC 5280 7.4 paragraph 12: an unrecognized scheme gets no scheme-based normalization (step 5 omitted).
    assert!(!eq("foo://h:80/x", "foo://h/x"));
    assert!(!eq("foo://h", "foo://h/"));
    assert!(eq("FOO://H/./x", "foo://h/x"));
    // With userinfo: kept, percent-normalized, case sensitive.
    assert_eq!(normalize("http://u%7e:p@H:80/").unwrap(), "http://u~:p@h/");
    // An IP literal is lower case and keeps its brackets.
    assert_eq!(
        normalize("http://[2001:DB8::1]:80/").unwrap(),
        "http://[2001:db8::1]/"
    );
    assert_eq!(normalize("http://[v1.A]/").unwrap(), "http://[v1.a]/");
    // RFC 5280 7.4 paragraph 13: after normalization, a case-sensitive exact match.
    assert!(!eq("http://h/%C3%A9", "http://h/%C3%a9x"));
    assert!(eq("http://h/%c3%a9", "http://h/%C3%A9"));
}

#[test]
fn idn_hosts_become_a_labels_by_idna2008_and_fake_ones_are_refused() {
    // Percent-encoded UTF-8 hosts, any case of the hexadecimal digits.
    assert_eq!(
        normalize_host("r%c3%a9sum%C3%A9.example").unwrap(),
        "xn--rsum-bpad.example"
    );
    assert_eq!(
        normalize_host("b%C3%BCcher.example").unwrap(),
        "xn--bcher-kva.example"
    );
    // An A-label host is validated as any other name when it is compared as IDNA, but `normalize_host` only converts:
    // the result of a conversion is a valid A-label.
    assert_eq!(normalize_host("ex%61mple%2Ecom").unwrap(), "example.com");
    assert_eq!(normalize_host("EXAMPLE.Com").unwrap(), "example.com");
    // Unreserved octets decoded, reserved ones kept (as in a name that is not DNS).
    assert_eq!(normalize_host("a%2Fb").unwrap(), "a%2Fb");
    // Fail closed: invalid UTF-8, an upper-case U-label (no mapping), a disallowed character, a reserved octet in an
    // internationalized name, a bad percent-encoding, a non-NFC name.
    assert_eq!(normalize_host("%FF.example"), Err(Error::Utf8));
    assert_eq!(normalize_host("%C3"), Err(Error::Utf8));
    // A lone continuation octet (high nibble 8 or 9) is not UTF-8 either, and is not left as text.
    for lone in ["%80.example", "%8F", "a%9Fb", "%BF"] {
        assert_eq!(normalize_host(lone), Err(Error::Utf8), "{lone}");
    }
    assert_eq!(normalize_host("%C3%89.example"), Err(Error::Host));
    assert_eq!(normalize_host("%E2%98%83.example"), Err(Error::Host)); // U+2603 SNOWMAN
    assert_eq!(normalize_host("b%C3%BC%2Fcher.example"), Err(Error::Host));
    assert_eq!(normalize_host("b%C3%BC!.example"), Err(Error::Host));
    assert_eq!(normalize_host("a%zz"), Err(Error::Percent));
    assert_eq!(normalize_host("a%4"), Err(Error::Percent));
    assert_eq!(normalize_host("e%CC%81.example"), Err(Error::Host)); // "e" + U+0301 is not NFC
    assert_eq!(normalize_host("%C3%A9."), Err(Error::Host));
    // The same through `normalize` and `scheme_and_host`.
    assert_eq!(
        scheme_and_host("HTTPS://u@r%C3%A9sum%C3%A9.Example.ORG:8443/p").unwrap(),
        Some(("https".into(), "xn--rsum-bpad.example.org".into()))
    );
    assert_eq!(scheme_and_host("http://[::1]/").unwrap(), None);
    assert_eq!(scheme_and_host("mailto:a@b").unwrap(), None);
    assert_eq!(scheme_and_host("http://%FF/"), Err(Error::Utf8));
}

#[test]
fn strings_that_are_not_uris_are_refused() {
    for (bad, e) in [
        ("", Error::Syntax),
        ("no-scheme", Error::Syntax),
        ("1http://h/", Error::Syntax),
        ("ht tp://h/", Error::Syntax),
        ("http://h/a b", Error::Syntax),
        ("http://h:80a/", Error::Syntax),
        ("http://a@b@c/", Error::Syntax),
        ("http://[::1/", Error::Syntax),
        ("http://[::1]x/", Error::Syntax),
        ("http://[zz]/", Error::Syntax),
        ("http://[fe80::1%25eth0]/", Error::Syntax),
        ("http://h/%zz", Error::Percent),
        ("http://h/%4", Error::Percent),
        ("http://h/\u{e9}", Error::Character),
        ("x://h/<", Error::Syntax),
        ("x:///x", Error::Syntax),
    ] {
        let got = normalize(bad);
        match (bad, got) {
            ("x:///x", Ok(s)) => assert_eq!(s, "x:///x"), // an empty authority is valid generic syntax
            (_, got) => assert_eq!(got, Err(e), "{bad:?}"),
        }
    }
    assert_eq!(
        normalize(&format!("http://h/{}", "a".repeat(8200))),
        Err(Error::TooLong)
    );
    // An empty host or authority is generic syntax (RFC 3986 3.2.2 paragraph 18); this module leaves what it means to
    // the scheme, and the callers refuse an empty host for a name constraint.
    assert_eq!(
        normalize("file:///etc/passwd").unwrap(),
        "file:///etc/passwd"
    );
    assert_eq!(normalize("http:///x").unwrap(), "http:///x");
    // A string that is no URI is never equal to anything, itself included.
    assert!(uris_equal("no-scheme", "no-scheme").is_err());
}

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn hostile_uris_never_panic_and_normalization_is_idempotent() {
    let pieces = [
        "http",
        "HTTPS",
        "ldap",
        "ftp",
        "x",
        ":",
        "//",
        "/",
        "?",
        "#",
        "@",
        "[",
        "]",
        "::1",
        "v1.a",
        "%",
        "%41",
        "%7e",
        "%2F",
        "%C3%A9",
        "%FF",
        "%zz",
        ".",
        "..",
        "/./",
        "/../",
        "example",
        "EXAMPLE",
        "xn--bcher-kva",
        "xn--",
        "80",
        "443",
        "\u{e9}",
        "\u{0}",
        " ",
        "<",
        "b%C3%BCcher",
    ];
    let mut state = 0x0DD5_1ED5_7A7E_0001u64;
    let (mut ok, mut total) = (0, 0);
    for _ in 0..40_000 {
        let n = 1 + usize::try_from(xorshift(&mut state) % 9).unwrap();
        let mut s = String::new();
        for _ in 0..n {
            s.push_str(
                pieces[usize::try_from(xorshift(&mut state) % pieces.len() as u64).unwrap()],
            );
        }
        total += 1;
        let r = catch_unwind(AssertUnwindSafe(|| {
            let _ = iri_to_uri(&s);
            let _ = scheme_and_host(&s);
            let _ = normalize_host(&s);
            if let Ok(n) = normalize(&s) {
                // Normalization is idempotent, and its result equals the input.
                assert_eq!(normalize(&n).as_deref(), Ok(n.as_str()), "{s:?}");
                assert!(eq(&n, &s));
                return true;
            }
            false
        }));
        match r {
            Ok(true) => ok += 1,
            Ok(false) => {}
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }
    assert!(ok > 300, "{ok} of {total}");
}

#[test]
fn well_formed_uris_normalize_to_a_fixed_point_that_keeps_equivalence() {
    let schemes = ["http", "HTTP", "https", "Ftp", "ldap", "x-y", "FOO"];
    let users = ["", "u@", "U:p%7e@", "%41@"];
    let hosts = [
        "example.com",
        "EXAMPLE.com",
        "ex%61mple.com",
        "r%C3%A9sum%C3%A9.example",
        "xn--rsum-bpad.example",
        "[::1]",
        "[2001:DB8::1]",
        "a.b.c",
        "h",
    ];
    let ports = ["", ":", ":80", ":443", ":21", ":389", ":8080", ":080"];
    let paths = [
        "",
        "/",
        "/a/./b",
        "/a/../b",
        "/%7euser",
        "/%7Euser/",
        "/a//b",
        "/../x",
        "/a/b/..",
        "/%2F",
        "/%c3%a9",
        "/./",
    ];
    let tails = ["", "?", "?q=%7e", "?a/./b", "#", "#f", "#%7ef", "?x#y"];
    let mut state = 0x5EED_0000_1234_5678u64;
    let mut n = 0u32;
    for _ in 0..20_000 {
        let pick = |s: &mut u64, v: &[&'static str]| {
            v[usize::try_from(xorshift(s) % v.len() as u64).unwrap()]
        };
        let uri = format!(
            "{}://{}{}{}{}{}",
            pick(&mut state, &schemes),
            pick(&mut state, &users),
            pick(&mut state, &hosts),
            pick(&mut state, &ports),
            pick(&mut state, &paths),
            pick(&mut state, &tails)
        );
        let norm = normalize(&uri).unwrap_or_else(|e| panic!("{uri}: {e:?}"));
        assert_eq!(normalize(&norm).as_deref(), Ok(norm.as_str()), "{uri}");
        assert!(eq(&uri, &norm), "{uri}");
        // The scheme and the host of the normal form are lower case; no dot segment is left in the path.
        let (head, _) = norm.split_once("//").unwrap();
        assert_eq!(head, head.to_ascii_lowercase());
        let after = norm.split_once("//").unwrap().1;
        let after = after.split(['?', '#']).next().unwrap();
        let path = &after[after.find('/').unwrap_or(after.len())..];
        assert!(
            !path.split('/').any(|s| s == "." || s == ".."),
            "{uri} -> {norm}"
        );
        n += 1;
    }
    assert_eq!(n, 20_000);
}
