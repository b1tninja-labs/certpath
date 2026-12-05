//! `http` and `https` URLs, for a client that follows the pointers of certificates: parsed through
//! [`certpath::names::uri`] (RFC 3986 syntax, RFC 5280 7.4 normalization, IDNA2008 hosts as A-labels), resolved
//! against a base as RFC 3986 5.2.2 says, and refused when they carry userinfo (RFC 9110 4.2.4: "treat its presence
//! as an error").

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use certpath::names::uri;

/// The two schemes this client speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// `http`, port 80 (RFC 9110 4.2.1).
    Http,
    /// `https`, port 443 (RFC 9110 4.2.2).
    Https,
}

impl Scheme {
    /// The text of the scheme.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    /// The default port.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// What kind of URI is one that this client does not fetch: the other schemes RFC 5280 names for CRLs (4.2.1.13
/// paragraph 5) and CA information (4.2.2.1), told apart so a caller can say which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsupportedScheme {
    /// `ldap` (RFC 4516 3). Not fetched: `docs/notes/fetch.md` has the decision and the plan.
    Ldap,
    /// `ftp`. Never fetched.
    Ftp,
    /// Anything else (`file`, `data`, `gopher`, no scheme at all).
    Other,
}

/// The scheme of `uri`, read as text up to the first colon and compared without regard to case. It does not parse the
/// rest: it is for naming why [`Url::parse`] answered [`UrlError::Scheme`].
#[must_use]
pub fn unsupported_scheme(uri: &str) -> UnsupportedScheme {
    let scheme = uri.split_once(':').map_or("", |(s, _)| s);
    if scheme.eq_ignore_ascii_case("ldap") {
        UnsupportedScheme::Ldap
    } else if scheme.eq_ignore_ascii_case("ftp") {
        UnsupportedScheme::Ftp
    } else {
        UnsupportedScheme::Other
    }
}

/// The host of a URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    /// A registered name, lower case, internationalized names as A-labels. It may still be the text of an address in
    /// a form `getaddrinfo` reads (`2130706433`): the address check is made on what the name resolves to.
    Name(String),
    /// A dotted-decimal IPv4 address.
    V4(Ipv4Addr),
    /// A bracketed IPv6 address (no zone identifier).
    V6(Ipv6Addr),
}

/// Why a string is not a URL this client will fetch. Never carries the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UrlError {
    /// Not a URI of the generic syntax, or too long (the reason is the core's).
    Syntax(uri::Error),
    /// The scheme is not `http` or `https`.
    Scheme,
    /// The authority holds userinfo.
    UserInfo,
    /// There is no host.
    NoHost,
    /// The port does not fit 16 bits or is 0.
    Port,
    /// A relative reference that cannot be resolved (no base, or the result is not a URL of this kind).
    Reference,
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax(_) => "not a URI of the generic syntax",
            Self::Scheme => "the scheme is not http or https",
            Self::UserInfo => "the URL holds userinfo",
            Self::NoHost => "the URL has no host",
            Self::Port => "the port is not valid",
            Self::Reference => "the reference cannot be resolved",
        })
    }
}

impl std::error::Error for UrlError {}

/// An absolute `http` or `https` URL, normalized, without its fragment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    scheme: Scheme,
    host: Host,
    port: u16,
    path: String,
    query: Option<String>,
}

impl Url {
    /// Parse an absolute URL.
    ///
    /// # Errors
    /// [`UrlError`]: a string that is no URI, another scheme, userinfo, no host, a bad port.
    pub fn parse(text: &str) -> Result<Self, UrlError> {
        let normal = uri::normalize(text).map_err(UrlError::Syntax)?;
        let (scheme, rest) = normal.split_once("://").ok_or(UrlError::Scheme)?;
        let scheme = match scheme {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            _ => return Err(UrlError::Scheme),
        };
        let rest = rest.split_once('#').map_or(rest, |(a, _)| a);
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.contains('@') {
            return Err(UrlError::UserInfo);
        }
        let (host_text, port_text) = if authority.starts_with('[') {
            let close = authority.find(']').ok_or(UrlError::NoHost)?;
            let after = &authority[close + 1..];
            (&authority[..=close], after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        if host_text.is_empty() {
            return Err(UrlError::NoHost);
        }
        let port = match port_text {
            None | Some("") => scheme.default_port(),
            Some(p) => match p.parse::<u16>() {
                Ok(0) | Err(_) => return Err(UrlError::Port),
                Ok(n) => n,
            },
        };
        let host = if let Some(inner) = host_text
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
        {
            Host::V6(inner.parse().map_err(|_| UrlError::NoHost)?)
        } else if let Ok(v4) = host_text.parse::<Ipv4Addr>() {
            Host::V4(v4)
        } else {
            Host::Name(host_text.to_owned())
        };
        let (path, query) = match tail.split_once('?') {
            Some((p, q)) => (p, Some(q.to_owned())),
            None => (tail, None),
        };
        Ok(Self {
            scheme,
            host,
            port,
            path: if path.is_empty() {
                "/".to_owned()
            } else {
                path.to_owned()
            },
            query,
        })
    }

    /// Resolve a URI reference against this URL (RFC 3986 5.2.2, with the merge of 5.2.3), for a `Location` field
    /// (RFC 9110 10.2.2). The fragment is dropped: it is never sent.
    ///
    /// # Errors
    /// [`UrlError`] when the result is not an `http` or `https` URL.
    pub fn resolve(&self, reference: &str) -> Result<Self, UrlError> {
        let reference = reference.split_once('#').map_or(reference, |(a, _)| a);
        if reference.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(UrlError::Reference);
        }
        if has_scheme(reference) {
            return Self::parse(reference);
        }
        let origin = self.origin();
        if let Some(rest) = reference.strip_prefix("//") {
            return Self::parse(&format!("{}://{rest}", self.scheme.as_str()));
        }
        let (path, query) = match reference.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (reference, None),
        };
        let text = if path.is_empty() {
            // The reference is empty or only a query: the base path, and the base query unless there is one.
            let q = query.or(self.query.as_deref());
            match q {
                Some(q) => format!("{origin}{}?{q}", self.path),
                None => format!("{origin}{}", self.path),
            }
        } else if path.starts_with('/') {
            match query {
                Some(q) => format!("{origin}{path}?{q}"),
                None => format!("{origin}{path}"),
            }
        } else {
            // 5.2.3: the reference path appended to all but the last segment of the base path (the base has an
            // authority here and its path is never empty).
            let cut = self.path.rfind('/').map_or(0, |i| i + 1);
            let merged = format!("{}{path}", &self.path[..cut]);
            match query {
                Some(q) => format!("{origin}{merged}?{q}"),
                None => format!("{origin}{merged}"),
            }
        };
        Self::parse(&text)
    }

    fn origin(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.authority())
    }

    /// The scheme.
    #[must_use]
    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The host.
    #[must_use]
    pub const fn host(&self) -> &Host {
        &self.host
    }

    /// The port, the scheme's default when the URL has none.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The path (never empty), as normalized.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The query without its `?`, if there is one.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// The host text: a name, a dotted address, or a bracketed IPv6 address.
    #[must_use]
    pub fn host_text(&self) -> String {
        match &self.host {
            Host::Name(n) => n.clone(),
            Host::V4(a) => a.to_string(),
            Host::V6(a) => format!("[{a}]"),
        }
    }

    /// The authority a `Host` field carries (RFC 9112 3.2 paragraph 5): the host, and the port unless it is the
    /// scheme's default.
    #[must_use]
    pub fn authority(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host_text()
        } else {
            format!("{}:{}", self.host_text(), self.port)
        }
    }

    /// The request target of RFC 9112 3.2.1 (`origin-form`): the path and the query.
    #[must_use]
    pub fn request_target(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{q}", self.path),
            None => self.path.clone(),
        }
    }

    /// The normalized text of the URL, the key of a cache.
    #[must_use]
    pub fn text(&self) -> String {
        format!("{}{}", self.origin(), self.request_target())
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

/// `scheme ":"` at the start of a reference (RFC 3986 3.1: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )) before any
/// `/`, `?` or `#`.
fn has_scheme(reference: &str) -> bool {
    let end = reference.find([':', '/', '?', '#']).unwrap_or(0);
    if reference.as_bytes().get(end) != Some(&b':') || end == 0 {
        return false;
    }
    let s = &reference[..end];
    s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}
