//! A minimal HTTP/1.1 client over `std::net::TcpStream` (RFC 9112 for the message syntax, RFC 9110 for the semantics).
//!
//! It does one thing: `GET` or `POST` a small body to a URL taken from a certificate and read the answer, under hard
//! limits, because the server is chosen by whoever issued the certificate and is not trusted.
//!
//! * Requests carry `Host`, `Accept`, `Accept-Encoding: identity` and `Connection: close` (RFC 9112 3.2, 9110 12.5.3):
//!   one request per connection, no persistent connections, no cookies, no authentication, no proxies, no
//!   `Expect`, no conditional requests.
//! * The status line and the header section are read as octets (RFC 9112 2.2), with a hard limit on their size and on
//!   the number of fields; a bare CR, a bare LF, a control character, whitespace before the colon, a field line that
//!   starts the section with whitespace, and a status line that is not `HTTP/1.0` or `HTTP/1.1` are refused. An
//!   obsolete line fold is replaced by one space (RFC 9112 5.2 paragraph 6).
//! * The body length follows RFC 9112 6.3: `Content-Length` with `Transfer-Encoding` is refused (paragraph 3), several
//!   `Content-Length` values must agree (paragraph 5), `chunked` is decoded (7.1, with overflow-safe sizes and a cap
//!   on the whole body) and any other transfer coding is refused, a response with neither is delimited by the close
//!   of the connection. A body larger than the limit is refused before it is read when its length is declared, and as
//!   soon as it grows past it otherwise. A `Content-Encoding` other than `identity` is refused.
//! * Every wait is bounded: the connect, each read and write, and the whole exchange (a server that sends one octet
//!   at a time stops at the total deadline).
//! * Redirects (RFC 9110 15.4) are followed at most [`Limits::max_redirects`] times (5), never to a URL already
//!   visited, to the same scheme or, when the caller allows it, from `http` to `https`; never from `https` to `http`.
//!   A `POST` is followed only for 307 and 308, which keep the method.
//! * The addresses the host resolves to must all be globally reachable ([`crate::addr`]) unless the caller allows
//!   otherwise, and every redirect target is checked the same way.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::addr::is_global;
use crate::url::{Host, Scheme, Url, UrlError};

/// A connected byte stream with read and write timeouts: a `TcpStream`, or a TLS layer over one.
pub trait Stream: Read + Write {
    /// Bound the next reads. `None` removes the bound.
    ///
    /// # Errors
    /// The operating system refuses.
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;

    /// Bound the next writes.
    ///
    /// # Errors
    /// The operating system refuses.
    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
}

impl Stream for TcpStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }
}

/// How a host name becomes addresses. The default is the system's (`getaddrinfo`).
pub trait Resolver {
    /// The addresses of `host` at `port`.
    ///
    /// # Errors
    /// The name does not resolve.
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// The operating system's resolver.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        Ok((host, port).to_socket_addrs()?.collect())
    }
}

/// The TLS layer for `https` URLs, given the connected socket and the host name to authenticate. The caller decides
/// trust inside it (`crate::https` builds one over tlskit with a caller-supplied authenticator).
pub trait TlsConnector {
    /// Run the handshake over `tcp` within `timeout` and return the secured stream.
    ///
    /// # Errors
    /// The handshake failed or the peer is not trusted.
    fn connect(&self, host: &str, tcp: TcpStream, timeout: Duration)
    -> io::Result<Box<dyn Stream>>;
}

/// The hard limits of an exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The status line and the header section together, in octets (default 16 KiB).
    pub max_head: usize,
    /// The number of header fields (default 64), trailer fields of a chunked body included.
    pub max_headers: usize,
    /// The body, after the transfer coding (default 16 MiB; the callers lower it per request).
    pub max_body: usize,
    /// Redirects followed (default 5).
    pub max_redirects: u8,
    /// One connection attempt (default 10 s).
    pub connect_timeout: Duration,
    /// One read or write (default 10 s).
    pub io_timeout: Duration,
    /// The whole exchange, redirects included (default 30 s).
    pub total_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_head: 16 * 1024,
            max_headers: 64,
            max_body: 16 * 1024 * 1024,
            max_redirects: 5,
            connect_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(10),
            total_timeout: Duration::from_secs(30),
        }
    }
}

/// Which redirects are followed (RFC 9110 15.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Redirects {
    /// None: a redirect is an error.
    Refuse,
    /// To the same scheme only. The default.
    #[default]
    SameScheme,
    /// To the same scheme, or from `http` to `https`. Never from `https` to `http`.
    AllowUpgrade,
}

/// The client's settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// The hard limits.
    pub limits: Limits,
    /// Which redirects to follow.
    pub redirects: Redirects,
    /// Connect to addresses that are not globally reachable (loopback, private, link-local, ...). `false` by default:
    /// see [`crate::addr`].
    pub allow_non_global: bool,
    /// The `User-Agent` field value.
    pub user_agent: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            redirects: Redirects::default(),
            allow_non_global: false,
            user_agent: concat!("certpath-fetch/", env!("CARGO_PKG_VERSION")).to_owned(),
        }
    }
}

/// The request method: the two this client has a use for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`, with a body.
    Post,
}

/// One request.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The method.
    pub method: Method,
    /// The target.
    pub url: &'a Url,
    /// The `Accept` field value (a media type the caller can read).
    pub accept: &'a str,
    /// The `Content-Type` of a `POST` body.
    pub content_type: Option<&'a str>,
    /// The body of a `POST`.
    pub body: &'a [u8],
    /// A lower body limit for this request than [`Limits::max_body`].
    pub max_body: Option<usize>,
}

impl<'a> Request<'a> {
    /// A `GET` of `url`.
    #[must_use]
    pub const fn get(url: &'a Url, accept: &'a str) -> Self {
        Self {
            method: Method::Get,
            url,
            accept,
            content_type: None,
            body: &[],
            max_body: None,
        }
    }

    /// A `POST` of `body`.
    #[must_use]
    pub const fn post(
        url: &'a Url,
        accept: &'a str,
        content_type: &'a str,
        body: &'a [u8],
    ) -> Self {
        Self {
            method: Method::Post,
            url,
            accept,
            content_type: Some(content_type),
            body,
            max_body: None,
        }
    }

    /// The same request with a lower body limit.
    #[must_use]
    pub const fn with_max_body(mut self, max_body: usize) -> Self {
        self.max_body = Some(max_body);
        self
    }
}

/// A final response (not a redirect that was followed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The header fields in the order received; names are lower case, values have no leading or trailing whitespace.
    pub headers: Vec<(String, String)>,
    /// The body, the transfer coding removed.
    pub body: Vec<u8>,
    /// The URL that answered (after any redirect).
    pub url: Url,
    /// How many redirects were followed.
    pub redirects: u8,
}

impl Response {
    /// The value of the first field named `name` (lower case).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The media type of `Content-Type` without parameters, lower case (RFC 9110 8.3.1: the type and subtype are
    /// case-insensitive), or `None` when the field is absent or is not `type/subtype`.
    #[must_use]
    pub fn media_type(&self) -> Option<String> {
        let v = self.header("content-type")?;
        let essence = v.split(';').next().unwrap_or("").trim();
        let (t, s) = essence.split_once('/')?;
        let token = |x: &str| !x.is_empty() && x.bytes().all(is_tchar);
        (token(t) && token(s)).then(|| essence.to_ascii_lowercase())
    }
}

/// Why an exchange failed. Nothing in it copies what the server sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpError {
    /// The URL (or a `Location`) is not usable.
    Url(UrlError),
    /// The name did not resolve, or resolved to nothing.
    Resolve,
    /// An address the host resolves to is not globally reachable, and [`Config::allow_non_global`] is false.
    NotGlobal,
    /// No address accepted the connection.
    Connect(ErrorKind),
    /// `https` and no [`TlsConnector`] was given.
    HttpsUnavailable,
    /// The TLS handshake failed.
    Tls(ErrorKind),
    /// A time limit passed: a connect, a read, a write, or the whole exchange.
    Timeout,
    /// The socket failed.
    Io(ErrorKind),
    /// The server closed the connection before the message was complete.
    Truncated,
    /// The status line is not `HTTP/1.0` or `HTTP/1.1`, a three-digit code and a reason.
    BadStatusLine,
    /// A header field, or the framing of the head, is not valid (bare CR or LF, a control character, whitespace before
    /// the colon, a fold with nothing to fold into, an empty name).
    BadHeader,
    /// The status line and header section are longer than [`Limits::max_head`].
    HeadTooLarge,
    /// More fields than [`Limits::max_headers`].
    TooManyHeaders,
    /// `Content-Length` is not a number, the values disagree, or it comes with `Transfer-Encoding`.
    BadFraming,
    /// A transfer coding other than `chunked`.
    UnsupportedTransferCoding,
    /// A `Content-Encoding` other than `identity`.
    UnsupportedContentEncoding,
    /// The chunked coding is malformed: a size that is not hexadecimal or overflows, a missing CRLF, a line too long.
    BadChunk,
    /// The body is larger than the limit.
    BodyTooLarge,
    /// A redirect the policy does not allow (none allowed, `https` to `http`, `http` to `https` not allowed, a
    /// `POST` redirected by a status that would change the method).
    RedirectRefused,
    /// A `Location` that is missing, repeated or not a URI reference.
    BadLocation,
    /// More redirects than [`Limits::max_redirects`].
    TooManyRedirects,
    /// A redirect to a URL already visited.
    RedirectLoop,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Url(_) => "the URL is not usable",
            Self::Resolve => "the host name did not resolve",
            Self::NotGlobal => "the host is not at a globally reachable address",
            Self::Connect(_) => "no address accepted the connection",
            Self::HttpsUnavailable => "https needs a TLS connector",
            Self::Tls(_) => "the TLS handshake failed",
            Self::Timeout => "a time limit passed",
            Self::Io(_) => "the socket failed",
            Self::Truncated => "the connection closed before the message was complete",
            Self::BadStatusLine => "the status line is not valid",
            Self::BadHeader => "a header field is not valid",
            Self::HeadTooLarge => "the header section is too large",
            Self::TooManyHeaders => "too many header fields",
            Self::BadFraming => "the message framing is not valid",
            Self::UnsupportedTransferCoding => "an unsupported transfer coding",
            Self::UnsupportedContentEncoding => "an unsupported content coding",
            Self::BadChunk => "the chunked coding is malformed",
            Self::BodyTooLarge => "the body is larger than the limit",
            Self::RedirectRefused => "the redirect is not allowed",
            Self::BadLocation => "the Location field is not usable",
            Self::TooManyRedirects => "too many redirects",
            Self::RedirectLoop => "a redirect loop",
        })
    }
}

impl std::error::Error for HttpError {}

impl From<UrlError> for HttpError {
    fn from(e: UrlError) -> Self {
        Self::Url(e)
    }
}

/// The client.
pub struct Client {
    config: Config,
    resolver: Box<dyn Resolver>,
    tls: Option<Box<dyn TlsConnector>>,
    filter: Option<AddressFilter>,
}

/// A caller's rule for which addresses may be connected to.
pub type AddressFilter = Box<dyn Fn(IpAddr) -> bool>;

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("config", &self.config)
            .field("https", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

type Exchange = (u16, Vec<(String, String)>, Vec<u8>);

impl Client {
    /// A client with the system resolver and no TLS.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            config,
            resolver: Box::new(SystemResolver),
            tls: None,
            filter: None,
        }
    }

    /// Decide which addresses may be connected to, instead of [`Config::allow_non_global`] and the global-address rule:
    /// every address a name resolves to must satisfy `filter`. For a caller that has to reach one internal CA host
    /// and nothing else.
    #[must_use]
    pub fn with_address_filter(mut self, filter: AddressFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Use another resolver (a test's, or a caller's own policy).
    #[must_use]
    pub fn with_resolver(mut self, resolver: Box<dyn Resolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Allow `https` URLs, secured by `tls`.
    #[must_use]
    pub fn with_tls(mut self, tls: Box<dyn TlsConnector>) -> Self {
        self.tls = Some(tls);
        self
    }

    /// The settings.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// Send `request` and read the final response, following redirects as [`Config::redirects`] allows. Any status is
    /// a response; the caller looks at it.
    ///
    /// # Errors
    /// [`HttpError`].
    pub fn send(&self, request: &Request<'_>) -> Result<Response, HttpError> {
        let limits = &self.config.limits;
        let deadline = Instant::now() + limits.total_timeout;
        let max_body = request
            .max_body
            .map_or(limits.max_body, |m| m.min(limits.max_body));
        let mut url = request.url.clone();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        seen.insert(url.text());
        let mut redirects = 0u8;
        loop {
            let current = Request {
                url: &url,
                ..*request
            };
            let (status, headers, body) = self.exchange(&current, deadline, max_body)?;
            let response = Response {
                status,
                headers,
                body,
                url: url.clone(),
                redirects,
            };
            if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            // A redirect. A POST is repeated only when the status keeps the method (RFC 9110 15.4.8, 15.4.9).
            if request.method == Method::Post && !matches!(status, 307 | 308) {
                return Err(HttpError::RedirectRefused);
            }
            if self.config.redirects == Redirects::Refuse {
                return Err(HttpError::RedirectRefused);
            }
            let mut locations = response.headers.iter().filter(|(n, _)| n == "location");
            let (Some((_, location)), None) = (locations.next(), locations.next()) else {
                return Err(HttpError::BadLocation);
            };
            let next = url.resolve(location).map_err(|_| HttpError::BadLocation)?;
            match (url.scheme(), next.scheme(), self.config.redirects) {
                (a, b, _) if a == b => {}
                (Scheme::Http, Scheme::Https, Redirects::AllowUpgrade) => {}
                _ => return Err(HttpError::RedirectRefused),
            }
            if redirects >= limits.max_redirects {
                return Err(HttpError::TooManyRedirects);
            }
            if !seen.insert(next.text()) {
                return Err(HttpError::RedirectLoop);
            }
            redirects += 1;
            url = next;
        }
    }

    fn connect(&self, url: &Url, deadline: Instant) -> Result<Box<dyn Stream>, HttpError> {
        let limits = &self.config.limits;
        if url.scheme() == Scheme::Https && self.tls.is_none() {
            return Err(HttpError::HttpsUnavailable);
        }
        let addrs: Vec<SocketAddr> = match url.host() {
            Host::V4(a) => vec![SocketAddr::new(IpAddr::V4(*a), url.port())],
            Host::V6(a) => vec![SocketAddr::new(IpAddr::V6(*a), url.port())],
            Host::Name(n) => self
                .resolver
                .resolve(n, url.port())
                .map_err(|_| HttpError::Resolve)?,
        };
        if addrs.is_empty() {
            return Err(HttpError::Resolve);
        }
        // Every address, not the one that will be tried: a name with one public and one private address is refused.
        let permitted = |ip: IpAddr| match &self.filter {
            Some(f) => f(ip),
            None => self.config.allow_non_global || is_global(ip),
        };
        if addrs.iter().any(|a| !permitted(a.ip())) {
            return Err(HttpError::NotGlobal);
        }
        let mut last = ErrorKind::NotFound;
        for addr in addrs {
            let left = remaining(deadline)?;
            match TcpStream::connect_timeout(&addr, left.min(limits.connect_timeout)) {
                Ok(tcp) => {
                    let _ = tcp.set_nodelay(true);
                    return match (&self.tls, url.scheme()) {
                        (Some(tls), Scheme::Https) => tls
                            .connect(&url.host_text(), tcp, remaining(deadline)?)
                            .map_err(|e| {
                                if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                                    HttpError::Timeout
                                } else {
                                    HttpError::Tls(e.kind())
                                }
                            }),
                        _ => Ok(Box::new(tcp)),
                    };
                }
                Err(e) => last = e.kind(),
            }
        }
        if matches!(last, ErrorKind::TimedOut | ErrorKind::WouldBlock) {
            return Err(HttpError::Timeout);
        }
        Err(HttpError::Connect(last))
    }

    /// One request and its final (non-interim) response head and body.
    fn exchange(
        &self,
        request: &Request<'_>,
        deadline: Instant,
        max_body: usize,
    ) -> Result<Exchange, HttpError> {
        let limits = &self.config.limits;
        let mut stream = self.connect(request.url, deadline)?;
        self.write_request(&mut *stream, request, deadline)?;
        let mut reader = Reader {
            stream: &mut *stream,
            buf: Vec::new(),
            pos: 0,
            deadline,
            io_timeout: limits.io_timeout,
        };
        // Interim responses (1xx other than 101) are skipped (RFC 9110 15.2); we ask for none.
        let mut interim = 0u8;
        let (status, headers) = loop {
            let head = reader.read_head(limits.max_head)?;
            let (status, headers) = parse_head(&head, limits.max_headers)?;
            if (100..200).contains(&status) && status != 101 && interim < 4 {
                interim += 1;
                continue;
            }
            break (status, headers);
        };
        if (100..200).contains(&status) {
            return Err(HttpError::BadStatusLine);
        }
        let body = if status == 204 || status == 304 {
            Vec::new()
        } else {
            let framing = framing(&headers, max_body)?;
            if headers
                .iter()
                .any(|(n, v)| n == "content-encoding" && !v.eq_ignore_ascii_case("identity"))
            {
                return Err(HttpError::UnsupportedContentEncoding);
            }
            reader.read_body(framing, max_body, limits)?
        };
        Ok((status, headers, body))
    }

    fn write_request(
        &self,
        stream: &mut dyn Stream,
        request: &Request<'_>,
        deadline: Instant,
    ) -> Result<(), HttpError> {
        let url = request.url;
        let method = match request.method {
            Method::Get => "GET",
            Method::Post => "POST",
        };
        // Everything in the head comes from the URL (normalized: no space, no control character) and from the caller.
        let mut head = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            url.request_target(),
            url.authority(),
            self.config.user_agent,
            request.accept,
        );
        if request.method == Method::Post {
            if let Some(t) = request.content_type {
                let _ = write!(head, "Content-Type: {t}\r\n");
            }
            let _ = write!(head, "Content-Length: {}\r\n", request.body.len());
        }
        head.push_str("\r\n");
        if head
            .bytes()
            .any(|b| b == 0 || (b < b' ' && b != b'\r' && b != b'\n'))
        {
            return Err(HttpError::BadHeader);
        }
        let timeout = remaining(deadline)?.min(self.config.limits.io_timeout);
        stream.set_write_timeout(Some(timeout)).map_err(io_error)?;
        stream.write_all(head.as_bytes()).map_err(io_error)?;
        if request.method == Method::Post {
            stream.write_all(request.body).map_err(io_error)?;
        }
        stream.flush().map_err(io_error)
    }
}

/// Time left before `deadline`, at least a millisecond (a zero timeout is an error for a socket).
fn remaining(deadline: Instant) -> Result<Duration, HttpError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(HttpError::Timeout);
    }
    Ok((deadline - now).max(Duration::from_millis(1)))
}

// Used as the argument of `map_err`, so by value.
#[allow(clippy::needless_pass_by_value)]
fn io_error(e: io::Error) -> HttpError {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => HttpError::Timeout,
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => {
            HttpError::Truncated
        }
        k => HttpError::Io(k),
    }
}

/// `tchar` of RFC 9110 5.6.2.
const fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// How a body is delimited (RFC 9112 6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Length(usize),
    Chunked,
    Close,
}

fn framing(headers: &[(String, String)], max_body: usize) -> Result<Framing, HttpError> {
    let te: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n == "transfer-encoding")
        .map(|(_, v)| v.as_str())
        .collect();
    let cl: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n == "content-length")
        .map(|(_, v)| v.as_str())
        .collect();
    if !te.is_empty() {
        // Paragraph 3: both is a smuggling signal and "ought to be handled as an error".
        if !cl.is_empty() {
            return Err(HttpError::BadFraming);
        }
        let codings: Vec<String> = te
            .iter()
            .flat_map(|v| v.split(','))
            .map(|c| c.trim().to_ascii_lowercase())
            .collect();
        return if codings == ["chunked"] {
            Ok(Framing::Chunked)
        } else {
            Err(HttpError::UnsupportedTransferCoding)
        };
    }
    if cl.is_empty() {
        return Ok(Framing::Close);
    }
    // Paragraph 5: an invalid value is an unrecoverable error unless a list of valid, equal values.
    let mut value: Option<u64> = None;
    for v in cl.iter().flat_map(|v| v.split(',')) {
        let v = v.trim();
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpError::BadFraming);
        }
        let n: u64 = v.parse().map_err(|_| HttpError::BadFraming)?;
        match value {
            Some(prev) if prev != n => return Err(HttpError::BadFraming),
            _ => value = Some(n),
        }
    }
    let n = value.ok_or(HttpError::BadFraming)?;
    match usize::try_from(n) {
        Ok(n) if n <= max_body => Ok(Framing::Length(n)),
        _ => Err(HttpError::BodyTooLarge),
    }
}

/// Parse the status line and fields of a head (without its closing empty line).
fn parse_head(head: &[u8], max_headers: usize) -> Result<(u16, Vec<(String, String)>), HttpError> {
    // RFC 9112 2.2 paragraphs 3, 4: lines end in CRLF; a bare CR is invalid, and so is a bare LF here.
    let mut prev = 0u8;
    for (i, &b) in head.iter().enumerate() {
        let bad = match b {
            b'\n' => prev != b'\r',
            b'\r' => head.get(i + 1) != Some(&b'\n'),
            0..=8 | 11 | 12 | 14..=31 | 127 => true,
            _ => false,
        };
        if bad {
            return Err(HttpError::BadHeader);
        }
        prev = b;
    }
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status_line = lines.next().ok_or(HttpError::BadStatusLine)?;
    let status = parse_status_line(status_line)?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            // RFC 9112 5.2 paragraph 6: an obsolete line fold becomes SP. A fold before any field is the whitespace
            // of 2.2 paragraph 8, which is refused.
            let last = headers.last_mut().ok_or(HttpError::BadHeader)?;
            let text = String::from_utf8_lossy(line);
            let more = text.trim_matches([' ', '\t']);
            if !more.is_empty() {
                if !last.1.is_empty() {
                    last.1.push(' ');
                }
                last.1.push_str(more);
            }
            continue;
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(HttpError::BadHeader)?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        // RFC 9112 5.1 paragraph 2: no whitespace between the name and the colon (a non-token octet covers it).
        if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
            return Err(HttpError::BadHeader);
        }
        let value = String::from_utf8_lossy(value);
        headers.push((
            String::from_utf8_lossy(name).to_ascii_lowercase(),
            value.trim_matches([' ', '\t']).to_owned(),
        ));
        if headers.len() > max_headers {
            return Err(HttpError::TooManyHeaders);
        }
    }
    Ok((status, headers))
}

/// `HTTP-version SP status-code SP [ reason-phrase ]` (RFC 9112 4); the version is 1.0 or 1.1.
fn parse_status_line(line: &[u8]) -> Result<u16, HttpError> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
        .ok_or(HttpError::BadStatusLine)?;
    let code = rest.get(..3).ok_or(HttpError::BadStatusLine)?;
    if !code.iter().all(u8::is_ascii_digit) || !matches!(rest.get(3), None | Some(b' ')) {
        return Err(HttpError::BadStatusLine);
    }
    let n = u16::from(code[0] - b'0') * 100
        + u16::from(code[1] - b'0') * 10
        + u16::from(code[2] - b'0');
    if n < 100 {
        return Err(HttpError::BadStatusLine);
    }
    Ok(n)
}

struct Reader<'a> {
    stream: &'a mut dyn Stream,
    buf: Vec<u8>,
    pos: usize,
    deadline: Instant,
    io_timeout: Duration,
}

impl Reader<'_> {
    /// Read more from the stream into the buffer; the number of octets (0 at the end of the stream).
    fn fill(&mut self) -> Result<usize, HttpError> {
        let timeout = remaining(self.deadline)?.min(self.io_timeout);
        self.stream
            .set_read_timeout(Some(timeout))
            .map_err(io_error)?;
        let mut tmp = [0u8; 8192];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(n) => {
                    if self.pos > 0 && self.pos == self.buf.len() {
                        self.buf.clear();
                        self.pos = 0;
                    }
                    self.buf.extend_from_slice(&tmp[..n]);
                    return Ok(n);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                // A reset after the server sent what it had is a close; the framing says whether it was enough.
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                    ) =>
                {
                    return Ok(0);
                }
                Err(e) => return Err(io_error(e)),
            }
        }
    }

    fn available(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// The octets up to the empty line that ends a head, the line itself consumed (not returned).
    fn read_head(&mut self, max: usize) -> Result<Vec<u8>, HttpError> {
        loop {
            if let Some(i) = find(self.available(), b"\r\n\r\n") {
                if i > max {
                    return Err(HttpError::HeadTooLarge);
                }
                let head = self.available()[..i].to_vec();
                self.pos += i + 4;
                return Ok(head);
            }
            if self.available().len() > max {
                return Err(HttpError::HeadTooLarge);
            }
            if self.fill()? == 0 {
                return Err(HttpError::Truncated);
            }
        }
    }

    /// One line up to its CRLF (excluded), at most `max` octets.
    fn read_line(&mut self, max: usize) -> Result<Vec<u8>, HttpError> {
        loop {
            if let Some(i) = find(self.available(), b"\r\n") {
                if i > max {
                    return Err(HttpError::BadChunk);
                }
                let line = self.available()[..i].to_vec();
                self.pos += i + 2;
                return Ok(line);
            }
            if self.available().len() > max + 1 {
                return Err(HttpError::BadChunk);
            }
            if self.fill()? == 0 {
                return Err(HttpError::Truncated);
            }
        }
    }

    /// Exactly `n` octets appended to `out`.
    fn read_exact_into(&mut self, n: usize, out: &mut Vec<u8>) -> Result<(), HttpError> {
        let mut left = n;
        while left > 0 {
            if self.available().is_empty() && self.fill()? == 0 {
                return Err(HttpError::Truncated);
            }
            let take = left.min(self.available().len());
            out.extend_from_slice(&self.available()[..take]);
            self.pos += take;
            left -= take;
        }
        Ok(())
    }

    fn read_body(
        &mut self,
        framing: Framing,
        max_body: usize,
        limits: &Limits,
    ) -> Result<Vec<u8>, HttpError> {
        let mut body = Vec::new();
        match framing {
            Framing::Length(n) => {
                body.reserve(n.min(1 << 20));
                self.read_exact_into(n, &mut body)?;
            }
            Framing::Close => loop {
                let chunk = self.available().len();
                if body.len() + chunk > max_body {
                    return Err(HttpError::BodyTooLarge);
                }
                body.extend_from_slice(self.available());
                self.pos += chunk;
                if self.fill()? == 0 {
                    break;
                }
            },
            Framing::Chunked => self.read_chunked(&mut body, max_body, limits)?,
        }
        Ok(body)
    }

    /// RFC 9112 7.1.3.
    fn read_chunked(
        &mut self,
        body: &mut Vec<u8>,
        max_body: usize,
        limits: &Limits,
    ) -> Result<(), HttpError> {
        loop {
            let line = self.read_line(1024)?;
            let digits_end = line
                .iter()
                .position(|b| !b.is_ascii_hexdigit())
                .unwrap_or(line.len());
            // chunk-size = 1*HEXDIG; 7.1 paragraph 5: large numerals must not overflow.
            if digits_end == 0 || digits_end > 16 {
                return Err(HttpError::BadChunk);
            }
            let size = u64::from_str_radix(
                std::str::from_utf8(&line[..digits_end]).map_err(|_| HttpError::BadChunk)?,
                16,
            )
            .map_err(|_| HttpError::BadChunk)?;
            // The rest is chunk-ext = *( BWS ";" ... ): ignored (7.1.1 paragraph 4), but it must start so.
            let ext = line[digits_end..].trim_ascii_start();
            if !ext.is_empty() && ext[0] != b';' {
                return Err(HttpError::BadChunk);
            }
            if size == 0 {
                return self.read_trailers(limits);
            }
            let size = usize::try_from(size).map_err(|_| HttpError::BodyTooLarge)?;
            if size > max_body.saturating_sub(body.len()) {
                return Err(HttpError::BodyTooLarge);
            }
            self.read_exact_into(size, body)?;
            if !self.read_line(0)?.is_empty() {
                return Err(HttpError::BadChunk);
            }
        }
    }

    /// The trailer section after the last chunk: field lines up to an empty line, bounded like a head.
    fn read_trailers(&mut self, limits: &Limits) -> Result<(), HttpError> {
        let mut total = 0usize;
        for count in 0.. {
            let line = self.read_line(limits.max_head)?;
            if line.is_empty() {
                return Ok(());
            }
            total += line.len();
            if count >= limits.max_headers {
                return Err(HttpError::TooManyHeaders);
            }
            if total > limits.max_head {
                return Err(HttpError::HeadTooLarge);
            }
        }
        Ok(())
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
