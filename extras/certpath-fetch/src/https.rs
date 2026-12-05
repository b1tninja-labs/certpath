//! HTTPS through tlskit (feature `https`): tlskit's `tls::Client` facade, driven by tlskit-io's blocking `TcpDriver`
//! over the very `TcpStream` the HTTP client connected (after its address checks), with the operating system's
//! entropy and the monotonic clock.
//!
//! **Trust is the caller's.** tlskit decides nothing about a certificate: the connector is given a function that
//! makes the `tlskit::auth::Authenticator` for each connection (it is told the host name), and that authenticator is
//! the trust decision. No default is offered, because a default would be a trust store this crate does not have.
//!
//! RFC 5280 8 paragraph 19 says why this is a bad place to need certificate validation: a certificate whose
//! revocation information is behind `https` forces "an additional path validation in order to obtain the CRL required
//! to complete the initial path validation", which "can create unresolvable dependencies". Use `http` for CRL and OCSP
//! URIs where the CA offers it (the CRL and the OCSP response are signed, so the transport adds nothing the checks do
//! not already make); this module is for the CAs that offer only `https`, with an authenticator that does not itself
//! need revocation information from the network it is about to open.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use tlskit::auth::Authenticator;
use tlskit::tls;
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

use crate::http::{Stream, TlsConnector};

/// A [`TlsConnector`] over tlskit.
pub struct TlskitConnector<A, F>
where
    A: Authenticator + 'static,
    F: Fn(&str) -> A,
{
    authenticator: F,
    template: tls::ConfigBuilder,
}

impl<A, F> TlskitConnector<A, F>
where
    A: Authenticator + 'static,
    F: Fn(&str) -> A,
{
    /// A connector whose connections are judged by the authenticator `authenticator(host)` makes, with tlskit's
    /// default configuration (TLS 1.2 and 1.3, the AEAD suites).
    pub fn new(authenticator: F) -> Self {
        Self {
            authenticator,
            template: tls::Config::builder(),
        }
    }

    /// Use another configuration template (versions, suites, groups, ALPN); the server name is set per connection.
    #[must_use]
    pub fn with_config(mut self, template: tls::ConfigBuilder) -> Self {
        self.template = template;
        self
    }
}

impl<A, F> TlsConnector for TlskitConnector<A, F>
where
    A: Authenticator + 'static,
    F: Fn(&str) -> A,
{
    fn connect(
        &self,
        host: &str,
        tcp: TcpStream,
        timeout: Duration,
    ) -> io::Result<Box<dyn Stream>> {
        let mut builder = self.template.clone();
        builder.server_name = Some(host.to_owned());
        let config = builder
            .build()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the TLS configuration"))?;
        let client = tls::Client::new(config, random::boxed(), (self.authenticator)(host))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the TLS client"))?;
        let mut driver = TcpDriver::new(client, tcp, MonotonicClock::new())?;
        driver.handshake(timeout).map_err(drive_error)?;
        Ok(Box::new(TlsStream {
            driver,
            pending: Vec::new(),
            offset: 0,
            eof: false,
            read_timeout: timeout,
        }))
    }
}

fn drive_error(e: DriveError) -> io::Error {
    match e {
        DriveError::Io(e) => e,
        DriveError::Timeout => io::Error::from(io::ErrorKind::TimedOut),
        DriveError::Truncated | DriveError::Closed => io::Error::from(io::ErrorKind::UnexpectedEof),
        _ => io::Error::new(io::ErrorKind::InvalidData, "the TLS connection failed"),
    }
}

/// The secured stream: application data in and out of the driver.
struct TlsStream<A: Authenticator + 'static> {
    driver: TcpDriver<tls::Client<A>>,
    pending: Vec<u8>,
    offset: usize,
    eof: bool,
    read_timeout: Duration,
}

impl<A: Authenticator + 'static> Read for TlsStream<A> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.offset == self.pending.len() {
            if self.eof {
                return Ok(0);
            }
            match self.driver.recv(self.read_timeout) {
                Ok(Some(data)) => {
                    self.pending = data;
                    self.offset = 0;
                }
                // `close_notify`, or a transport that ended without one: the framing of the HTTP message (a length,
                // a final chunk) says whether it was enough, and a DER body is complete by its own structure.
                Ok(None) | Err(DriveError::Truncated | DriveError::Closed) => {
                    self.eof = true;
                    return Ok(0);
                }
                Err(e) => return Err(drive_error(e)),
            }
        }
        let n = buf.len().min(self.pending.len() - self.offset);
        buf[..n].copy_from_slice(&self.pending[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

impl<A: Authenticator + 'static> Write for TlsStream<A> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.driver.send(buf).map_err(drive_error)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<A: Authenticator + 'static> Stream for TlsStream<A> {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout = timeout.unwrap_or(Duration::from_secs(3600));
        Ok(())
    }

    fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> io::Result<()> {
        // The driver bounds writes itself (30 s).
        Ok(())
    }
}
