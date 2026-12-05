//! Reading the files the command names, with bounds, and nothing but public data.
//!
//! A file holds one DER object or PEM text with any number of blocks. Text that mentions a private key block is refused
//! outright, before any parsing and without printing it. The caps below are the default bounds on memory and work.

use std::io::Read;

use pemkit::pem::{self, Mode};

/// The largest file read, in octets.
pub const MAX_FILE: usize = 4 << 20;
/// The most files one command line may name.
pub const MAX_FILES: usize = 64;
/// The most certificates read from one file.
pub const MAX_CERTS_PER_FILE: usize = 128;
/// The most certificates the whole command holds (anchors, intermediates and the chain together).
pub const MAX_CERTS_TOTAL: usize = 512;

/// Why a file could not be used. No variant carries the file's contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputError {
    /// The file could not be opened or read.
    Io,
    /// The file is larger than [`MAX_FILE`].
    TooLarge,
    /// The text holds a private key block: refused, not read, not printed.
    PrivateKey,
    /// The PEM text is malformed (RFC 7468).
    BadPem,
    /// The file holds no object of the expected kind.
    NoObject,
    /// More than [`MAX_CERTS_PER_FILE`] objects.
    TooMany,
}

impl InputError {
    /// The sentence for the error report.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Io => "cannot be read",
            Self::TooLarge => "is larger than the 4 MiB limit",
            Self::PrivateKey => {
                "holds a private key block: refused (certpath reads public data only; the block was not parsed or printed)"
            }
            Self::BadPem => "is not valid PEM (RFC 7468)",
            Self::NoObject => "holds nothing of the expected kind",
            Self::TooMany => "holds more than 128 objects",
        }
    }
}

/// The kind of object a file is expected to hold: the PEM label that names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An X.509 certificate (`CERTIFICATE`).
    Certificate,
    /// A CRL (`X509 CRL`).
    Crl,
    /// An OCSP response (`OCSP RESPONSE`, the label OpenSSL writes; not an RFC 7468 label).
    OcspResponse,
}

impl Kind {
    const fn label(self) -> &'static str {
        match self {
            Self::Certificate => "CERTIFICATE",
            Self::Crl => "X509 CRL",
            Self::OcspResponse => "OCSP RESPONSE",
        }
    }
}

/// Read at most [`MAX_FILE`] octets of `path` (`-` is standard input).
///
/// # Errors
/// [`InputError::Io`] and [`InputError::TooLarge`].
pub fn read_limited(path: &str) -> Result<Vec<u8>, InputError> {
    let mut buf = Vec::new();
    let limit = (MAX_FILE + 1) as u64;
    let n = if path == "-" {
        std::io::stdin().lock().take(limit).read_to_end(&mut buf)
    } else {
        std::fs::File::open(path).and_then(|f| f.take(limit).read_to_end(&mut buf))
    };
    n.map_err(|_| InputError::Io)?;
    if buf.len() > MAX_FILE {
        return Err(InputError::TooLarge);
    }
    Ok(buf)
}

/// True when any line of the text opens a private key block, or mentions the text of one.
fn mentions_private_key(text: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim();
        l.starts_with("-----BEGIN") && l.contains("PRIVATE KEY")
    }) || text.contains("PRIVATE KEY-----")
}

/// The objects of `kind` in the bytes: the blocks with that label if the bytes are PEM text, else the bytes as one DER
/// object. Blocks with another label are skipped (their number is returned); a block that names a private key refuses
/// the whole file.
///
/// # Errors
/// [`InputError`].
pub fn objects(bytes: &[u8], kind: Kind) -> Result<(Vec<Vec<u8>>, usize), InputError> {
    let is_pem = bytes.windows(10).any(|w| w == b"-----BEGIN");
    if !is_pem {
        if bytes.is_empty() {
            return Err(InputError::NoObject);
        }
        return Ok((vec![bytes.to_vec()], 0));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| InputError::BadPem)?;
    if mentions_private_key(text) {
        return Err(InputError::PrivateKey);
    }
    let blocks = pem::parse_all_with(text, Mode::Lenient).map_err(|_| InputError::BadPem)?;
    let mut out = Vec::new();
    let mut skipped = 0;
    for b in &blocks {
        if b.label == kind.label() {
            if out.len() >= MAX_CERTS_PER_FILE {
                return Err(InputError::TooMany);
            }
            out.push(b.data.clone());
        } else {
            skipped += 1;
        }
    }
    if out.is_empty() {
        return Err(InputError::NoObject);
    }
    Ok((out, skipped))
}

/// Read `path` and return its objects of `kind` (see [`objects`]).
///
/// # Errors
/// [`InputError`].
pub fn load(path: &str, kind: Kind) -> Result<(Vec<Vec<u8>>, usize), InputError> {
    objects(&read_limited(path)?, kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &str = "junk line\n-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n";

    #[test]
    fn picks_the_blocks_of_the_kind_and_skips_the_rest() {
        let (c, skipped) = objects(PEM.as_bytes(), Kind::Certificate).unwrap();
        assert_eq!((c, skipped), (vec![vec![0x30, 0x00]], 1));
        let (c, _) = objects(PEM.as_bytes(), Kind::Crl).unwrap();
        assert_eq!(c, vec![vec![0x30, 0x00]]);
        assert_eq!(
            objects(PEM.as_bytes(), Kind::OcspResponse),
            Err(InputError::NoObject)
        );
    }

    #[test]
    fn der_is_one_object_and_empty_is_none() {
        assert_eq!(
            objects(&[0x30, 0x00], Kind::Certificate),
            Ok((vec![vec![0x30, 0x00]], 0))
        );
        assert_eq!(objects(&[], Kind::Certificate), Err(InputError::NoObject));
    }

    #[test]
    fn a_private_key_block_refuses_the_whole_file() {
        for label in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "EC PRIVATE KEY",
        ] {
            let text = format!("{PEM}-----BEGIN {label}-----\nMAA=\n-----END {label}-----\n");
            assert_eq!(
                objects(text.as_bytes(), Kind::Certificate),
                Err(InputError::PrivateKey)
            );
        }
        // Even as the only mention, and even when it is malformed.
        assert_eq!(
            objects(b"-----BEGIN PRIVATE KEY-----\n!!!", Kind::Certificate),
            Err(InputError::PrivateKey)
        );
    }

    #[test]
    fn malformed_pem_and_binary_text_are_bad_pem() {
        assert_eq!(
            objects(
                b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
                Kind::Certificate
            ),
            Err(InputError::BadPem)
        );
        assert_eq!(
            objects(b"-----BEGIN \xff\xfe", Kind::Certificate),
            Err(InputError::BadPem)
        );
    }

    #[test]
    fn a_footer_alone_refuses_the_file_and_text_between_blocks_is_ignored() {
        let footer = "-----BEGIN CERTIFICATE-----
MAA=
-----END CERTIFICATE-----
x -----END PRIVATE KEY-----";
        assert_eq!(
            objects(footer.as_bytes(), Kind::Certificate),
            Err(InputError::PrivateKey)
        );
        let between = "-----BEGIN CERTIFICATE-----
MAA=
-----END CERTIFICATE-----
Bag Attributes
-----BEGIN CERTIFICATE-----
MAA=
-----END CERTIFICATE-----
";
        assert_eq!(
            objects(between.as_bytes(), Kind::Certificate)
                .unwrap()
                .0
                .len(),
            2
        );
    }

    #[test]
    fn a_missing_file_is_io() {
        assert_eq!(read_limited("no/such/file.pem"), Err(InputError::Io));
    }
}
