//! A first-party Rust RFC 5280 section 6 certificate path validator: no I/O, no third-party dependency, built on berkit and x509read; the trust decision inputs (anchors, time, policy) are the caller's.

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "certpath");
    }
}
