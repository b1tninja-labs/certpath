//! A first-party Rust RFC 5280 section 6 certification path validator: no I/O, no third-party dependency, built on
//! berkit and x509read; the trust decision inputs (anchors, time, policy) are the caller's.
//!
//! Status: plan and spine only. `ROADMAP.md` is the authority on what is built; today nothing here validates a path.

#![no_std]

extern crate alloc;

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
