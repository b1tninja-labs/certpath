//! Which addresses a certificate may make this client connect to.
//!
//! The URL of a CRL or an OCSP responder is chosen by whoever issued the certificate, and a certificate is untrusted
//! input until the path validates, which is after the fetch (RFC 5280 8 paragraph 18: the links of corrupted
//! certificates "contain links to malicious code"). A URL such as `http://169.254.169.254/` or
//! `http://localhost:6379/` turns the validator into a request forger on the host's own network (server-side request
//! forgery). The default here is to connect only to globally reachable addresses: the special-purpose registries of
//! RFC 6890 (section 2.2.2 for IPv4, 2.2.3 for IPv6) give a `Global` value per block, and every block whose value is
//! False (and the ones the table lists as true but which only translate to another address) is refused. Multicast
//! (RFC 5771 for IPv4, RFC 4291 for IPv6) and the not-yet-allocated space are refused too. The IANA registry is the
//! live authority and RFC 6890 is its 2013 text (updated by RFC 8190): a block allocated since then and not named
//! here counts as global only inside the IPv4 space outside the reserved blocks and the IPv6 space `2000::/3`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// True when `ip` is an address a client may connect to by default: not loopback, private, link-local, shared
/// address space, documentation, benchmarking, multicast, broadcast, unspecified, reserved, nor an IPv6 address that
/// embeds an IPv4 address of those kinds (IPv4-mapped `::ffff:0:0/96`, IPv4-IPv6 translation `64:ff9b::/96`, 6to4
/// `2002::/16`).
#[must_use]
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => is_global_v4(a),
        IpAddr::V6(a) => is_global_v6(a),
    }
}

fn is_global_v4(a: Ipv4Addr) -> bool {
    let [a0, a1, a2, _] = a.octets();
    let in_block = |net: [u8; 4], bits: u32| {
        let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
        (u32::from(a) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
    };
    !(a0 == 0 // 0.0.0.0/8 "This host on this network"
        || a0 == 10 // 10.0.0.0/8 private use
        || in_block([100, 64, 0, 0], 10) // shared address space
        || a0 == 127 // loopback
        || (a0 == 169 && a1 == 254) // link local
        || in_block([172, 16, 0, 0], 12) // private use
        || (a0 == 192 && a1 == 0 && a2 == 0) // IETF protocol assignments, DS-Lite
        || (a0 == 192 && a1 == 0 && a2 == 2) // TEST-NET-1
        || (a0 == 192 && a1 == 88 && a2 == 99) // 6to4 relay anycast (global in RFC 6890, refused here)
        || (a0 == 192 && a1 == 168) // private use
        || in_block([198, 18, 0, 0], 15) // benchmarking
        || (a0 == 198 && a1 == 51 && a2 == 100) // TEST-NET-2
        || (a0 == 203 && a1 == 0 && a2 == 113) // TEST-NET-3
        || (224..=239).contains(&a0) // multicast
        || a0 >= 240) // reserved, and the limited broadcast 255.255.255.255
}

fn is_global_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    // An address that carries an IPv4 address is judged by it: ::ffff:a.b.c.d, 64:ff9b::a.b.c.d, 2002:a.b.c.d::.
    if let Some(v4) = a.to_ipv4_mapped() {
        return is_global_v4(v4);
    }
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return is_global_v4(embedded_v4(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return is_global_v4(embedded_v4(s[1], s[2]));
    }
    // Only global unicast, 2000::/3, can be global; and inside it these blocks are not.
    if s[0] & 0xe000 != 0x2000 {
        return false;
    }
    // 2001::/23 holds the IETF protocol assignments, Teredo (2001::/32), benchmarking (2001:2::/48) and ORCHID
    // (2001:10::/28); 2001:db8::/32 is documentation, and so is 3fff::/20 (RFC 9637 6).
    !(s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8) || s[0] == 0x3fff && s[1] < 0x1000)
}

fn embedded_v4(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}
