//! An IP address or CIDR prefix as an operator writes it, and whether an
//! address is inside it.

use std::net::IpAddr;

/// A network prefix; a single address is the prefix of its full length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpPrefix {
    addr: IpAddr,
    len: u8,
}

impl IpPrefix {
    /// Parse `10.0.0.1`, `10.0.0.0/8`, `fd00::1` or `fd00::/8` (the address may
    /// stand in square brackets). `None` for anything else.
    ///
    /// An IPv4-mapped IPv6 prefix of at least 96 bits is the IPv4 prefix it
    /// maps (the address an IPv4-mapped peer is compared as); a shorter one
    /// stays IPv6.
    pub fn parse(entry: &str) -> Option<IpPrefix> {
        let (addr, len) = match entry.split_once('/') {
            Some((addr, len)) => (addr, Some(len)),
            None => (entry, None),
        };
        let addr: IpAddr = addr.trim_start_matches('[').trim_end_matches(']').parse().ok()?;
        let max: u8 = if addr.is_ipv4() { 32 } else { 128 };
        let len = match len {
            Some(len) => len.parse().ok().filter(|l| *l <= max)?,
            None => max,
        };
        Some(match addr {
            IpAddr::V6(v6) if len >= 96 => match v6.to_ipv4_mapped() {
                Some(v4) => IpPrefix { addr: IpAddr::V4(v4), len: len - 96 },
                None => IpPrefix { addr, len },
            },
            _ => IpPrefix { addr, len },
        })
    }

    /// Whether `ip` is inside the prefix. An IPv4-mapped IPv6 address
    /// (`::ffff:a.b.c.d`) is that IPv4 address: an IPv4 prefix covers it, and
    /// an IPv6 prefix does not. Bits of the written address past the prefix
    /// length are ignored.
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.len)).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }

    /// The address as written, the bits past the prefix length included.
    pub fn addr(self) -> IpAddr {
        self.addr
    }

    /// The prefix length, in bits of the address family [`IpPrefix::addr`] is of.
    pub fn prefix_len(self) -> u8 {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inside(entry: &str, ip: &str) -> bool {
        IpPrefix::parse(entry).expect(entry).contains(ip.parse().expect(ip))
    }

    /// Both sides of each prefix's two ends, in both families.
    #[test]
    fn a_prefix_covers_its_first_to_its_last_address_and_no_neighbour() {
        for (entry, below, first, last, above) in [
            ("10.1.2.0/23", "10.1.1.255", "10.1.2.0", "10.1.3.255", "10.1.4.0"),
            ("203.0.113.7", "203.0.113.6", "203.0.113.7", "203.0.113.7", "203.0.113.8"),
            ("128.0.0.0/1", "127.255.255.255", "128.0.0.0", "255.255.255.255", "::"),
            (
                "2001:db8:1::/48",
                "2001:db8:0:ffff:ffff:ffff:ffff:ffff",
                "2001:db8:1::",
                "2001:db8:1:ffff:ffff:ffff:ffff:ffff",
                "2001:db8:2::",
            ),
            ("fd00::5", "fd00::4", "fd00::5", "fd00::5", "fd00::6"),
        ] {
            assert!(inside(entry, first) && inside(entry, last), "{entry}");
            assert!(!inside(entry, below), "{entry} covers {below}");
            assert!(!inside(entry, above), "{entry} covers {above}");
        }
    }

    #[test]
    fn each_whole_family_prefix_covers_its_own_family_alone() {
        assert!(inside("0.0.0.0/0", "203.0.113.7") && inside("0.0.0.0/0", "::ffff:203.0.113.7"));
        assert!(!inside("0.0.0.0/0", "2001:db8::1"));
        assert!(inside("::/0", "2001:db8::1"));
        assert!(!inside("::/0", "203.0.113.7") && !inside("::/0", "::ffff:203.0.113.7"));
    }

    #[test]
    fn an_ipv4_mapped_address_is_its_ipv4_address_on_both_sides() {
        for (entry, ip, expected) in [
            ("10.0.0.0/8", "::ffff:10.0.0.1", true),
            ("10.0.0.0/8", "::ffff:11.0.0.1", false),
            ("::ffff:10.0.0.1", "10.0.0.1", true),
            ("::ffff:10.0.0.0/104", "10.200.0.1", true),
            ("::ffff:10.0.0.0/104", "11.0.0.1", false),
            // The deprecated IPv4-compatible form is an IPv6 address of its own.
            ("10.0.0.0/8", "::10.0.0.1", false),
        ] {
            assert_eq!(inside(entry, ip), expected, "{entry} / {ip}");
        }
    }

    #[test]
    fn what_is_neither_an_address_nor_a_prefix_does_not_parse() {
        for bad in [
            "", "/", "10.0.0.0/", "/8", "10.0.0.0/33", "10.0.0.0/-1", "10.0.0.0/8/8", "fd00::/129",
            "10.0.0", "10.0.0.256", "010.0.0.1", "10.0.0.1-10.0.0.9", "office.example.com", "*",
            "fe80::1%eth0", "10.0.0.0 /8",
        ] {
            assert_eq!(IpPrefix::parse(bad), None, "{bad:?}");
        }
        // Controls: the nearest well-formed spellings.
        for good in ["10.0.0.0/32", "fd00::/128", "[fd00::1]", "[fd00::]/8"] {
            assert!(IpPrefix::parse(good).is_some(), "{good}");
        }
    }
}
