use super::*;
use proptest::prelude::*;
use std::assert_matches;

const A: Mode = Mode::Allow;

fn d(s: &str) -> Destination {
    Destination::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn an_allowed_entry_without_ports_is_port_443_only() {
    let e = d("git.corp.example");
    assert!(e.matches("git.corp.example", 443, A));
    assert!(!e.matches("git.corp.example", 442, A));
    assert!(!e.matches("git.corp.example", 444, A));
    assert!(!e.matches("git.corp.example", 80, A));
    assert_eq!(e.to_string(), "git.corp.example", "the canonical form keeps that it states no ports");
}

#[test]
fn a_blocked_entry_without_ports_is_every_port_and_one_with_ports_only_those() {
    let bare = d("pastebin.com");
    for port in [1, 80, 443, 65535] {
        assert!(bare.matches("pastebin.com", port, Mode::Block), "{port}");
    }
    assert!(!bare.matches("other.com", 80, Mode::Block));
    let net = d("10.9.0.0/16");
    assert!(net.matches_ip(ip("10.9.1.1"), 22, Mode::Block));
    assert!(!net.matches_ip(ip("10.9.1.1"), 22, A));
    let stated = d("git.lan:22");
    assert!(stated.matches("git.lan", 22, Mode::Block));
    assert!(!stated.matches("git.lan", 443, Mode::Block), "stated ports bind a block too");
    assert_eq!(d("git.lan:443").to_string(), "git.lan:443", "a stated 443 stays stated");
}

#[test]
fn a_port_range_is_inclusive_on_both_ends() {
    let e = d("svc.lan:8000-8100");
    assert!(!e.matches("svc.lan", 7999, A));
    assert!(e.matches("svc.lan", 8000, A));
    assert!(e.matches("svc.lan", 8100, A));
    assert!(!e.matches("svc.lan", 8101, A));
}

#[test]
fn a_port_list_matches_each_and_nothing_between() {
    let e = d("github.com:443,22");
    assert!(e.matches("github.com", 22, A));
    assert!(e.matches("github.com", 443, A));
    assert!(!e.matches("github.com", 23, A));
    assert_eq!(e.to_string(), "github.com:22,443");
}

#[test]
fn overlapping_and_adjacent_ranges_merge() {
    assert_eq!(d("a.lan:10-20,15-30,31,40").to_string(), "a.lan:10-31,40");
    assert_eq!(d("a.lan:5,5").to_string(), "a.lan:5");
    assert_eq!(d("a.lan:65535,1").to_string(), "a.lan:1,65535");
}

#[test]
fn a_bad_port_list_is_refused() {
    for e in ["a.lan:0", "a.lan:65536", "a.lan:", "a.lan:20-10", "a.lan:x", "a.lan:1,,2", "a.lan:-5", "a.lan:0-5"] {
        assert_matches!(Destination::parse(e), Err(DestinationError::BadPorts(_)), "{e}");
    }
    assert!(Destination::parse("a.lan:1-65535").is_ok(), "the full range is a list an admin may write");
}

#[test]
fn an_exact_name_matches_only_itself() {
    let e = d("Git.Corp.Example.");
    assert!(e.matches("git.corp.example", 443, A));
    assert!(e.matches("GIT.corp.example.", 443, A));
    assert!(!e.matches("a.git.corp.example", 443, A));
    assert!(!e.matches("git.corp.example.evil", 443, A));
    assert!(!e.matches("corp.example", 443, A));
}

#[test]
fn a_suffix_matches_names_under_it_and_never_the_bare_suffix() {
    let e = d("*.corp.example");
    assert!(e.matches("a.corp.example", 443, A));
    assert!(e.matches("a.b.corp.example", 443, A));
    assert!(!e.matches("corp.example", 443, A), "the bare suffix");
    assert!(!e.matches("evilcorp.example", 443, A), "a name merely ending with the suffix text");
    assert!(!e.matches("a.corp.example.evil", 443, A));
    assert!(!e.matches(".corp.example", 443, A), "an empty label is not a name under it");
    assert_eq!(e.to_string(), "*.corp.example");
}

#[test]
fn a_single_label_suffix_and_everything_are_refused() {
    assert_matches!(Destination::parse("*.com"), Err(DestinationError::BareSuffix(_)));
    for e in ["*", "*.", "*:443", "0.0.0.0/0", "[::]/0", "::/0", "::ffff:0.0.0.0/96"] {
        assert_matches!(Destination::parse(e), Err(DestinationError::Everything(_)), "{e}");
    }
    assert!(Destination::parse("0.0.0.0/1").is_ok(), "the shortest prefix that is not everything");
    assert!(Destination::parse("*.co.uk").is_ok(), "two labels are a suffix an admin may write");
}

#[test]
fn a_scheme_or_a_path_is_refused() {
    for e in ["https://github.com", "github.com/org", "user@github.com", "a.lan?x", "a.lan#x"] {
        assert_matches!(
            Destination::parse(e),
            Err(DestinationError::NotAHost(_)),
            "{e}"
        );
    }
    for e in ["", "   "] {
        assert_matches!(Destination::parse(e), Err(DestinationError::Empty(_)), "{e:?}");
    }
    for e in ["a..lan", "-a.lan", "a b", "[nope]", "[fd00::1]x", "10.0.0.0/33", "[fd00::]/129", "*.a..b"] {
        assert!(Destination::parse(e).is_err(), "{e}");
    }
    assert_matches!(
        Destination::parse(&"a".repeat(MAX_ENTRY_LEN + 1)),
        Err(DestinationError::TooLong(_))
    );
}

#[test]
fn a_prefix_matches_inside_and_refuses_on_both_sides() {
    let e = d("10.1.0.0/16");
    assert!(e.matches_ip(ip("10.1.0.0"), 443, A));
    assert!(e.matches_ip(ip("10.1.255.255"), 443, A));
    assert!(!e.matches_ip(ip("10.0.255.255"), 443, A));
    assert!(!e.matches_ip(ip("10.2.0.0"), 443, A));
    assert!(!e.matches_ip(ip("10.1.0.1"), 80, A), "outside its ports");
}

#[test]
fn an_address_entry_never_matches_a_name_nor_a_name_entry_an_address() {
    assert!(!d("10.0.0.0/8").matches("ten.lan", 443, A));
    assert!(!d("ten.lan").matches_ip(ip("10.0.0.1"), 443, A));
    assert!(d("10.0.0.5").matches("10.0.0.5", 443, A), "an IP-literal host is matched as an address");
    assert!(d("[fd00::5]:22").matches("[fd00::5]", 22, A));
    assert!(d("10.0.0.5").is_address());
    assert!(!d("*.lan.example").is_address());
}

#[test]
fn the_canonical_prefix_drops_its_host_bits_and_maps_v4() {
    assert_eq!(d("10.1.2.3/16").to_string(), "10.1.0.0/16");
    assert_eq!(d("10.1.2.3/32").to_string(), "10.1.2.3");
    assert_eq!(d("[::ffff:10.0.0.0]/104:80").to_string(), "10.0.0.0/8:80");
    assert_eq!(d("::ffff:10.1.2.3").to_string(), "10.1.2.3");
    assert_eq!(d("[fd00::1]/8:22").to_string(), "[fd00::]/8:22");
    assert_eq!(d("fd00::1").to_string(), "[fd00::1]");
}

#[test]
fn the_metadata_address_never_matches_whatever_the_list_says() {
    for e in ["169.254.169.254", "169.254.0.0/16", "0.0.0.0/1", "128.0.0.0/1", "[fd00:ec2::254]", "[fd00::]/8"] {
        let e = d(e);
        assert!(!e.matches_ip(ip("169.254.169.254"), 443, A), "{e}");
        assert!(!e.matches_ip(ip("fd00:ec2::254"), 443, A), "{e}");
    }
    assert!(d("169.254.0.0/16").matches_ip(ip("169.254.169.253"), 443, A), "its neighbour still matches");
    let p = Policy { allow: DestinationSet::parse(&["169.254.0.0/16"]).unwrap(), block: DestinationSet::default() };
    assert!(!p.permits_addr(true, ip("169.254.169.254"), 443), "not even through an allowed name");
    assert!(p.permits_addr(true, ip("169.254.169.253"), 443));
}

#[test]
fn an_allowed_name_never_reaches_a_local_address_an_address_entry_does_not_name() {
    let p = Policy { allow: DestinationSet::parse(&["a.lan"]).unwrap(), block: DestinationSet::default() };
    for local in ["127.0.0.1", "127.8.9.1", "::1", "0.0.0.0", "::", "::ffff:127.0.0.1"] {
        assert!(!p.permits_addr(true, ip(local), 443), "{local}");
    }
    assert!(p.permits_addr(true, ip("10.0.0.1"), 443), "the positive control");
    let named = Policy { allow: DestinationSet::parse(&["127.0.0.1:5000"]).unwrap(), block: DestinationSet::default() };
    assert!(named.permits_addr(true, ip("127.0.0.1"), 5000), "an address entry naming it opens it");
    assert!(named.permits_addr(false, ip("127.0.0.1"), 5000));
}

#[test]
fn a_block_wins_over_an_allow() {
    let p = Policy {
        allow: DestinationSet::parse(&["*.corp.example", "10.0.0.0/8"]).unwrap(),
        block: DestinationSet::parse(&["hr.corp.example", "10.9.0.0/16"]).unwrap(),
    };
    assert_eq!(p.by_name("git.corp.example", 443), NameDecision::Allowed);
    assert_eq!(p.by_name("hr.corp.example", 443), NameDecision::Blocked);
    assert_eq!(p.by_name("example.org", 443), NameDecision::Undecided);
    assert!(p.permits_addr(false, ip("10.1.0.1"), 443));
    assert!(!p.permits_addr(false, ip("10.9.0.1"), 443), "a blocked prefix inside an allowed one");
    assert_eq!(p.by_name("hr.corp.example", 80), NameDecision::Blocked, "a bare block is every port");
    assert!(!p.permits_addr(true, ip("10.9.0.1"), 22));
    assert!(!p.permits_addr(true, ip("10.9.0.1"), 443), "an allowed name resolving into a blocked prefix");
    assert!(p.permits_addr(true, ip("203.0.113.1"), 443), "an allowed name, any unblocked address");
    assert!(!p.permits_addr(false, ip("203.0.113.1"), 443), "nothing allows it");
    assert!(p.allows_by_address());
    let names_only = Policy { allow: DestinationSet::parse(&["a.lan"]).unwrap(), block: DestinationSet::default() };
    assert!(!names_only.allows_by_address());
    assert!(!names_only.is_empty());
    assert!(Policy::default().is_empty());
}

#[test]
fn a_list_names_its_first_bad_entry_and_canonicalises_without_duplicates() {
    let err = DestinationSet::parse(&["a.lan", "b.lan", "*"]).unwrap_err();
    assert_eq!(err.index, 2);
    let s = DestinationSet::parse(&["A.lan", "a.lan.", "b.lan:22"]).unwrap();
    assert_eq!(s.canonical(), vec!["a.lan".to_string(), "b.lan:22".to_string()]);
    let many: Vec<String> = (0..=MAX_ENTRIES).map(|i| format!("h{i}.lan")).collect();
    assert_eq!(DestinationSet::parse(&many).unwrap_err().index, MAX_ENTRIES);
    assert!(DestinationSet::parse(&many[..MAX_ENTRIES]).is_ok());
    assert!(DestinationSet::parse_union(&many).is_ok(), "several lists flattened are not one list");
    assert_eq!(DestinationSet::parse_union(&["a.lan", "*"]).unwrap_err().index, 1);
    let (set, skipped) = DestinationSet::parse_allowed(&["a.lan", "*", "b.lan"]);
    assert_eq!(set.canonical(), vec!["a.lan".to_string(), "b.lan".to_string()]);
    assert_eq!(set.len(), 2);
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].0, "*");
}

#[test]
fn an_entry_is_read_up_to_its_length_cap_and_refused_past_it() {
    // `aaaaaaaaaa.lan:1`, padded with ports and a leading label byte to
    // exactly `len` bytes.
    let at = |len: usize| {
        let mut e = String::from("aaaaaaaaaa.lan:1");
        while e.len() + 2 <= len {
            e.push_str(",1");
        }
        if e.len() < len {
            e.insert(0, 'b');
        }
        e
    };
    assert_eq!(at(MAX_ENTRY_LEN).len(), MAX_ENTRY_LEN);
    assert!(Destination::parse(&at(MAX_ENTRY_LEN)).is_ok(), "an entry at the cap is read");
    assert_eq!(at(MAX_ENTRY_LEN + 1).len(), MAX_ENTRY_LEN + 1);
    assert_matches!(Destination::parse(&at(MAX_ENTRY_LEN + 1)), Err(DestinationError::TooLong(_)));
}

#[test]
fn the_internet_class_reads_only_in_its_exact_spelling_and_keeps_its_ports() {
    let bare = d("@internet");
    assert_eq!(bare.to_string(), "@internet");
    assert!(bare.matches("8.8.8.8", 443, A) && !bare.matches("8.8.8.8", 80, A), "allowed bare is 443");
    assert!(bare.matches("8.8.8.8", 80, Mode::Block), "blocked bare is every port");
    assert!(!bare.matches("example.org", 443, A), "never a name");
    assert!(!bare.matches("10.0.0.1", 443, A), "never a private address");
    assert!(bare.is_address());
    assert_eq!(d(" @internet:443,80 ").to_string(), "@internet:80,443");
    assert_eq!(d("@internet:1-65535").to_string(), "@internet:1-65535");
    for e in ["@Internet", "@internets", "@intranet", "@", "@internet/8", "@internet.com"] {
        assert_matches!(Destination::parse(e), Err(DestinationError::UnknownClass(_)), "{e}");
    }
    for e in ["@internet:", "@internet:0", "@internet:x"] {
        assert_matches!(Destination::parse(e), Err(DestinationError::BadPorts(_)), "{e}");
    }
    assert_matches!(Destination::parse("user@github.com"), Err(DestinationError::NotAHost(_)), "an `@` inside stays refused");
}

#[test]
fn the_internal_set_is_bounded_on_both_sides_of_each_range() {
    for internal in ["0.255.255.255", "10.0.0.0", "100.64.0.0", "100.127.255.255", "127.0.0.1", "169.254.0.1", "172.16.0.0",
                     "172.31.255.255", "192.0.0.255", "192.168.255.255", "198.18.0.0", "198.19.255.255", "224.0.0.1",
                     "240.0.0.0", "255.255.255.255", "::", "::1", "fc00::", "fdff::1", "fe80::", "febf::1", "ff02::1",
                     "::ffff:10.0.0.1", "::10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "64:ff9b::c000:1", "2002:c000:1::",
                     "fec0::1", "feff:ffff::1", "64:ff9b:1::808:808", "64:ff9b:1:ffff::1", "::ffff:0:a00:1"] {
        assert!(is_internal_ip(ip(internal)), "{internal}");
    }
    for public in ["1.0.0.0", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0",
                   "192.0.1.0", "192.167.255.255", "198.17.255.255", "198.20.0.0", "223.255.255.255", "fbff::1", "fe7f:ffff::1",
                   "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::", "64:ff9b:2::a00:1",
                   "64:ff9b:0:1::1", "::ffff:0:808:808", "::fffe:0:a00:1",
                   "64:ff9b::c000:101", "2002:c000:101::", "::ffff:192.0.1.1"] {
        assert!(!is_internal_ip(ip(public)), "{public}");
    }
}

#[test]
fn a_one_port_range_is_a_port() {
    assert_eq!(d("a.lan:5-5").to_string(), "a.lan:5");
    assert!(d("a.lan:5-5").matches("a.lan", 5, A));
}

#[test]
fn an_ipv6_prefix_masks_and_matches_its_own_bits() {
    assert_eq!(d("[2001:db8:1:2:3:4:5:6]/64").to_string(), "[2001:db8:1:2::]/64");
    assert_eq!(d("10.1.2.3/24").to_string(), "10.1.2.0/24");
    let e = d("[2001:db8::]/32");
    assert!(e.matches_ip(ip("2001:db8:ffff:ffff::1"), 443, A));
    assert!(e.matches_ip(ip("2001:db8::"), 443, A));
    assert!(!e.matches_ip(ip("2001:db9::"), 443, A));
    assert!(!e.matches_ip(ip("2001:db7:ffff::"), 443, A));
    // Below /96 an IPv4-mapped prefix stays IPv6, and never covers a v4 address.
    let short = d("[::ffff:0:0]/95");
    assert!(!short.matches_ip(ip("10.1.2.3"), 443, A));
    assert!(short.matches_ip(ip("::fffe:1:2"), 443, A));
}

#[test]
fn a_set_extends_and_matches_names_and_addresses() {
    let mut s = DestinationSet::parse(&["a.lan"]).unwrap();
    assert!(s.matches("a.lan", 443, A) && !s.matches("b.lan", 443, A));
    s.extend(DestinationSet::parse(&["b.lan", "10.0.0.0/8"]).unwrap());
    assert!(s.matches("b.lan", 443, A) && s.matches("10.1.1.1", 443, A) && !s.matches("c.lan", 443, A));
    assert!(s.has_addresses());
    assert!(!DestinationSet::parse(&["a.lan"]).unwrap().has_addresses());
}

#[test]
fn the_metadata_address_is_recognised_in_every_encoding_and_only_it() {
    for yes in ["169.254.169.254", "fd00:ec2::254", "::ffff:169.254.169.254", "::169.254.169.254",
                "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::"] {
        assert!(is_imds_ip(ip(yes)), "{yes}");
    }
    for no in ["169.254.169.253", "169.254.168.254", "fd00:ec2::253", "::ffff:169.254.169.253",
               "64:ff9b::a9fe:a9fd", "64:ff9b:1::a9fe:a9fe", "2002:a9fe:a9fd::", "2003:a9fe:a9fe::",
               "::1", "10.0.0.1"] {
        assert!(!is_imds_ip(ip(no)), "{no}");
    }
}

// A label starts with a letter: an all-digit name is an IPv4 literal,
// which is matched as an address.
fn label() -> impl Strategy<Value = String> {
    "[a-z]([a-z0-9-]{0,6}[a-z0-9])?"
}

fn name() -> impl Strategy<Value = String> {
    prop::collection::vec(label(), 1..4).prop_map(|l| l.join("."))
}

fn entry() -> impl Strategy<Value = String> {
    let ports = prop::option::of(prop::collection::vec((1u16..=65535, 0u16..50), 1..4).prop_map(|v| {
        v.iter()
            .map(|(a, w)| if *w == 0 { a.to_string() } else { format!("{a}-{}", a.saturating_add(*w)) })
            .collect::<Vec<_>>()
            .join(",")
    }));
    let target = prop_oneof![
        name(),
        prop::collection::vec(label(), 2..4).prop_map(|l| format!("*.{}", l.join("."))),
        (any::<u32>(), 1u8..=32).prop_map(|(a, l)| format!("{}/{l}", std::net::Ipv4Addr::from(a))),
        any::<u32>().prop_map(|a| std::net::Ipv4Addr::from(a).to_string()),
        (any::<u128>(), 1u8..=128).prop_map(|(a, l)| format!("[{}]/{l}", std::net::Ipv6Addr::from(a))),
        Just(INTERNET.to_string()),
    ];
    (target, ports).prop_map(|(t, p)| match p {
        Some(p) => format!("{t}:{p}"),
        None => t,
    })
}

proptest! {
    /// The canonical form reads back to the same entry, and is a fixed point.
    #[test]
    fn the_canonical_form_reads_back_to_the_same_entry(e in entry()) {
        if let Ok(parsed) = Destination::parse(&e) {
            let canon = parsed.to_string();
            let again = Destination::parse(&canon).unwrap();
            prop_assert_eq!(&again, &parsed);
            prop_assert_eq!(again.to_string(), canon);
        }
    }

    /// A suffix entry matches a name only when the name is strictly under
    /// the suffix, label-aligned.
    #[test]
    fn a_suffix_never_matches_a_name_outside_it(suffix in prop::collection::vec(label(), 2..3), host in name(), port in 1u16..=65535) {
        let suffix = suffix.join(".");
        let e = Destination::parse(&format!("*.{suffix}:1-65535")).unwrap();
        let host_matches = e.matches(&host, port, A);
        prop_assert_eq!(host_matches, host.ends_with(&format!(".{suffix}")));
        let under = format!("{host}.{suffix}");
        prop_assert!(e.matches(&under, port, A));
        prop_assert!(!e.matches(&suffix, port, A));
    }

    /// An exact entry matches its own name and no other.
    #[test]
    fn an_exact_name_never_matches_another_name(a in name(), b in name()) {
        let e = Destination::parse(&a).unwrap();
        prop_assert_eq!(e.matches(&b, 443, A), a == b);
    }

    /// A prefix entry matches exactly the addresses its mask covers.
    #[test]
    fn a_prefix_matches_exactly_its_mask(net in any::<u32>(), len in 1u8..=32, probe in any::<u32>()) {
        let e = Destination::parse(&format!("{}/{len}", std::net::Ipv4Addr::from(net))).unwrap();
        let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
        let probe_ip = IpAddr::V4(probe.into());
        let inside = net & mask == probe & mask && !is_imds_ip(probe_ip);
        prop_assert_eq!(e.matches_ip(probe_ip, 443, A), inside);
    }

    /// `@` opens only the one class: `@<t>` reads exactly when `t` is
    /// `internet` alone or followed by a port list that reads.
    #[test]
    fn only_the_internet_class_reads_after_an_at(t in "[a-zA-Z0-9:,./\\-]{0,16}") {
        let raw = format!("@{t}");
        let expected = t == "internet" || t.strip_prefix("internet:").is_some_and(|p| parse_ports(p).is_some());
        let parsed = Destination::parse(&raw);
        prop_assert_eq!(parsed.is_ok(), expected, "{}", raw);
        if let Ok(d) = parsed {
            prop_assert_eq!(d.target, Target::Internet);
        }
    }

    /// The class matches an address exactly when the SSRF classifier
    /// copy calls it public, never the metadata address, never a name.
    #[test]
    fn internet_is_the_complement_of_the_internal_set(v4 in any::<u32>(), v6 in any::<u128>(), host in name()) {
        let e = Destination::parse("@internet:1-65535").unwrap();
        for ip in [IpAddr::V4(v4.into()), IpAddr::V6(v6.into())] {
            prop_assert_eq!(e.matches_ip(ip, 443, A), !is_internal_ip(ip) && !is_imds_ip(ip), "{}", ip);
        }
        prop_assert!(!e.matches_name(&host, 443, A));
    }

    /// No entry the parser accepts ever matches the metadata address.
    #[test]
    fn no_entry_matches_the_metadata_address(e in entry(), port in 1u16..=65535) {
        if let Ok(parsed) = Destination::parse(&e) {
            prop_assert!(!parsed.matches_ip(ip("169.254.169.254"), port, A));
            prop_assert!(!parsed.matches_ip(ip("fd00:ec2::254"), port, A));
        }
    }
}

// Deliberately NOT a property: that every generated entry parses. The
// generator emits port ranges past 65535 (saturated) and single-label
// suffixes are refused by design; acceptance is pinned by the example
// tests above.

mod policy {
    use super::super::*;
    use proptest::prelude::*;

    const NAMES: [&str; 6] = ["a.corp.example", "b.corp.example", "corp.example", "pypi.org", "x.pypi.org", "github.com"];
    const ADDRS: [&str; 9] = [
        "10.1.2.3", "192.168.1.1", "8.8.8.8", "127.0.0.1", "169.254.169.254", "fd00::1", "2001:db8::1",
        "2606:4700::1111", "::ffff:8.8.4.4",
    ];
    const ENTRIES: [&str; 12] = [
        "a.corp.example", "*.corp.example", "pypi.org:443,8080", "*.pypi.org", "10.0.0.0/8", "8.8.8.8",
        "127.0.0.1", "[fd00::]/8", "github.com:22", "192.168.1.1:80", "@internet", "@internet:1-65535",
    ];

    fn set(picks: &[usize]) -> DestinationSet {
        let entries: Vec<&str> = picks.iter().map(|i| ENTRIES[i % ENTRIES.len()]).collect();
        DestinationSet::parse(&entries).unwrap()
    }

    fn arb_policy() -> impl Strategy<Value = Policy> {
        (proptest::collection::vec(0usize..12, 0..5), proptest::collection::vec(0usize..12, 0..4))
            .prop_map(|(a, b)| Policy { allow: set(&a), block: set(&b) })
    }

    /// The verdict, spelled out: block, then allow, then refuse.
    fn reference(p: &Policy, name: Option<&str>, ip: IpAddr, port: u16) -> bool {
        let name_allowed = match name {
            Some(n) if p.block.matches_name(n, port, Mode::Block) => return false,
            Some(n) => p.allow.matches_name(n, port, Mode::Allow),
            None => false,
        };
        let canon = canonical_ip(ip);
        let local = canon.is_loopback() || canon.is_unspecified();
        !is_imds_ip(ip)
            && !p.block.matches_ip(ip, port, Mode::Block)
            && ((name_allowed && !local) || p.allow.matches_ip(ip, port, Mode::Allow))
    }

    fn verdict(p: &Policy, name: Option<&str>, ip: IpAddr, port: u16) -> bool {
        p.permits(name, ip, port)
    }

    proptest! {
        #[test]
        fn a_policy_is_block_then_allow_then_refuse(p in arb_policy(), n in 0usize..7, a in 0usize..9, port in prop::sample::select(vec![22u16, 80, 443, 8080])) {
            let name = NAMES.get(n).copied();
            let ip: IpAddr = ADDRS[a].parse().unwrap();
            prop_assert_eq!(verdict(&p, name, ip, port), reference(&p, name, ip, port));
        }

        #[test]
        fn nothing_a_block_entry_names_is_ever_permitted(p in arb_policy(), n in 0usize..7, a in 0usize..9, port in prop::sample::select(vec![22u16, 80, 443, 8080])) {
            let name = NAMES.get(n).copied();
            let ip: IpAddr = ADDRS[a].parse().unwrap();
            let blocked = name.is_some_and(|n| p.block.matches_name(n, port, Mode::Block)) || p.block.matches_ip(ip, port, Mode::Block);
            if blocked || is_imds_ip(ip) {
                prop_assert!(!verdict(&p, name, ip, port));
            }
        }

        #[test]
        fn the_empty_policy_permits_nothing(n in 0usize..7, a in 0usize..9, port in prop::sample::select(vec![22u16, 80, 443, 8080])) {
            let p = Policy::default();
            let ip: IpAddr = ADDRS[a].parse().unwrap();
            prop_assert!(!verdict(&p, NAMES.get(n).copied(), ip, port));
            prop_assert!(p.is_empty());
        }
    }

    fn internet_allowed(block: &[&str], allow_names: &[&str]) -> Policy {
        let mut allow: Vec<&str> = vec!["@internet:1-65535"];
        allow.extend_from_slice(allow_names);
        Policy { allow: DestinationSet::parse(&allow).unwrap(), block: DestinationSet::parse(block).unwrap() }
    }

    #[test]
    fn internet_reaches_a_public_host_and_no_private_loopback_or_metadata_one() {
        let p = internet_allowed(&[], &[]);
        assert_eq!(p.by_name("example.org", 443), NameDecision::Undecided, "a class never decides a name");
        assert!(p.allows_by_address(), "so the guard resolves it and checks each address");
        for public in ["93.184.215.14", "2606:4700::1111", "::ffff:93.184.215.14"] {
            assert!(verdict(&p, Some("example.org"), public.parse().unwrap(), 443), "{public}");
            assert!(verdict(&p, None, public.parse().unwrap(), 22), "{public} as a literal, any port");
        }
        for private in ["10.1.2.3", "192.168.0.1", "100.64.0.1", "127.0.0.1", "::1", "0.0.0.0", "fd12::1", "fe80::1",
                        "169.254.169.254", "fd00:ec2::254", "::ffff:10.0.0.1", "2002:0a00:0001::"] {
            assert!(!verdict(&p, Some("example.org"), private.parse().unwrap(), 443), "{private}");
        }
        assert!(!p.is_empty());
        // The positive control's negative: without Internet the same host is refused.
        assert!(!verdict(&Policy::default(), Some("example.org"), "93.184.215.14".parse().unwrap(), 443));
    }

    #[test]
    fn a_name_allowed_beside_internet_reaches_its_private_address_unless_a_block_names_it() {
        let p = internet_allowed(&[], &["git.corp.example"]);
        assert!(verdict(&p, Some("git.corp.example"), "10.1.2.3".parse().unwrap(), 443));
        assert!(!verdict(&p, Some("other.corp.example"), "10.1.2.3".parse().unwrap(), 443), "an unnamed host is not");
        let blocked = internet_allowed(&["10.0.0.0/8"], &["git.corp.example"]);
        assert!(!verdict(&blocked, Some("git.corp.example"), "10.1.2.3".parse().unwrap(), 443), "a block still wins");
    }

    #[test]
    fn internet_in_a_block_refuses_every_public_address() {
        let p = Policy {
            allow: DestinationSet::parse(&["github.com", "10.0.0.0/8:1-65535"]).unwrap(),
            block: DestinationSet::parse(&["@internet"]).unwrap(),
        };
        assert!(!verdict(&p, Some("github.com"), "140.82.112.3".parse().unwrap(), 443));
        assert!(!verdict(&p, None, "8.8.8.8".parse().unwrap(), 53), "a bare block is every port");
        assert!(verdict(&p, None, "10.9.9.9".parse().unwrap(), 22), "a private address it does not name");
    }

    #[test]
    fn the_seeded_internal_networks_list_beside_internet_blocks_each_range() {
        let seed: serde_json::Value =
            serde_json::from_str(include_str!("../../../seeds/destination_lists/internal-networks.json")).unwrap();
        let entries: Vec<String> = serde_json::from_value(seed["entries"].clone()).unwrap();
        let p = Policy { block: DestinationSet::parse(&entries).unwrap(), allow: DestinationSet::parse(&["@internet:1-65535", "*.corp.example"]).unwrap() };
        for inside in ["10.1.2.3", "172.20.0.1", "192.168.0.10", "100.100.1.1", "169.254.1.1", "127.0.0.1", "192.0.0.8", "239.1.1.1", "250.0.0.1", "fd12::1", "fe80::1", "::ffff:10.0.0.1", "::10.0.0.1", "fec0::1", "64:ff9b:1::a00:1", "::ffff:0:a00:1"] {
            assert!(!p.permits_addr(true, inside.parse().unwrap(), 443), "{inside}");
        }
        for outside in ["8.8.8.8", "172.32.0.1", "2001:4860::8888"] {
            assert!(p.permits_addr(false, outside.parse().unwrap(), 443), "{outside}");
        }
    }
}


#[test]
fn an_entry_says_what_kind_of_place_it_names() {
    for (entry, reach) in [
        ("git.corp.example:22", Reach::Host),
        ("*.corp.example", Reach::Subdomains),
        ("@internet", Reach::Internet),
        ("8.8.8.8", Reach::Address),
        ("8.8.0.0/16", Reach::Address),
        ("9.0.0.0/8", Reach::Address),
        ("[2001:4860::]/32", Reach::Address),
        ("10.0.0.0/8", Reach::Private),
        ("10.1.2.3", Reach::Private),
        ("8.0.0.0/7", Reach::Private),
        ("172.0.0.0/8", Reach::Private),
        ("192.0.0.0/8", Reach::Private),
        ("127.0.0.1:5432", Reach::Private),
        ("[::1]", Reach::Private),
        ("[fd00::]/8", Reach::Private),
        ("[fc00::]/6", Reach::Private),
        ("169.254.0.0/16", Reach::Private),
        ("169.254.169.254", Reach::Metadata),
        ("[fd00:ec2::254]", Reach::Metadata),
        ("[::ffff:169.254.169.254]", Reach::Metadata),
    ] {
        assert_eq!(Destination::parse(entry).unwrap().reach(), reach, "{entry}");
    }
}

#[test]
fn only_an_entry_of_one_host_is_single() {
    let one = |e: &str| Destination::parse(e).unwrap().single();
    assert_eq!(one("A.example:8000-9000,22"), Some(("a.example".into(), 22)));
    assert_eq!(one("10.0.0.1"), Some(("10.0.0.1".into(), DEFAULT_PORT)));
    for wide in ["*.a.example", "10.0.0.0/31", "@internet"] {
        assert_eq!(one(wide), None, "{wide}");
    }
}

#[test]
fn an_entry_covers_what_is_certainly_inside_it() {
    let of = |a: &str, b: &str, mode| Destination::parse(a).unwrap().covers(&Destination::parse(b).unwrap(), mode);
    for (wide, narrow) in [
        ("a.example", "a.example"),
        ("a.example:1-100", "a.example:22,80"),
        ("a.example:443", "a.example"),
        ("*.example.com", "git.example.com"),
        ("*.example.com", "*.eu.example.com"),
        ("10.0.0.0/8", "10.1.0.0/16"),
        ("@internet:1-65535", "8.8.8.8:53"),
        ("@internet:1-65535", "@internet"),
    ] {
        assert!(of(wide, narrow, Mode::Allow), "{wide} covers {narrow}");
    }
    for (one, other) in [
        ("a.example", "b.example"),
        ("a.example", "a.example:22"),
        ("*.example.com", "example.com"),
        ("*.example.com", "badexample.com"),
        ("git.example.com", "*.example.com"),
        ("10.1.0.0/16", "10.0.0.0/8"),
        ("@internet", "10.0.0.1"),
        ("@internet:1-65535", "8.0.0.0/5"),
        // It may lead to an address inside the network.
        ("@internet:1-65535", "github.com:22"),
        ("10.0.0.0/8", "@internet"),
    ] {
        assert!(!of(one, other, Mode::Allow), "{one} does not cover {other}");
    }
    assert!(of("a.example", "a.example:22", Mode::Block), "a block without ports is of every port");
    assert!(!of("a.example:22", "a.example", Mode::Block));
}

#[test]
fn a_policy_opens_what_another_does_not_allow_or_blocks() {
    let policy = |allow: &[&str], block: &[&str]| Policy {
        allow: DestinationSet::parse(allow).unwrap(),
        block: DestinationSet::parse(block).unwrap(),
    };
    let base = policy(&["@internet:1-65535", "*.corp.example"], &["paste.site.example", "203.0.113.0/24", "10.0.0.0/8"]);
    let opens = |allow: &[&str], block: &[&str]| policy(allow, block).opens_beyond(&base);
    // The same blocks: only what is allowed counts.
    let same = ["paste.site.example", "203.0.113.0/24", "10.0.0.0/8"];
    assert!(opens(&["@internet", "8.8.8.8", "git.corp.example"], &same).is_empty());
    assert_eq!(opens(&["@internet", "db.example:5432"], &same), ["db.example:5432"]);
    // A wider block holds the narrower one.
    assert!(opens(&["@internet"], &["*.site.example", "203.0.0.0/16"]).is_empty());
    // Without them, the ones the allowed entries reach: not the private
    // network, which the Internet does not hold.
    assert_eq!(opens(&["@internet"], &[]), ["paste.site.example", "203.0.113.0/24"]);
    // An allowed name may lead to a blocked address: the name is said.
    assert_eq!(opens(&["git.corp.example"], &["paste.site.example"]), ["git.corp.example"]);
    // A blocked name is behind the Internet, however it is written.
    assert_eq!(opens(&["8.8.8.8"], &["203.0.113.0/24"]), Vec::<String>::new());
    assert!(opens(&["128.0.0.0/1"], &["203.0.113.0/24"]).contains(&"paste.site.example".to_string()));
    // Only the part that the profile opens is said, on the ports it opens.
    assert_eq!(opens(&["203.0.113.9"], &["*.site.example"]), ["203.0.113.9"]);
    assert_eq!(opens(&["@internet:1-65535"], &["paste.site.example:1-1000", "203.0.113.0/24"]), ["paste.site.example:1-65535"]);
    // An entry that is new hides no block that is gone.
    let narrow = policy(&["@internet"], &["203.0.113.0/24", "paste.site.example"]);
    let bare = |allow: &[&str]| policy(allow, &[]).opens_beyond(&narrow);
    assert_eq!(bare(&["@internet:1-65535"]), ["@internet:1-65535", "203.0.113.0/24:1-65535", "paste.site.example:1-65535"]);
    assert_eq!(bare(&["*.site.example"]), ["*.site.example", "paste.site.example"]);
    // Whatever is said reads back, a long name with many ports too.
    let ports: Vec<String> = (0..45).map(|i| (10_000 + 2 * i).to_string()).collect();
    let name = format!("{}.site.example", "a".repeat(60));
    let said = policy(&[&format!("@internet:{}", ports.join(","))], &[]).opens_beyond(&policy(&["@internet:1-65535"], &[&name]));
    assert_eq!(said, [format!("{name}:10000-10088")]);
    assert!(DestinationSet::parse(&said).is_ok());
    // Judged on its own ports, not on the range that is said.
    let many = ports.join(",");
    let own = policy(&[&format!("@internet:{many}")], &[&format!("*.site.example:{many}")]);
    assert!(own.opens_beyond(&policy(&["@internet:1-65535"], &[&name])).is_empty());
    // The metadata address is never open.
    let metadata = policy(&["@internet", "*.corp.example"], &["169.254.169.254"]);
    assert_eq!(policy(&["169.254.0.0/16"], &[]).opens_beyond(&metadata), ["169.254.0.0/16"]);
    assert!(policy(&["git.corp.example"], &[]).opens_beyond(&metadata).is_empty());
    // What the profile blocks itself is not open, whatever it allows.
    assert!(opens(&["@internet", "paste.site.example"], &same).is_empty());
    assert!(opens(&["paste.site.example"], &["*.site.example", "203.0.113.0/24"]).is_empty());
    // Ranges with no public address are not behind the Internet; one that
    // holds some is.
    let wide = policy(&["@internet"], &["224.0.0.0/4", "240.0.0.0/4", "100.64.0.0/10", "fc00::/7", "::1", "192.0.0.0/8", "b.example:22"]);
    assert_eq!(policy(&["@internet"], &[]).opens_beyond(&wide), ["192.0.0.0/8"]);
    // Nothing allowed, nothing opened.
    assert!(opens(&[], &[]).is_empty());
    assert!(policy(&["@internet"], &[]).allows_beyond(&base).is_empty());
}
