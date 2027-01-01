//! A tenant's destination lists: named sets of network destinations that a
//! consumer attaches as **allow** or **block** — the sandbox guard on a
//! developer's machine, and the built-in Web tool's URL filter.
//!
//! A list is only a set of destinations; what a match means is the
//! attachment's. It is not the platform's internal-egress list, which decides
//! what the gateway itself may reach, and it never widens that list. Pure,
//! like the rest of the crate: the CLI's guard and the server's Web filter
//! read it.
//!
//! An entry is `<target>[:<ports>]`:
//! - a host name, matched exactly (`git.corp.example`);
//! - `*.<suffix>` — every name **under** the suffix, never the bare suffix
//!   (`*.corp.example` matches `a.corp.example`, not `corp.example`); the
//!   suffix has at least two labels, so `*.com` is refused;
//! - an IPv4 or IPv6 address, or a CIDR prefix (`10.0.0.0/8`,
//!   `[fd00::]/8`; an IPv6 target carrying ports is bracketed);
//! - `@internet` — the address class of every public address: each address
//!   the server's SSRF guard does not call internal ([`is_internal_ip`]);
//! - `<ports>`: a comma-separated list of ports and ranges (`443,8000-8100`).
//!   Without it, what the entry names is the attachment's ([`Mode`]): an
//!   allowed entry is port 443 only, a blocked one every port — a host an
//!   administrator blocks is blocked whole.
//!
//! Refused: `*`, a prefix of length zero, a scheme or a path, and any other
//! `@` class. The cloud instance-metadata address never matches any entry,
//! whatever the list says.
//!
//! A name entry matches a name; an address, prefix or class entry matches an
//! address — an IP-literal target, or (for the sandbox guard, which resolves)
//! the address a name resolved to. Matching never resolves.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The most entries one list holds.
pub const MAX_ENTRIES: usize = 512;
/// The longest entry read.
pub const MAX_ENTRY_LEN: usize = 300;

/// The port an allowed entry without ports names.
pub const DEFAULT_PORT: u16 = 443;

/// How a list is attached, which decides what an entry without ports names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Port [`DEFAULT_PORT`] only.
    Allow,
    /// Every port.
    Block,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    Exact(String),
    Suffix(String),
    Net(Prefix),
    /// `@internet`: every address [`is_internal_ip`] does not call internal.
    Internet,
}

/// True when every port of `ports` is in one of `spans`.
fn within(ports: &[Span], spans: &[Span]) -> bool {
    ports.iter().all(|p| spans.iter().any(|s| s.first <= p.first && p.last <= s.last))
}

impl Target {
    fn is_address(&self) -> bool {
        matches!(self, Target::Net(_) | Target::Internet)
    }

    /// See [`Destination::covers`].
    fn covers(&self, other: &Target) -> bool {
        let under = |name: &str, suffix: &str| name.strip_suffix(suffix).is_some_and(|rest| rest.len() > 1 && rest.ends_with('.'));
        match (self, other) {
            (Target::Exact(a), Target::Exact(b)) => a == b,
            (Target::Suffix(s), Target::Exact(name)) => under(name, s),
            (Target::Suffix(s), Target::Suffix(t)) => s == t || under(t, s),
            (Target::Net(a), Target::Net(b)) => a.covers(*b),
            (Target::Internet, Target::Net(net)) => !net.holds_private(),
            (Target::Internet, Target::Internet) => true,
            _ => false,
        }
    }
}

/// The spelling of the [`Target::Internet`] class.
pub const INTERNET: &str = "@internet";

/// An inclusive port range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Span {
    first: u16,
    last: u16,
}

/// One parsed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    target: Target,
    /// Sorted, non-overlapping, non-adjacent, never empty; `None` when the
    /// entry states no ports (see [`Mode`]).
    ports: Option<Vec<Span>>,
}

/// What kind of place an entry names, for a person who decides on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// One host name.
    Host,
    /// Every name under a suffix.
    Subdomains,
    /// A public address or prefix.
    Address,
    /// An address or a prefix holding one that is not public: this machine, a
    /// private network.
    Private,
    /// The whole public Internet.
    Internet,
    /// The cloud metadata address alone, which no entry ever matches.
    Metadata,
}

/// Why an entry is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DestinationError {
    #[error("'{0}' is too long")]
    TooLong(String),
    #[error("'{0}' is empty")]
    Empty(String),
    #[error("'{0}' names every destination")]
    Everything(String),
    #[error("'{0}' carries a scheme or a path: write only the host")]
    NotAHost(String),
    #[error("'{0}' is not a host name, `*.suffix`, an IP address or a CIDR prefix")]
    BadTarget(String),
    #[error("'{0}' is a suffix of a single label: name at least two (`*.corp.example`)")]
    BareSuffix(String),
    #[error("'{0}' carries a bad port list: ports are 1-65535, a range is `first-last`")]
    BadPorts(String),
    #[error("'{0}' is not an address class: the one class is `@internet`")]
    UnknownClass(String),
}

impl Destination {
    /// Parse one entry (see the module doc). Surrounding whitespace is
    /// trimmed; a name is lowercased without a trailing dot.
    pub fn parse(raw: &str) -> Result<Destination, DestinationError> {
        let entry = raw.trim();
        let owned = || entry.to_string();
        if entry.len() > MAX_ENTRY_LEN {
            return Err(DestinationError::TooLong(entry.chars().take(40).collect()));
        }
        if entry.is_empty() {
            return Err(DestinationError::Empty(owned()));
        }
        if let Some(rest) = entry.strip_prefix(INTERNET) {
            let ports = match rest.strip_prefix(':') {
                Some(p) => Some(parse_ports(p).ok_or_else(|| DestinationError::BadPorts(owned()))?),
                None if rest.is_empty() => None,
                None => return Err(DestinationError::UnknownClass(owned())),
            };
            return Ok(Destination { target: Target::Internet, ports });
        }
        if entry.starts_with('@') {
            return Err(DestinationError::UnknownClass(owned()));
        }
        if entry.contains("://") || entry.contains('?') || entry.contains('#') || entry.contains('@') {
            return Err(DestinationError::NotAHost(owned()));
        }
        let (target, ports) = split_ports(entry).ok_or_else(|| DestinationError::BadTarget(owned()))?;
        let ports = match ports {
            None => None,
            Some(p) => Some(parse_ports(p).ok_or_else(|| DestinationError::BadPorts(owned()))?),
        };
        let target = parse_target(target).map_err(|e| e(owned()))?;
        Ok(Destination { target, ports })
    }

    /// True when `host` (a name, or an IP literal with or without brackets) on
    /// `port` is inside this entry, attached as `mode`. A name never matches
    /// an address entry, nor an address a name entry.
    pub fn matches(&self, host: &str, port: u16, mode: Mode) -> bool {
        match host_ip(host) {
            Some(ip) => self.matches_ip(ip, port, mode),
            None => self.matches_name(host, port, mode),
        }
    }

    /// True when the name `host` on `port` is inside this (name) entry.
    pub fn matches_name(&self, host: &str, port: u16, mode: Mode) -> bool {
        if !self.has_port(port, mode) {
            return false;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        match &self.target {
            Target::Exact(name) => *name == host,
            Target::Suffix(suffix) => {
                host.len() > suffix.len() + 1
                    && host.ends_with(suffix.as_str())
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            }
            Target::Net(_) | Target::Internet => false,
        }
    }

    /// True when the address `ip` on `port` is inside this (address or
    /// class) entry. The metadata address is never inside any entry.
    pub fn matches_ip(&self, ip: IpAddr, port: u16, mode: Mode) -> bool {
        let inside = match &self.target {
            Target::Net(net) => net.contains(ip),
            Target::Internet => !is_internal_ip(ip),
            Target::Exact(_) | Target::Suffix(_) => return false,
        };
        inside && self.has_port(port, mode) && !is_imds_ip(ip)
    }

    /// True for an address, prefix or class entry, which only a resolved or
    /// literal address can match.
    pub fn is_address(&self) -> bool {
        self.target.is_address()
    }

    /// The kind of place this entry names. A prefix is [`Reach::Private`] when
    /// its first or its last address is, or when it is so short that private
    /// ranges lie inside it.
    pub fn reach(&self) -> Reach {
        let net = match &self.target {
            Target::Exact(_) => return Reach::Host,
            Target::Suffix(_) => return Reach::Subdomains,
            Target::Internet => return Reach::Internet,
            Target::Net(net) => *net,
        };
        if net.is_one() && is_imds_ip(net.addr) {
            return Reach::Metadata;
        }
        if net.holds_private() { Reach::Private } else { Reach::Address }
    }

    /// The one host and the first port this entry names, as an allow entry;
    /// `None` when it names more than one host.
    pub fn single(&self) -> Option<(String, u16)> {
        let host = match &self.target {
            Target::Exact(name) => name.clone(),
            Target::Net(net) if net.is_one() => net.addr.to_string(),
            _ => return None,
        };
        let port = self.ports.as_ref().and_then(|p| p.first()).map_or(DEFAULT_PORT, |s| s.first);
        Some((host, port))
    }

    /// The ports it names, attached as `mode`.
    fn spans(&self, mode: Mode) -> Vec<Span> {
        match (&self.ports, mode) {
            (Some(spans), _) => spans.clone(),
            (None, Mode::Allow) => vec![Span { first: DEFAULT_PORT, last: DEFAULT_PORT }],
            (None, Mode::Block) => vec![Span { first: 1, last: u16::MAX }],
        }
    }

    /// True when every destination of `other` is one of this entry's, both
    /// attached as `mode`. A name is never inside an address entry, the
    /// Internet included: it may lead to an internal address, which an allowed
    /// name opens and that entry does not.
    pub fn covers(&self, other: &Destination, mode: Mode) -> bool {
        self.target.covers(&other.target) && within(&other.spans(mode), &self.spans(mode))
    }

    /// True when this block entry refuses all that the allow entry `allowed`
    /// opens, by what it names.
    fn refuses(&self, allowed: &Destination) -> bool {
        self.target.covers(&allowed.target) && within(&allowed.spans(Mode::Allow), &self.spans(Mode::Block))
    }

    /// The part of the allow entry `allowed` that this block entry refuses, or
    /// may, as an allow entry. A blocked name is behind the Internet; that one
    /// is behind a few addresses is too unlikely to say. What an allowed name
    /// leads to is not known here: that name is the answer to an address block.
    fn refused_of(&self, allowed: &Destination) -> Option<Destination> {
        use Target::{Exact, Internet, Net, Suffix};
        let (blocked, open) = (&self.target, &allowed.target);
        let target = match (blocked, open) {
            (Net(net), Internet) => net.holds_public().then_some(blocked),
            (Internet, Net(net)) => net.holds_public().then_some(open),
            (Exact(_) | Suffix(_), Internet) => Some(blocked),
            (Exact(_) | Suffix(_), Net(net)) => net.is_wide().then_some(blocked),
            (Net(_) | Internet, Exact(_) | Suffix(_)) => Some(open),
            (a, b) if a.covers(b) => Some(open),
            (a, b) => b.covers(a).then_some(blocked),
        }?;
        let blocks = self.spans(Mode::Block);
        let ports: Vec<Span> = allowed
            .spans(Mode::Allow)
            .iter()
            .flat_map(|a| blocks.iter().map(|b| Span { first: a.first.max(b.first), last: a.last.min(b.last) }))
            .filter(|s| s.first <= s.last)
            .collect();
        let default = [Span { first: DEFAULT_PORT, last: DEFAULT_PORT }];
        (!ports.is_empty()).then(|| Destination { target: target.clone(), ports: (ports != default).then_some(ports) })
    }

    /// The entry, or where its text is too long to parse (the longest name with
    /// a long list of ports), the same target on the one range around its ports.
    fn sayable(mut self) -> Destination {
        if self.to_string().len() > MAX_ENTRY_LEN
            && let Some(ports) = &mut self.ports
            && let (Some(first), Some(last)) = (ports.iter().map(|s| s.first).min(), ports.iter().map(|s| s.last).max())
        {
            *ports = vec![Span { first, last }];
        }
        self
    }

    fn has_port(&self, port: u16, mode: Mode) -> bool {
        match (&self.ports, mode) {
            (Some(spans), _) => spans.iter().any(|s| s.first <= port && port <= s.last),
            (None, Mode::Allow) => port == DEFAULT_PORT,
            (None, Mode::Block) => true,
        }
    }
}

/// The canonical form: what is stored and shown, and what [`Destination::parse`]
/// reads back to the same entry. Ports are written as the entry states them.
impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.target {
            Target::Exact(name) => write!(f, "{name}")?,
            Target::Suffix(suffix) => write!(f, "*.{suffix}")?,
            Target::Internet => f.write_str(INTERNET)?,
            Target::Net(net) => {
                let full = if net.addr.is_ipv4() { 32 } else { 128 };
                match (net.addr, net.len == full) {
                    (IpAddr::V4(v4), true) => write!(f, "{v4}")?,
                    (IpAddr::V4(v4), false) => write!(f, "{v4}/{}", net.len)?,
                    (IpAddr::V6(v6), true) => write!(f, "[{v6}]")?,
                    (IpAddr::V6(v6), false) => write!(f, "[{v6}]/{}", net.len)?,
                }
            }
        }
        let Some(ports) = &self.ports else {
            return Ok(());
        };
        f.write_str(":")?;
        for (i, span) in ports.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            if span.first == span.last {
                write!(f, "{}", span.first)?;
            } else {
                write!(f, "{}-{}", span.first, span.last)?;
            }
        }
        Ok(())
    }
}

/// A host as an address: an IP literal, bracketed or not.
pub fn host_ip(host: &str) -> Option<IpAddr> {
    host.trim_start_matches('[').trim_end_matches(']').parse().ok()
}

fn masked(net: Prefix) -> IpAddr {
    match net.addr {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(net.len)).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(net.len)).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    }
}

/// Split `<target>[:<ports>]`. A bracketed target ends at its `]`; an
/// unbracketed one holding two or more `:` is a bare IPv6 address or prefix
/// and carries no ports.
fn split_ports(entry: &str) -> Option<(&str, Option<&str>)> {
    if entry.starts_with('[') {
        let close = entry.find(']')?;
        let rest = &entry[close + 1..];
        // `[v6]`, `[v6]/len`, then optionally `:ports`.
        let (len_part, ports): (&str, Option<&str>) = match rest.split_once(':') {
            Some((len_part, ports)) => (len_part, Some(ports)),
            None => (rest, None),
        };
        if !len_part.is_empty() && !len_part.starts_with('/') {
            return None;
        }
        return Some((&entry[..close + 1 + len_part.len()], ports));
    }
    if entry.matches(':').count() >= 2 {
        return Some((entry, None));
    }
    Some(match entry.split_once(':') {
        Some((target, ports)) => (target, Some(ports)),
        None => (entry, None),
    })
}

fn parse_ports(list: &str) -> Option<Vec<Span>> {
    let mut spans = Vec::new();
    for part in list.split(',') {
        let part = part.trim();
        let (first, last) = match part.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        // `last` is never 0: `first` is not, and is at most `last`.
        let first: u16 = first.parse().ok().filter(|p| *p > 0)?;
        let last: u16 = last.parse().ok()?;
        if first > last {
            return None;
        }
        spans.push(Span { first, last });
    }
    spans.sort();
    let mut merged: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        match merged.last_mut() {
            Some(prev) if u32::from(span.first) <= u32::from(prev.last) + 1 => {
                prev.last = prev.last.max(span.last);
            }
            _ => merged.push(span),
        }
    }
    Some(merged)
}

type Refusal = fn(String) -> DestinationError;

fn parse_target(target: &str) -> Result<Target, Refusal> {
    if target == "*" || target == "*." {
        return Err(DestinationError::Everything);
    }
    if let Some(suffix) = target.strip_prefix("*.") {
        let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
        if !is_host_name(&suffix) {
            return Err(DestinationError::BadTarget);
        }
        if !suffix.contains('.') {
            return Err(DestinationError::BareSuffix);
        }
        return Ok(Target::Suffix(suffix));
    }
    if let Some((addr, len)) = target.split_once('/') {
        let Some(addr) = host_ip(addr) else {
            return Err(if is_host_name(addr) { DestinationError::NotAHost } else { DestinationError::BadTarget });
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len: u8 = len.parse().ok().filter(|l| *l <= max).ok_or(DestinationError::BadTarget as Refusal)?;
        let net = prefix(addr, len);
        if net.len == 0 {
            return Err(DestinationError::Everything);
        }
        return Ok(Target::Net(Prefix { addr: masked(net), len: net.len }));
    }
    if let Some(addr) = host_ip(target) {
        let addr = canonical_ip(addr);
        let len = if addr.is_ipv4() { 32 } else { 128 };
        return Ok(Target::Net(Prefix { addr, len }));
    }
    let name = target.trim_end_matches('.').to_ascii_lowercase();
    if !is_host_name(&name) {
        return Err(DestinationError::BadTarget);
    }
    Ok(Target::Exact(name))
}

/// A list's entries, parsed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DestinationSet {
    entries: Vec<Destination>,
}

/// An entry of a list that does not parse, by its position.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("entry {index}: {error}")]
pub struct ListError {
    pub index: usize,
    pub error: DestinationError,
}

impl DestinationSet {
    /// Parse one list's entries; the first that does not parse refuses the
    /// list, and so does a list longer than [`MAX_ENTRIES`].
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<DestinationSet, ListError> {
        if entries.len() > MAX_ENTRIES {
            return Err(ListError {
                index: MAX_ENTRIES,
                error: DestinationError::TooLong(format!("{} entries", entries.len())),
            });
        }
        Self::parse_union(entries)
    }

    /// Parse the entries of several lists flattened together — what a
    /// consumer receives — with no cap on their number: each list was capped
    /// when it was saved.
    pub fn parse_union<S: AsRef<str>>(entries: &[S]) -> Result<DestinationSet, ListError> {
        let entries = entries
            .iter()
            .enumerate()
            .map(|(index, e)| Destination::parse(e.as_ref()).map_err(|error| ListError { index, error }))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(DestinationSet { entries })
    }

    /// The entries' canonical forms, in order, duplicates removed.
    pub fn canonical(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::with_capacity(self.entries.len());
        for e in &self.entries {
            let s = e.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
        out
    }

    /// Parse the flattened union of allowed entries leniently: an entry this
    /// build cannot read is left out (it allows less) and returned beside the
    /// set, for the caller to report. Blocked entries are never read this way
    /// — leaving one out would allow what it blocks ([`Self::parse_union`]).
    pub fn parse_allowed<S: AsRef<str>>(entries: &[S]) -> (DestinationSet, Vec<(String, DestinationError)>) {
        let mut set = DestinationSet::default();
        let mut skipped = Vec::new();
        for e in entries {
            match Destination::parse(e.as_ref()) {
                Ok(d) => set.entries.push(d),
                Err(err) => skipped.push((e.as_ref().to_string(), err)),
            }
        }
        (set, skipped)
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Add another set's entries.
    pub fn extend(&mut self, other: DestinationSet) {
        self.entries.extend(other.entries);
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// True when an address or prefix entry is in the set — only then can a
    /// resolved address of a name the set does not name match it.
    pub fn has_addresses(&self) -> bool {
        self.entries.iter().any(Destination::is_address)
    }

    /// See [`Destination::matches`].
    pub fn matches(&self, host: &str, port: u16, mode: Mode) -> bool {
        self.entries.iter().any(|e| e.matches(host, port, mode))
    }

    /// See [`Destination::matches_name`].
    pub fn matches_name(&self, host: &str, port: u16, mode: Mode) -> bool {
        self.entries.iter().any(|e| e.matches_name(host, port, mode))
    }

    /// See [`Destination::matches_ip`].
    pub fn matches_ip(&self, ip: IpAddr, port: u16, mode: Mode) -> bool {
        self.entries.iter().any(|e| e.matches_ip(ip, port, mode))
    }
}

/// What a name alone decides for the sandbox guard, before any resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameDecision {
    /// A block entry names it: refused, whatever it resolves to.
    Blocked,
    /// An allow entry names it: each resolved address is still checked
    /// against the block entries ([`Policy::permits_addr`]).
    Allowed,
    /// No name entry decides: only an address entry can allow it.
    Undecided,
}

/// A sandbox profile's allowed and blocked entries, flattened: a destination
/// passes when an allow entry matches it and no block entry does; everything
/// else is refused. The gateway is decided before this, by the guard. The
/// metadata address is always refused, and a name never reaches a loopback or
/// unspecified address unless an address entry allows it. The empty policy
/// permits nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub allow: DestinationSet,
    pub block: DestinationSet,
}

impl Policy {
    /// The verdict a name target's own entries give.
    pub fn by_name(&self, host: &str, port: u16) -> NameDecision {
        if self.block.matches_name(host, port, Mode::Block) {
            NameDecision::Blocked
        } else if self.allow.matches_name(host, port, Mode::Allow) {
            NameDecision::Allowed
        } else {
            NameDecision::Undecided
        }
    }

    /// True when the address `ip` on `port` may be dialled — an IP-literal
    /// target, or one address the name resolved to, given what the name
    /// decided (`name_allowed`). The metadata address never may. An allowed
    /// name never carries a loopback or unspecified address: the dial is made
    /// outside the confinement, which keeps this machine's loopback services
    /// out of reach — only an address entry naming one opens it. (A name
    /// resolving to another of the machine's own addresses — a LAN or bridge
    /// interface — is dialled like any other: the guard does not enumerate
    /// interfaces.)
    pub fn permits_addr(&self, name_allowed: bool, ip: IpAddr, port: u16) -> bool {
        let local = is_local_addr(ip);
        !is_imds_ip(ip)
            && !self.block.matches_ip(ip, port, Mode::Block)
            && ((name_allowed && !local) || self.allow.matches_ip(ip, port, Mode::Allow))
    }

    /// The guard's whole verdict on dialling `ip` on `port` for the name
    /// `name`, or for `ip` as a literal target (`None`): a name a block entry
    /// names is refused unresolved, an allowed one has each address checked,
    /// and one no name entry decides is dialled only where an address entry
    /// allows the address.
    pub fn permits(&self, name: Option<&str>, ip: IpAddr, port: u16) -> bool {
        match name {
            None => self.permits_addr(false, ip, port),
            Some(n) => match self.by_name(n, port) {
                NameDecision::Blocked => false,
                NameDecision::Allowed => self.permits_addr(true, ip, port),
                NameDecision::Undecided => self.allows_by_address() && self.permits_addr(false, ip, port),
            },
        }
    }

    /// The allowed entries that `base` does not allow, in canonical form.
    pub fn allows_beyond(&self, base: &Policy) -> Vec<String> {
        let beyond = |a: &&Destination| !base.allow.entries.iter().any(|b| b.covers(a, Mode::Allow));
        DestinationSet { entries: self.allow.entries.iter().filter(beyond).cloned().collect() }.canonical()
    }

    /// What this policy opens and `base` does not, in canonical form: what
    /// only it allows, and the part of what it allows that only `base` blocks.
    /// What its own blocks refuse is not open.
    pub fn opens_beyond(&self, base: &Policy) -> Vec<String> {
        let allowed: Vec<&Destination> =
            self.allow.entries.iter().filter(|a| !self.block.entries.iter().any(|own| own.refuses(a))).collect();
        let new = |a: &&&Destination| !base.allow.entries.iter().any(|b| b.covers(a, Mode::Allow));
        let only_here = allowed.iter().filter(new).map(|a| (*a).clone());
        // No policy opens the metadata address, blocked or not.
        let lifted = base.block.entries.iter().filter(|b| b.reach() != Reach::Metadata && !self.block.entries.iter().any(|own| own.covers(b, Mode::Block)));
        // Each is said even inside another: a wide entry does not say that a
        // block is gone.
        let unblocked = lifted
            .flat_map(|block| allowed.iter().filter_map(|a| block.refused_of(a)))
            .filter(|part| !self.block.entries.iter().any(|own| own.refuses(part)))
            .map(Destination::sayable);
        DestinationSet { entries: only_here.chain(unblocked).collect() }.canonical()
    }

    /// True when the policy permits nothing besides the gateway.
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty()
    }

    /// True when resolving a name the entries do not decide can still find an
    /// address an allow entry matches.
    pub fn allows_by_address(&self) -> bool {
        self.allow.has_addresses()
    }
}

/// An address prefix. An IPv4-mapped IPv6 prefix of at least 96 bits is kept
/// as the IPv4 prefix it maps, the form an IPv4-mapped peer is compared as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Prefix {
    addr: IpAddr,
    len: u8,
}

impl Prefix {
    /// A single address.
    fn is_one(self) -> bool {
        self.len == if self.addr.is_ipv4() { 32 } else { 128 }
    }

    /// Shorter than every private range: `10.0.0.0/8` is the shortest of IPv4,
    /// `fc00::/7` of IPv6. It holds private addresses and public ones.
    fn is_wide(self) -> bool {
        self.len < if self.addr.is_ipv4() { 8 } else { 7 }
    }

    /// True when an address of it is not public.
    fn holds_private(self) -> bool {
        self.is_wide() || is_internal_ip(self.addr) || INTERNAL_RANGES.iter().any(|range| self.contains(range.addr))
    }

    /// True when an address of it can be public.
    fn holds_public(self) -> bool {
        !INTERNAL_RANGES.iter().any(|range| range.covers(self)) && !(self.is_one() && is_internal_ip(self.addr))
    }

    /// True when every address of `other` is one of this prefix's.
    fn covers(self, other: Prefix) -> bool {
        self.len <= other.len && self.contains(other.addr)
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self.addr, canonical_ip(ip)) {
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
}

/// The ranges [`is_internal_ip`] calls internal. Of the forms that embed an
/// IPv4 address, `::` and the 6to4 one of `10.0.0.0/8`.
const INTERNAL_RANGES: [Prefix; 18] = {
    const fn v4(a: u8, b: u8, c: u8, len: u8) -> Prefix {
        Prefix { addr: IpAddr::V4(Ipv4Addr::new(a, b, c, 0)), len }
    }
    const fn v6(a: u16, b: u16, c: u16, len: u8) -> Prefix {
        Prefix { addr: IpAddr::V6(Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0)), len }
    }
    [
        v4(0, 0, 0, 8),
        v4(10, 0, 0, 8),
        v4(100, 64, 0, 10),
        v4(127, 0, 0, 8),
        v4(169, 254, 0, 16),
        v4(172, 16, 0, 12),
        v4(192, 0, 0, 24),
        v4(192, 168, 0, 16),
        v4(198, 18, 0, 15),
        v4(224, 0, 0, 4),
        v4(240, 0, 0, 4),
        v6(0, 0, 0, 128),
        v6(0x64, 0xff9b, 1, 48),
        v6(0x2002, 0x0a00, 0, 24),
        v6(0xfc00, 0, 0, 7),
        v6(0xfe80, 0, 0, 10),
        v6(0xfec0, 0, 0, 10),
        v6(0xff00, 0, 0, 8),
    ]
};

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is that IPv4 address.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn prefix(addr: IpAddr, len: u8) -> Prefix {
    match addr {
        IpAddr::V6(v6) if len >= 96 => match v6.to_ipv4_mapped() {
            Some(v4) => Prefix { addr: IpAddr::V4(v4), len: len - 96 },
            None => Prefix { addr, len },
        },
        _ => Prefix { addr, len },
    }
}

/// A DNS host name: dot-separated labels of letters, digits, `-` and `_`, none
/// empty, none starting or ending with `-`.
fn is_host_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// An address an allowed name is never dialled at — loopback or unspecified,
/// an IPv4-mapped form included: only an address entry opens it
/// ([`Policy::permits_addr`]; the guard and `explain` name it apart).
pub fn is_local_addr(ip: IpAddr) -> bool {
    let canon = canonical_ip(ip);
    canon.is_loopback() || canon.is_unspecified()
}

/// The cloud instance-metadata addresses — `169.254.169.254` and AWS's
/// `fd00:ec2::254`, also as an IPv4-mapped, IPv4-compatible, NAT64
/// (`64:ff9b::/96`) or 6to4 (`2002::/16`) address. The same set the server's SSRF guard refuses;
/// keep them equal (locked by
/// `the_destination_matcher_and_the_ssrf_guard_agree_on_the_metadata_address`).
pub fn is_imds_ip(ip: IpAddr) -> bool {
    const V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
    match ip {
        IpAddr::V4(v4) => v4 == V4,
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let v4_in = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
            let nat64 = seg[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] && v4_in(seg[6], seg[7]) == V4;
            let six_to_four = seg[0] == 0x2002 && v4_in(seg[1], seg[2]) == V4;
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) || v6.to_ipv4() == Some(V4) || nat64 || six_to_four
        }
    }
}

/// The addresses the server's SSRF guard calls internal: private, loopback,
/// link-local, carrier-grade NAT, multicast, broadcast, `0.0.0.0/8`, the IETF
/// special-purpose and reserved IPv4 ranges, IPv6 unique-local and
/// link-local, site-local `fec0::/10` and local-use NAT64 `64:ff9b:1::/48`,
/// and an IPv6 address embedding an internal IPv4 one (IPv4-mapped,
/// IPv4-compatible `::/96`, IPv4-translated `::ffff:0:0:0/96`, NAT64
/// `64:ff9b::/96`, 6to4 `2002::/16`). [`INTERNET`] is its complement. The CLI cannot depend on the
/// server's guard, so this is a copy; keep the two equal (locked by
/// `the_internet_class_is_the_complement_of_the_ssrf_guards_internal_set`).
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_private()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 0x40)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let v4_in = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
            let embedded = v6.to_ipv4().or_else(|| {
                if seg[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] || seg[..6] == [0, 0, 0, 0, 0xffff, 0] {
                    Some(v4_in(seg[6], seg[7]))
                } else if seg[0] == 0x2002 {
                    Some(v4_in(seg[1], seg[2]))
                } else {
                    None
                }
            });
            // `::1` and `::` embed `0.0.0.1` and `0.0.0.0`, internal below.
            v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] & 0xffc0) == 0xfec0
                || seg[..3] == [0x0064, 0xff9b, 0x0001]
                || embedded.is_some_and(|v4| is_internal_ip(IpAddr::V4(v4)))
        }
    }
}

#[cfg(test)]
#[path = "destination_tests.rs"]
mod tests;
