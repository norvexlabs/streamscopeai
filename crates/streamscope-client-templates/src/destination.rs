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
        v4 => v4,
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
mod tests {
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
}
