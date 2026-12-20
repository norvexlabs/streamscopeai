//! Whether an address a verified token carries may name an account, and how two
//! addresses compare. One decision for the sign-in (admin-api) and for an app's token (the
//! edge): a token is never accepted where the sign-in would refuse the address.

/// What the gateway knows about the address it is about to key an account on.
///
/// The two arms are not two settings of one dial — they are different sources
/// of authentication, and stating which one applies is the caller's job. Making
/// it a parameter rather than an inspection of ambient configuration is what
/// stops the guard from being silently right on one path and silently absent on
/// another.
#[derive(Debug, Clone, Copy)]
pub enum EmailAssurance {
    /// An identity provider stated whether it had verified the address.
    ///
    /// `None` means it said nothing at all, which is treated exactly like `false`:
    /// an address nobody proved they hold is what this guard exists to refuse,
    /// and email is the sole login identifier. Some providers (Entra among them)
    /// omit the claim for accounts they consider externally managed.
    IdpClaim(Option<bool>),
    /// The provider made no statement about the address, and the tenant's
    /// admin chose to accept it anyway (`oidc_allow_unverified_email`) — the
    /// position of an IdP whose directory, not the user, sets the address, which
    /// is AD FS's. Never reached from an explicit `email_verified: false`.
    TenantAcceptsUnstated,
    /// A reverse proxy in front of the deployment authenticated the request
    /// before it arrived (header auth mode). There is no claim to inspect and
    /// nothing for this process to verify — the proxy *is* the authentication,
    /// and demanding a claim here would lock out every such deployment.
    ProxyAuthenticated,
}

impl EmailAssurance {
    /// Whether the address may be used to create a new account.
    pub fn vouched_for(self) -> bool {
        match self {
            Self::IdpClaim(claim) => claim == Some(true),
            Self::TenantAcceptsUnstated | Self::ProxyAuthenticated => true,
        }
    }
}

/// The name of the standard OIDC address claim — the only claim the provider's
/// `email_verified` describes.
pub const STANDARD_EMAIL_CLAIM: &str = "email";

/// What a verified token establishes about the address a login, or an app's
/// first request, opens an account by.
///
/// `email_verified` is a statement about the standard `email` claim and nothing
/// else, so when the tenant keys accounts on another claim (`upn`,
/// `preferred_username`) the provider has said nothing about that value, and it
/// is unstated whatever `email_verified` reads.
///
/// The tenant's opt-in accepts an UNSTATED address only. A provider that
/// explicitly says `false` has told us the address is unconfirmed, and no
/// setting overrides that.
pub fn oidc_email_assurance(
    email_claim: &str,
    email_verified: Option<bool>,
    allow_unverified: bool,
) -> EmailAssurance {
    let stated = if email_claim == STANDARD_EMAIL_CLAIM { email_verified } else { None };
    match stated {
        None if allow_unverified => EmailAssurance::TenantAcceptsUnstated,
        stated => EmailAssurance::IdpClaim(stated),
    }
}

/// An address as the product stores and compares it: surrounding whitespace
/// removed and ASCII letters lower-cased. Login addresses are identities
/// compared without regard to case (an AD FS UPN is often
/// `Ada.Lovelace@Contoso.com` for an account created lower-case), so every
/// place an address ENTERS — a login, an invite, an account created or renamed,
/// an identity provider's claim, an app's token, a proxy header — passes it through here, and
/// everything behind those doors compares exactly.
///
/// ASCII only, deliberately: Unicode case folding maps look-alikes onto ASCII
/// (KELVIN SIGN U+212A to `k`), which would put a different mailbox on an
/// existing account.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

/// The domain of a plain address — exactly one `@`, a non-empty local part and
/// domain, and no whitespace or control characters — or `None` for anything else.
///
/// An address is the login identifier and the domain is what `allowed_domains`
/// judges, so both must come from one unambiguous reading: with two `@`s,
/// `mallory@evil.test@corp.test` would read as a `corp.test` address to a
/// last-`@` split while naming a mailbox somewhere else entirely.
pub fn address_domain(address: &str) -> Option<&str> {
    let (local, domain) = address.split_once('@')?;
    let plain = |s: &str| !s.is_empty() && !s.chars().any(|c| c == '@' || c.is_whitespace() || c.is_control());
    (plain(local) && plain(domain)).then_some(domain)
}

/// Whether the tenant's domain restriction lets `email` in: no restriction, or
/// its domain is listed. An address without a domain is not let in by one.
pub fn domain_allowed(email: &str, allowed_domains: Option<&[String]>) -> bool {
    let Some(domains) = allowed_domains.filter(|d| !d.is_empty()) else { return true };
    address_domain(email).is_some_and(|domain| domains.iter().any(|d| d.to_lowercase() == domain.to_lowercase()))
}
