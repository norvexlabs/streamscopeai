//! Where administration is accepted from: the operator's `ADMIN_ALLOW` and
//! `SYSTEM_ALLOW` lists.
//!
//! [`AddressPolicy::admit`] is the one decision. It takes what is administered
//! ([`Administration`], named by the tenant the request signs in to or is
//! authenticated for) and who asks ([`Caller`]), and answers with a proof
//! ([`Admitted`]). Two places ask it, and both are doors rather than routes:
//!
//! - **the admin auth layer** (`admin_auth`, and `/auth/me` beside it), so every
//!   admin router is covered by being an admin router;
//! - **whatever mints a console session**: `admin_auth::generate_jwt` takes an
//!   [`Admitted`], so a sign-in that never asked does not compile.
//!
//! It runs before credentials are checked wherever the request names its tenant
//! (a sign-in's slug, a session's signed tenant claim), so a refused address
//! learns nothing about accounts. An `ak-` key and an invite name their tenant
//! only by being looked up.
//!
//! Not asked, on purpose: the portal plane, the OAuth surfaces, the edge
//! protocol, public metadata, and signing out (which only ends sessions).

use std::convert::Infallible;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap};
use streamscope_core::middleware::ip_rate_limit::AttestedSource;
use streamscope_mcp_auth::ip_prefix::IpPrefix;
use uuid::Uuid;

use crate::db::tenant::TenantId;
use crate::routes::{ApiError, ApiErrorCode};
use crate::settings::AdminSettings;

/// The list that admits every address: each setting's default.
pub const ANY_ADDRESS: &str = "0.0.0.0/0, ::/0";

/// The slug of the SYSTEM tenant: seeded with it, never renamed, and reserved,
/// so no organisation can take it.
const SYSTEM_SLUG: &str = "system";

/// What a request administers, which decides the list that judges it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Administration {
    /// One organisation. Judged by `ADMIN_ALLOW`.
    Organisation,
    /// The platform: the SYSTEM tenant, and with it the cross-tenant routes,
    /// which accept no other tenant's credential. Judged by `SYSTEM_ALLOW`.
    Platform,
}

impl Administration {
    pub fn of_tenant(tenant_id: Uuid) -> Self {
        if tenant_id == TenantId::SYSTEM.as_uuid() { Self::Platform } else { Self::Organisation }
    }

    /// For a sign-in, before the tenant is looked up. A slug that names no
    /// tenant is judged as an organisation's, so the answer says nothing about
    /// which exist.
    pub fn of_slug(slug: &str) -> Self {
        if slug == SYSTEM_SLUG { Self::Platform } else { Self::Organisation }
    }

    /// The setting that holds its list.
    pub const fn setting(self) -> &'static str {
        match self {
            Self::Organisation => "ADMIN_ALLOW",
            Self::Platform => "SYSTEM_ALLOW",
        }
    }
}

/// Who sends the request, as the deployment's proxies attest it. Taken as a
/// handler argument, or built by a middleware with [`Caller::of`].
#[derive(Clone, Copy, Debug)]
pub struct Caller(AttestedSource);

impl Caller {
    pub fn of(headers: &HeaderMap, extensions: &Extensions) -> Self {
        Self(crate::middleware::ip_rate_limit::attested_client(headers, extensions))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(Self::of(&parts.headers, &parts.extensions))
    }
}

/// Proof that the request's address may administer the named scope. Only
/// [`AddressPolicy::admit`] makes one.
#[derive(Clone, Copy, Debug)]
pub struct Admitted(Administration, AttestedSource);

impl Admitted {
    /// Log the address a console sign-in comes from, as the lists read it: what an
    /// operator checks before setting one. The security audit's address has
    /// fallbacks this one does not.
    pub fn log_sign_in(self) {
        let (policy, address) = (self.0.setting(), match self.1 {
            AttestedSource::Address(ip) => ip.to_canonical().to_string(),
            AttestedSource::Inside => "inside the deployment".to_string(),
            AttestedSource::Unattested => "unknown: do not set a list yet".to_string(),
        });
        tracing::info!(policy, address, "console sign-in: the address the administration lists read");
    }

    /// Whether the proof is for `tenant_id`'s list: a proof for one scope opens
    /// nothing in the other.
    pub fn covers(self, tenant_id: Uuid) -> bool {
        self.0 == Administration::of_tenant(tenant_id)
    }

    #[cfg(test)]
    pub fn for_test(tenant_id: Uuid) -> Self {
        Self(Administration::of_tenant(tenant_id), AttestedSource::Inside)
    }
}

/// One setting's entries, parsed. Never empty.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AddressList(Vec<IpPrefix>);

impl AddressList {
    /// Parse addresses and CIDR prefixes separated by commas or spaces. Every
    /// entry must parse and there must be one: a list that cannot be read whole
    /// is an error, never a shorter or an open list. The message gives an
    /// entry's position, not its text, since it is also the public readiness
    /// answer of a service that refuses to start.
    fn parse(value: &str) -> Result<Self, String> {
        let mut prefixes = Vec::new();
        let entries = value.split([',', ' ', '\t', '\r', '\n']).filter(|e| !e.is_empty());
        for (i, entry) in entries.enumerate() {
            let prefix = IpPrefix::parse(entry)
                .ok_or_else(|| format!("entry {} is not an IP address or a CIDR prefix", i + 1))?;
            // `10.1.2.3/0` reads like one network and covers every address.
            if prefix.prefix_len() == 0 && !prefix.addr().is_unspecified() {
                return Err(format!(
                    "entry {} has the prefix length 0, which covers every address; write 0.0.0.0/0 or ::/0 if you mean that",
                    i + 1
                ));
            }
            prefixes.push(prefix);
        }
        if prefixes.is_empty() {
            return Err("the list is set but holds no address".to_string());
        }
        Ok(Self(prefixes))
    }

    /// Every address of both families, so also one nobody could name.
    fn is_open(&self) -> bool {
        let whole = |v4: bool| self.0.iter().any(|p| p.prefix_len() == 0 && p.addr().is_ipv4() == v4);
        whole(true) && whole(false)
    }

    fn admits(&self, source: AttestedSource) -> bool {
        match source {
            AttestedSource::Address(ip) => self.0.iter().any(|p| p.contains(ip)),
            // Every request from outside crosses a proxy that states its
            // address, so this one was sent by the deployment itself: the
            // installer's provisioning step, which signs in on every install
            // and update from an address no operator can list.
            AttestedSource::Inside => true,
            AttestedSource::Unattested => self.is_open(),
        }
    }
}

/// Both lists, read once at startup.
#[derive(Clone, Debug)]
pub struct AddressPolicy {
    organisation: AddressList,
    platform: AddressList,
}

impl AddressPolicy {
    /// The message names the setting at fault.
    pub fn from_settings(settings: &AdminSettings) -> Result<Self, String> {
        Self::parse(&settings.admin_allow, &settings.system_allow)
    }

    pub fn parse(admin_allow: &str, system_allow: &str) -> Result<Self, String> {
        let list = |scope: Administration, value| {
            AddressList::parse(value).map_err(|e| format!("{}: {e}", scope.setting()))
        };
        Ok(Self {
            organisation: list(Administration::Organisation, admin_allow)?,
            platform: list(Administration::Platform, system_allow)?,
        })
    }

    /// The decision. A refusal is a 403 that names no list entry, logged with
    /// the address and the list that refused it.
    pub fn admit(&self, scope: Administration, caller: Caller) -> Result<Admitted, ApiError> {
        let list = match scope {
            Administration::Organisation => &self.organisation,
            Administration::Platform => &self.platform,
        };
        if list.admits(caller.0) {
            return Ok(Admitted(scope, caller.0));
        }
        let policy = scope.setting();
        match caller.0 {
            AttestedSource::Address(ip) => {
                tracing::warn!(address = %ip.to_canonical(), policy, "administration refused: the address is not on the list");
            }
            _ => tracing::warn!(
                address = "unknown",
                policy,
                "administration refused: the proxies in front did not state the caller's address (check TRUSTED_PROXY_HOPS and the proxies' X-Forwarded-For)"
            ),
        }
        Err(ApiError::forbidden("administration is not allowed from your network address")
            .code(ApiErrorCode::AdminAddressRefused))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from(ip: &str) -> Caller {
        Caller(AttestedSource::Address(ip.parse().expect("ip")))
    }

    fn admits(policy: &AddressPolicy, scope: Administration, caller: Caller) -> bool {
        match policy.admit(scope, caller) {
            Ok(proof) => {
                assert_eq!(proof.0, scope);
                true
            }
            Err(e) => {
                assert_eq!(e.status, axum::http::StatusCode::FORBIDDEN);
                assert_eq!(e.code, ApiErrorCode::AdminAddressRefused);
                false
            }
        }
    }

    /// Each list judges its own scope: an address on one is not on the other.
    #[test]
    fn each_scope_is_judged_by_its_own_list() {
        use Administration::{Organisation, Platform};
        let policy = AddressPolicy::parse("10.0.0.0/8 2001:db8::/32", "192.0.2.7").expect("policy");
        for (ip, organisation, platform) in [
            ("10.0.0.0", true, false),
            ("10.255.255.255", true, false),
            ("9.255.255.255", false, false),
            ("11.0.0.0", false, false),
            ("::ffff:10.0.0.1", true, false),
            ("::ffff:11.0.0.1", false, false),
            ("2001:db8:ffff::1", true, false),
            ("2001:db9::1", false, false),
            ("192.0.2.7", false, true),
            ("192.0.2.6", false, false),
            ("192.0.2.8", false, false),
        ] {
            assert_eq!(admits(&policy, Organisation, from(ip)), organisation, "{ip} / ADMIN_ALLOW");
            assert_eq!(admits(&policy, Platform, from(ip)), platform, "{ip} / SYSTEM_ALLOW");
        }
    }

    /// The default admits every address, and a caller whose address is unknown:
    /// a deployment that set no list is not filtered at all.
    #[test]
    fn the_default_lists_filter_nothing() {
        let policy = AddressPolicy::from_settings(&AdminSettings::default()).expect("default policy");
        for scope in [Administration::Organisation, Administration::Platform] {
            for caller in [
                from("203.0.113.7"),
                from("2001:db8::1"),
                from("::ffff:203.0.113.7"),
                Caller(AttestedSource::Unattested),
                Caller(AttestedSource::Inside),
            ] {
                assert!(admits(&policy, scope, caller), "{scope:?} {caller:?}");
            }
        }
    }

    /// An address nobody stated is admitted only by a list open in both
    /// families; a request from inside the deployment is not filtered.
    #[test]
    fn an_unstated_address_is_refused_by_any_real_list() {
        for value in ["10.0.0.0/8", "0.0.0.0/0", "::/0", "0.0.0.0/1, 128.0.0.0/1, ::/0"] {
            let policy = AddressPolicy::parse(value, value).expect(value);
            assert!(!admits(&policy, Administration::Organisation, Caller(AttestedSource::Unattested)), "{value}");
            assert!(admits(&policy, Administration::Organisation, Caller(AttestedSource::Inside)), "{value}");
        }
    }

    /// A value that cannot be read whole is an error that names the setting and
    /// the position, never the entry.
    #[test]
    fn a_list_that_cannot_be_read_whole_is_an_error() {
        for bad in [
            "", " ", ",", " , ,", "10.0.0.0/8, office.example.com", "10.0.0.0/33", "10.0.0.0/8;192.0.2.1", "*",
            "10.0.0.0/8, 192.0.2", "10.1.2.3/0", "2001:db8::/0", "::ffff:10.0.0.1/96", "\u{fffd}",
        ] {
            let error = AddressPolicy::parse(ANY_ADDRESS, bad).expect_err(bad);
            assert!(error.starts_with("SYSTEM_ALLOW: "), "{bad:?}: {error}");
            assert!(AddressPolicy::parse(bad, ANY_ADDRESS).expect_err(bad).starts_with("ADMIN_ALLOW: "), "{bad:?}");
        }
        let error = AddressPolicy::parse("10.0.0.0/8, office.example.com", ANY_ADDRESS).expect_err("a name");
        assert!(error.contains("entry 2") && !error.contains("office"), "{error}");
        // Controls: the separators and spellings that are read.
        for good in ["10.0.0.0/8,192.0.2.1", "10.0.0.0/8 192.0.2.1", " 10.0.0.1/8 ,\n2001:db8::1, ", ANY_ADDRESS] {
            AddressPolicy::parse(good, good).expect(good);
        }
    }

    #[test]
    fn the_platform_is_the_system_tenant_by_id_and_by_slug() {
        assert_eq!(Administration::of_tenant(TenantId::SYSTEM.as_uuid()), Administration::Platform);
        assert_eq!(Administration::of_slug("system"), Administration::Platform);
        assert_eq!(Administration::of_tenant(Uuid::new_v4()), Administration::Organisation);
        for slug in ["acme", "", "System", "system ", "no-such-tenant"] {
            assert_eq!(Administration::of_slug(slug), Administration::Organisation, "{slug:?}");
        }
        // No organisation can be created under the platform's slug.
        assert!(crate::routes::admin_auth::validate_slug(SYSTEM_SLUG).is_err());
    }

    #[test]
    fn a_proof_covers_its_own_scope_only() {
        let organisation = Uuid::new_v4();
        let system = TenantId::SYSTEM.as_uuid();
        assert!(Admitted::for_test(organisation).covers(organisation));
        assert!(Admitted::for_test(system).covers(system));
        assert!(!Admitted::for_test(organisation).covers(system));
        assert!(!Admitted::for_test(system).covers(organisation));
    }
}
