//! Authentication attempts, counted for `/metrics`
//! (`streamscope_admin_auth_attempts_total{method, result}`).
//!
//! Every attempt is counted once, where its answer is decided:
//!
//! - **A sign-in route** (a password, the OpenID Connect callback, the claim
//!   exchange's `oidc-exchange`, an OAuth token request) by [`auth_attempts_mw`],
//!   from the response its route answered. The layer is the OUTERMOST of each
//!   sign-in router's limiters, so the per-address cap's refusals are counted
//!   too; inside a router's service-secret layer, so a caller that is not the
//!   browser tier makes no attempt.
//! - **The portal's claim exchange** (`/portal/auth/header-me` outside header
//!   auth) by its handler, only once its caller presented the service secret:
//!   the route has no secret layer, and an untrusted caller (a scanner) is
//!   answered 404 and makes no attempt. Under header auth the route is the
//!   per-request session check and is not counted.
//! - **An `ak-` automation key** where its request is decided: by the per-source
//!   throttle when it refuses the request before any check
//!   (`automation_key_ip_rate_limit_mw`), else by the plane's auth layer
//!   (`admin_auth`, `portal_auth`), which every request it lets through reaches.
//!
//! No label says who tried, from where, or for which organisation.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::{MatchedPath, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use streamscope_core::metrics::catalog::{AUTH_METHODS, AUTH_RESULTS};

use crate::AdminState;

/// How a caller authenticated, in [`AUTH_METHODS`] order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    ConsolePassword,
    PortalPassword,
    Oidc,
    ClaimExchange,
    AutomationKey,
    CliToken,
    McpToken,
}

impl AuthMethod {
    pub const ALL: [AuthMethod; 7] = [
        Self::ConsolePassword,
        Self::PortalPassword,
        Self::Oidc,
        Self::ClaimExchange,
        Self::AutomationKey,
        Self::CliToken,
        Self::McpToken,
    ];

    pub const fn as_str(self) -> &'static str {
        AUTH_METHODS[self as usize]
    }
}

/// What became of one attempt, in [`AUTH_RESULTS`] order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    Ok,
    Refused,
    RateLimited,
    Error,
}

impl AuthResult {
    pub const ALL: [AuthResult; 4] = [Self::Ok, Self::Refused, Self::RateLimited, Self::Error];

    pub const fn as_str(self) -> &'static str {
        AUTH_RESULTS[self as usize]
    }

    /// What a sign-in route's answer says of its attempt: a success or a
    /// redirect accepted it, a 429 is a limit's refusal, any other client
    /// error refused the credential or the request, and a server error (the
    /// database or the identity provider did not answer) could not check it.
    pub fn of_status(status: StatusCode) -> Self {
        match status.as_u16() {
            200..=399 => Self::Ok,
            429 => Self::RateLimited,
            400..=499 => Self::Refused,
            _ => Self::Error,
        }
    }
}

/// Attempts by method and result, cumulative for the process.
pub struct AuthAttempts {
    counts: [[AtomicU64; AUTH_RESULTS.len()]; AUTH_METHODS.len()],
}

impl Default for AuthAttempts {
    fn default() -> Self {
        Self { counts: [const { [const { AtomicU64::new(0) }; AUTH_RESULTS.len()] }; AUTH_METHODS.len()] }
    }
}

impl AuthAttempts {
    pub fn record(&self, method: AuthMethod, result: AuthResult) {
        self.counts[method as usize][result as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// `method`'s attempts, in [`AUTH_RESULTS`] order.
    pub fn counts(&self, method: AuthMethod) -> [u64; AUTH_RESULTS.len()] {
        std::array::from_fn(|i| self.counts[method as usize][i].load(Ordering::Relaxed))
    }
}

/// Response extension a route sets on an answer that is no attempt — an
/// OAuth device's poll answered `authorization_pending` or `slow_down`: its
/// user has not decided yet, and a device polls every few seconds until then.
#[derive(Clone, Copy, Debug)]
pub struct NotAnAttempt;

/// The sign-in a matched route carries, if it carries one.
///
/// Keep in step with the sign-in routers' mounts in `main.rs`
/// (`every_sign_in_route_is_counted_by_its_method`).
pub fn method_of(route: &str) -> Option<AuthMethod> {
    Some(match route {
        "/api/v1/auth/login" => AuthMethod::ConsolePassword,
        "/api/v1/portal/auth/login" => AuthMethod::PortalPassword,
        "/api/v1/internal/oidc/callback" => AuthMethod::Oidc,
        "/api/v1/auth/oidc-exchange" => AuthMethod::ClaimExchange,
        "/api/v1/cli/oauth/{tenant_slug}/token" => AuthMethod::CliToken,
        "/api/v1/mcp/oauth/{tenant_slug}/token" => AuthMethod::McpToken,
        _ => return None,
    })
}

/// Counting layer on the sign-in routers: one count per request to a sign-in
/// route ([`method_of`]), under what its answer says ([`AuthResult::of_status`]),
/// unless the route marked it [`NotAnAttempt`]. Any other route of the router
/// passes through uncounted.
pub async fn auth_attempts_mw(State(state): State<Arc<AdminState>>, req: Request, next: Next) -> Response {
    let method = req.extensions().get::<MatchedPath>().and_then(|p| method_of(p.as_str()));
    let resp = next.run(req).await;
    if let Some(method) = method
        && resp.extensions().get::<NotAnAttempt>().is_none()
    {
        state.metrics.auth_attempts.record(method, AuthResult::of_status(resp.status()));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use streamscope_core::metrics::catalog::ADMIN_AUTH_ATTEMPTS_TOTAL;

    #[test]
    fn the_spellings_are_the_catalogs_in_its_order() {
        assert_eq!(AuthMethod::ALL.map(AuthMethod::as_str), AUTH_METHODS);
        assert_eq!(AuthResult::ALL.map(AuthResult::as_str), AUTH_RESULTS);
        for (i, m) in AuthMethod::ALL.iter().enumerate() {
            assert_eq!(*m as usize, i, "{m:?} is out of place");
        }
        for (i, r) in AuthResult::ALL.iter().enumerate() {
            assert_eq!(*r as usize, i, "{r:?} is out of place");
        }
        assert_eq!(ADMIN_AUTH_ATTEMPTS_TOTAL.label_values("method"), Some(&AUTH_METHODS[..]));
        assert_eq!(ADMIN_AUTH_ATTEMPTS_TOTAL.label_values("result"), Some(&AUTH_RESULTS[..]));
    }

    /// Each class of answer on both sides of its edges.
    #[test]
    fn an_answer_is_read_as_its_result() {
        let of = |s: u16| AuthResult::of_status(StatusCode::from_u16(s).expect("a status"));
        for (status, expected) in [
            (199, AuthResult::Error),
            (200, AuthResult::Ok),
            (303, AuthResult::Ok),
            (399, AuthResult::Ok),
            (400, AuthResult::Refused),
            (401, AuthResult::Refused),
            (403, AuthResult::Refused),
            (428, AuthResult::Refused),
            (429, AuthResult::RateLimited),
            (430, AuthResult::Refused),
            (499, AuthResult::Refused),
            (500, AuthResult::Error),
            (502, AuthResult::Error),
            (503, AuthResult::Error),
        ] {
            assert_eq!(of(status), expected, "{status}");
        }
    }

    #[test]
    fn only_a_sign_in_route_has_a_method() {
        assert_eq!(method_of("/api/v1/auth/login"), Some(AuthMethod::ConsolePassword));
        assert_eq!(method_of("/api/v1/portal/auth/login"), Some(AuthMethod::PortalPassword));
        assert_eq!(method_of("/api/v1/auth/oidc-exchange"), Some(AuthMethod::ClaimExchange));
        assert_eq!(method_of("/api/v1/cli/oauth/{tenant_slug}/token"), Some(AuthMethod::CliToken));
        for other in [
            "/api/v1/auth/logout",
            "/api/v1/auth/setup",
            "/api/v1/portal/auth/logout",
            "/api/v1/portal/auth/header-me",
            "/api/v1/internal/oidc/begin",
            "/api/v1/cli/oauth/{tenant_slug}/revoke",
            "/api/v1/mcp/oauth/{tenant_slug}/register",
            "/api/v1/auth/login/",
        ] {
            assert_eq!(method_of(other), None, "{other}");
        }
    }

    /// A device told to keep waiting made no attempt; a refused grant did.
    #[test]
    fn only_a_waiting_device_poll_is_no_attempt() {
        use crate::routes::oauth_error::{OauthError, OauthErrorCode};
        use axum::response::IntoResponse;
        let marked = |code| OauthError::new(code, "d").into_response().extensions().get::<NotAnAttempt>().is_some();
        assert!(marked(OauthErrorCode::AuthorizationPending));
        assert!(marked(OauthErrorCode::SlowDown));
        for code in [
            OauthErrorCode::InvalidGrant,
            OauthErrorCode::InvalidClient,
            OauthErrorCode::AccessDenied,
            OauthErrorCode::ExpiredToken,
            OauthErrorCode::ServerError,
        ] {
            assert!(!marked(code), "{code:?}");
        }
    }

    #[test]
    fn attempts_count_under_their_method_and_result() {
        let a = AuthAttempts::default();
        a.record(AuthMethod::Oidc, AuthResult::Error);
        a.record(AuthMethod::Oidc, AuthResult::Ok);
        a.record(AuthMethod::Oidc, AuthResult::Ok);
        assert_eq!(a.counts(AuthMethod::Oidc), [2, 0, 0, 1]);
        assert_eq!(a.counts(AuthMethod::McpToken), [0, 0, 0, 0]);
    }
}
