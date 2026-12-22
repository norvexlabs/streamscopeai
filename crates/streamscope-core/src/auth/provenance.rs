//! Where a request comes from: the run key it presented, and what its
//! workspace asks for.
//!
//! **One place decides**: [`settle`], called by every door of
//! [`crate::auth`]. It writes [`Provenance`] on the request's
//! [`UserContext`], which every audit producer copies, so a route cannot
//! enforce the requirement without recording it or the reverse.
//!
//! Who the requirement reads (a closed classification — a new kind of
//! credential is placed here before it ships):
//!
//! | Credential | `observe` | `enforce` |
//! |---|---|---|
//! | a run key | its attestation recorded | same |
//! | a person's `sk-` key, an each-user app | recorded unattested | refused |
//! | a person's `vk-` key | recorded unattested | recorded unattested |
//! | a service account's key or app | not asked | not asked |
//! | the Agent and Inline AI workspaces' keys | their requirement is `off` | same |
//! | an MCP OAuth token | not asked: it does not pass here | same |

use serde::{Deserialize, Serialize};
use streamscope_mcp_auth::keys;
use streamscope_mcp_auth::run_key::{self, Assurance, Attestation};
use streamscope_mcp_auth::McpJwtError;

use super::{TenantRequestCtx, UserContext, credential_prefix};
use crate::config::{Registry, TenantId};
use crate::error::{AppError, AuthError, RefusedCaller};

/// What a workspace asks of its people's requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SandboxRequirement {
    #[default]
    Off,
    /// A request from outside a sandboxed run passes and is recorded.
    Observe,
    /// A person's request from outside a sandboxed run is refused.
    Enforce,
}

impl SandboxRequirement {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Observe => "observe",
            Self::Enforce => "enforce",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Off, Self::Observe, Self::Enforce].into_iter().find(|r| r.as_str() == s)
    }
}

/// The run a request was sent from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub id: uuid::Uuid,
    pub attestation: Attestation,
    pub assurance: Assurance,
}

/// What is known of where a request comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Provenance {
    /// No run key, and the workspace asks for none.
    #[default]
    NotAsked,
    /// No run key, in a workspace that asks for a sandboxed run.
    Unattested,
    Run(Run),
}

/// [`Provenance`] as an audit record carries it and `gateway_audit.attestation`
/// stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecordedAttestation {
    Sandbox {
        #[schema(value_type = String)]
        tier: run_key::SandboxTier,
        #[schema(value_type = String)]
        os: run_key::RunOs,
        #[schema(value_type = String)]
        assurance: Assurance,
    },
    /// The workspace asked for a sandboxed run and the request named none.
    Unattested,
}

/// What an audit record carries of a request's [`Provenance`]; a record of a
/// request that was asked nothing carries none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<uuid::Uuid>,
    pub attestation: RecordedAttestation,
}

impl Provenance {
    /// The name a run's calls are correlated by when the client gave them no
    /// session of its own (a modern MCP call, an A2A call), so they are recorded
    /// as one session of the run. `None` outside a run.
    pub fn run_session(self) -> Option<String> {
        match self {
            Self::Run(run) => Some(format!("run:{}", run.id)),
            Self::NotAsked | Self::Unattested => None,
        }
    }

    pub fn record(self) -> Option<RecordedProvenance> {
        match self {
            Self::NotAsked => None,
            Self::Unattested => {
                Some(RecordedProvenance { run_id: None, attestation: RecordedAttestation::Unattested })
            }
            Self::Run(Run { id, attestation: Attestation::Sandbox { tier, os }, assurance }) => {
                Some(RecordedProvenance {
                    run_id: Some(id),
                    attestation: RecordedAttestation::Sandbox { tier, os, assurance },
                })
            }
        }
    }
}

/// Apply the workspace's requirement to an authenticated request. `run` is the
/// verified run key's, where one was presented.
pub(super) fn settle(mut ctx: TenantRequestCtx, run: Option<Run>) -> Result<TenantRequestCtx, AppError> {
    let requirement = ctx.config.sandbox_requirement(ctx.user.workspace_id);
    ctx.user.provenance = match (run, requirement) {
        (Some(run), _) => Provenance::Run(run),
        (None, SandboxRequirement::Off) => Provenance::NotAsked,
        (None, _) if ctx.user.service_principal => Provenance::NotAsked,
        (None, SandboxRequirement::Enforce) if !ctx.user.forward_auth => {
            return Err(AppError::Auth(AuthError::AttestationRequired(Box::new(RefusedCaller {
                tenant_id: ctx.user.tenant_id,
                workspace_id: ctx.user.workspace_id,
                user_id: ctx.user.user_id,
                key_id: ctx.user.key_id,
                currency: ctx.config.pricing.accounting_currency,
            }))));
        }
        (None, SandboxRequirement::Observe | SandboxRequirement::Enforce) => Provenance::Unattested,
    };
    Ok(ctx)
}

/// Authenticate a run key (`rk-` included): its signature, its life, and then
/// its parent key as if the parent itself were presented, except for the
/// requirement, which the run key answers.
pub(super) fn authenticate_run_key(bearer: &str, registry: &Registry, now: i64) -> Result<TenantRequestCtx, AppError> {
    let shown = || credential_prefix(bearer, 12);
    let refuse = |why: &str| {
        tracing::debug!(reason = why, "run key refused");
        AppError::Auth(AuthError::InvalidKey(shown()))
    };
    let jws = bearer.strip_prefix(run_key::PREFIX).ok_or_else(|| refuse("no prefix"))?;

    // The `kid` selects a tenant and one of its published keys; the signature
    // is what proves it.
    let (kid, kid_tenant) = keys::kid_and_tenant_of(jws).map_err(|_| refuse("unreadable kid"))?;
    let tenant = uuid::Uuid::parse_str(&kid_tenant).map_err(|_| refuse("kid names no tenant"))?;
    let config = registry.get(&TenantId(tenant)).ok_or_else(|| refuse("unknown tenant"))?;
    let (key, alg) = keys::ec_key_from_jwks(&kid, &config.mcp.jwks).map_err(|_| refuse("unknown signing key"))?;
    let claims = run_key::verify(jws, &kid_tenant, &key, alg, now).map_err(|e| match e {
        McpJwtError::Expired => AppError::Auth(AuthError::KeyExpired(shown())),
        _ => refuse("invalid signature or claims"),
    })?;

    let mut digest = [0u8; 32];
    hex::decode_to_slice(&claims.parent, &mut digest).map_err(|_| refuse("unreadable parent"))?;
    let (parent, config) = registry.key(&digest).ok_or_else(|| refuse("its parent key is gone"))?;
    // The run key speaks for the parent it was minted from and no other: a key
    // since moved to another user or workspace is not that parent.
    if parent.tenant_id != claims.tenant_id || parent.user_id != claims.sub || parent.workspace_id != claims.workspace_id {
        return Err(refuse("its parent key is another principal's"));
    }
    if parent.forward_auth || parent.inline_ai || parent.service_principal {
        return Err(refuse("its parent is not a person's gateway key"));
    }
    if parent.expires_at.is_some_and(|at| at.timestamp() <= now) {
        return Err(AppError::Auth(AuthError::KeyExpired(shown())));
    }
    let run = Run { id: claims.run, attestation: claims.attestation, assurance: claims.assurance };
    settle(TenantRequestCtx { user: UserContext::clone(parent), config: config.clone() }, Some(run))
}

#[cfg(test)]
mod tests;
