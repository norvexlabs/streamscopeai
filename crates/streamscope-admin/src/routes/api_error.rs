//! The one error every endpoint answers with, and its machine-readable codes.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Machine-readable error code enum. Ships in OpenAPI so clients can branch on
/// a stable identifier instead of parsing error messages. **Append-only: never
/// rename a variant** — mint a new one and let the old one fall out of use.
/// Every error body outside the RFC-shaped OAuth endpoints is an
/// `ApiErrorResponse` carrying one of these; a client branches on the code,
/// never on the message.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorCode {
    // --- Tenant ---
    TenantNotFound,
    TenantSlugTaken,
    TenantInactive,
    TenantSystemImmutable,

    // --- Authentication ---
    InvalidCredentials,
    SessionExpired,
    MissingAuthHeader,
    AuthModeMismatch,
    OidcEmailClaimMissing,
    OidcEmailNotVerified,
    OidcExchangeFailed,
    OidcNotConfigured,

    // --- Authorization ---
    PermissionDenied,
    SuperAdminRequired,
    DomainNotAllowed,
    /// The authenticated admin account holds a read-only role and attempted a
    /// mutating (non-safe-method) request. Enforced at a single middleware
    /// chokepoint before the handler runs. Append-only — never reuse.
    ReadOnlyAccount,
    /// A SYSTEM (platform) tenant request targeted a customer-workload route it
    /// may not mutate. SYSTEM runs no customer workloads; only an explicit
    /// platform / self-management allowlist is mutable there. Enforced at the
    /// `system_workload_guard` middleware chokepoint. Append-only — never reuse.
    SystemTenantForbidden,

    // --- Users ---
    UserNotFound,
    UserEmailTaken,
    UserInactive,

    // --- API keys ---
    KeyNotFound,
    KeyAlreadyRevoked,
    KeyNameTaken,

    // --- Upstreams / downstream / models / routes ---
    ServerNotFound,
    DownstreamNotFound,
    DownstreamSlugTaken,
    ModelNotFound,
    RouteNotFound,
    RouteAliasTaken,
    /// Another route in the same downstream is already the default for one of
    /// the requested `default_for_tags` entries. Retry with `reassign_default_tags`
    /// to move the default to this route. Append-only.
    RouteDefaultTagConflict,
    UpstreamUnreachable,
    /// The upstream answered the write's reachability check and REFUSED the
    /// credential it was given (401/403, or a token exchange the provider
    /// declined). Distinct from `UpstreamUnreachable`, which means nothing
    /// answered: the address is right and the key is not, so the UI points at
    /// the credential rather than the URL. Overridable like unreachable — a
    /// provider may legitimately refuse the model list to a key that works for
    /// chat. Append-only.
    UpstreamCredentialRejected,
    UpstreamTimeout,
    CapabilityUnsupported,
    /// A server has no upstream URL and its provider seed carries no default —
    /// refused on create/update (every server states the URL it forwards to;
    /// there is no fallback host) and on discovery/sync. Append-only.
    UpstreamUrlMissing,
    /// A built-in BYOK pass-through provider (seeded from the provider catalog)
    /// cannot be deleted or renamed — turn its server off, or control its
    /// exposure via workspace grants, instead. Deleting it would let the next
    /// startup sync re-create it.
    /// Append-only.
    BuiltinProviderProtected,

    // --- Catalog ---
    CatalogEntryNotFound,
    CatalogEntryTaken,

    // --- Route policies ---
    RoutePolicyNotFound,

    // --- Transforms / experts ---
    TransformNotFound,
    TransformValidationFailed,
    SuggestionNotFound,
    SnippetNotFound,
    ExpertNotFound,
    AgentUnavailable,

    // --- Sessions / audit ---
    SessionNotFound,
    AuditRecordNotFound,
    MediaBlobNotFound,

    // --- Edge / infrastructure ---
    EdgeNodeNotFound,
    /// The web Appliance surface is not available on this deployment shape — the
    /// host daemon is not configured (`STOWAGE_HOST_SOCKET` unset, i.e. Kubernetes /
    /// dev). Append-only — never reuse.
    ApplianceUnavailable,
    /// The host daemon is configured but unreachable or returned an error; the
    /// raw daemon body is never forwarded. Append-only — never reuse.
    HostDaemonError,
    /// The host daemon is up and answered with a 2xx, but its JSON body didn't
    /// match the shape admin-api expects (a contract drift between the daemon and
    /// admin-api). Distinct from `HostDaemonError` so the two are diagnosable
    /// apart. Append-only — never reuse.
    HostDaemonBadResponse,
    /// A proposed appliance network configuration was refused by the host daemon
    /// (bad address, prefix out of range, gateway off-subnet, too many
    /// resolvers). No longer emitted: such a refusal is `ApplianceRequestInvalid`.
    /// Append-only — never reuse.
    ApplianceNetworkInvalid,
    /// A previous appliance network change is still inside its auto-revert window
    /// and has neither been confirmed nor reverted, so a second change is
    /// refused — the operator would otherwise lose the rollback target. No longer
    /// emitted: such a refusal is `ApplianceRefused`. Append-only — never reuse.
    ApplianceNetworkChangePending,
    /// A rollback was refused because the previous appliance slot could not
    /// start against the database as it stands (a database change removed
    /// something it still uses, or it predates reading newer schemas). No longer
    /// emitted: such a refusal is `ApplianceRefused`. Append-only — never reuse.
    ApplianceRollbackUnservable,
    /// The host daemon refused an appliance action for the appliance's state
    /// (a job runs, a reboot is scheduled, the release offered changed since it
    /// was confirmed, going back is unsafe). The daemon's reason rides the
    /// message. Append-only — never reuse.
    ApplianceRefused,
    /// The host daemon refused the operator's input to an appliance action
    /// (backup settings, network settings, a drain out of range). The daemon's
    /// reason rides the message. Append-only — never reuse.
    ApplianceRequestInvalid,
    /// A backup destination failed its test. No longer emitted: the test is a
    /// job, and the destination's reason is the job's error. Append-only —
    /// never reuse.
    ApplianceBackupUnreachable,
    /// The host daemon did not answer (no socket, no answer within the
    /// deadline). Distinct from `HostDaemonError` (it answered with an error) so
    /// a client can tell an appliance that is rebooting or wedged from a fault
    /// to show. Append-only — never reuse.
    HostDaemonUnreachable,
    /// The host daemon refused admin-api's own credential (a wrong or rotated
    /// `STOWAGE_HOST_TOKEN`): a misconfiguration, not a fault waiting mends.
    /// Append-only — never reuse.
    HostDaemonRefused,

    // --- Admin accounts ---
    AccountNotFound,
    AccessGrantNotFound,
    /// Refused: an admin tried to delete the account they're signed in as.
    CannotDeleteSelf,
    /// Refused: deleting/demoting/disabling would leave the tenant with no
    /// active full-Admin console account.
    LastAdminAccount,

    // --- Invites ---
    InviteNotFound,
    InviteExpired,
    InviteAlreadyUsed,

    // --- Rate limit / budgets ---
    RateLimitExceeded,
    BudgetExceeded,

    // --- Validation / conflict ---
    ValidationFailed,
    DuplicateResource,
    PayloadTooLarge,

    // --- Settings ---
    SettingInvalid,
    MaintenanceInProgress,

    /// admin-api boot failed before the live router could come up — typically
    /// a Postgres connect failure or a migration error. Surfaced on `/ready`
    /// (readiness) and every other endpoint by the degraded-mode HTTP server so
    /// operators and the future Updates tab can branch on a stable code.
    /// `/health` (liveness) stays 200 even while degraded — restarting can't fix
    /// a failed migration. See `docs/OPERATOR_GUIDE.md` § "Migration failed at boot."
    MigrationFailed,

    // --- Generic fallbacks ---
    NotImplemented,
    InternalError,

    // --- Tenant auth config / OIDC (append-only) ---
    AuthModeInvalid,
    OidcIssuerRequiresHttps,
    OidcIssuerUrlRequired,
    OidcIssuerUrlInvalid,
    OidcIssuerSsrfBlocked,
    PasswordLoginDisabled,
    PasswordTooShort,

    // --- Tenant slug validation ---
    TenantSlugInvalid,

    // --- Upstream / route validation ---
    ApiFormatInvalid,
    TransportInvalid,
    ReasoningEffortInvalid,
    RoutePathPatternInvalid,

    // --- Model presets ---
    PresetNotFound,
    PresetNameTaken,
    PresetSettingsInvalid,
    PresetDefaultUndeletable,

    // --- Transforms ---
    TransformPhaseInvalid,
    TransformScopeInvalid,
    TransformScriptTooLarge,
    TransformScriptCompileError,
    TransformTestContextInvalid,
    TransformTriggerInvalid,
    TransformSpanModeNeedsTrigger,

    // --- Suggestions ---
    SuggestionStatusInvalid,
    SuggestionRuleInvalid,

    // --- Catalog / pricing ---
    PriceNegative,

    // --- Media blobs ---
    MediaBlobTypeInvalid,

    // --- Invites ---
    InviteEmailMismatch,

    // --- Groups ---
    GroupRoleInvalid,

    // --- Tool risk rules ---
    ToolRiskRuleNotFound,
    ToolRiskRuleIdCollision,
    ToolRiskRuleIdInvalid,
    ToolRiskRuleRegexInvalid,
    ToolRiskRuleRiskInvalid,
    ToolRiskRuleActionInvalid,
    /// `(phase, scope, action.kind)` is not a permitted combination per the
    /// risk-rule matrix. Append-only — never reuse.
    ToolRiskRuleScopeInvalid,
    /// A condition's `target` isn't allowed for the rule's scope (e.g.
    /// `args` on `tool_definitions`). Append-only — never reuse.
    ToolRiskRuleTargetInvalid,
    ToolRiskConfigReadOnly,

    // --- Tool field profiles ---
    ToolFieldProfileNotFound,
    ToolFieldProfileIdCollision,
    ToolFieldProfileIdInvalid,
    /// `tool_pattern` or `field` empty, `tool_id` empty or non-identifier,
    /// or `field`/`tool_id` contains non-identifier characters. Append-only.
    ToolFieldProfileInvalid,
    /// Both `app_filter` and `mcp_server` were set on the same profile —
    /// they are mutually exclusive. Append-only — never reuse.
    ToolFieldProfileAppMcpExclusive,
    /// `server_type` was set on the same profile as `app_filter` or
    /// `mcp_server` — the three scoping fields are mutually exclusive.
    /// Append-only — never reuse.
    ToolFieldProfileServerTypeExclusive,
    /// The field-profile list's `normalizer` filter named no normaliser kind.
    /// Append-only — never reuse.
    ToolFieldProfileNormalizerInvalid,

    // --- Analytics filters ---
    /// Caller passed both `days` and `start`/`end` on the same query. Pick one.
    /// Append-only — never reuse.
    TimeWindowConflict,
    /// Time window failed validation: `days` ≤ 0, `start` ≥ `end`, or otherwise
    /// invalid. Append-only — never reuse.
    TimeWindowInvalid,

    // --- MCP gateway ---
    McpCatalogEntryNotFound,
    McpCatalogCredentialRequired,
    McpCatalogAdoptFailed,
    McpCatalogEntryInvalid,
    McpCatalogSourceNameTaken,
    McpUpstreamServerNotFound,
    McpUpstreamServerNameTaken,
    McpVirtualServerNotFound,
    McpVirtualServerSlugInvalid,
    McpVirtualServerSlugTaken,
    McpVirtualRouteNotFound,
    McpRoutePrefixInvalid,
    McpRoutePrefixTaken,

    // --- MCP service-account credentials ---
    /// `auth_mode = service_account` was set but no `credential` was supplied
    /// (on create) or empty-string was supplied (on rotate). Append-only.
    McpUpstreamCredentialRequired,
    /// `credential` was supplied with a non-service-account `auth_mode`.
    /// The field is meaningless outside service-account mode and stashing one
    /// would be confusing on rotation. Append-only.
    McpUpstreamCredentialNotAllowed,

    // --- MCP per-user OAuth client config ---
    /// `auth_mode = per_user_oauth` was set but the OAuth client config is
    /// missing required fields (issuer URL, authorization URL, token URL,
    /// client_id, or client_secret). Append-only.
    McpUpstreamOauthClientIncomplete,
    /// One or more `oauth_*` fields were supplied with a non-`per_user_oauth`
    /// `auth_mode`. They have no meaning outside that mode. Append-only.
    McpUpstreamOauthClientNotAllowed,
    /// Automatic OAuth-endpoint discovery from an MCP upstream URL failed —
    /// the server exposed no RFC 9728 protected-resource-metadata, its
    /// authorization-server metadata was unreachable/unparseable, or a probed
    /// URL was rejected by the SSRF guard. A single generic code for every
    /// failure mode so the endpoint can't be used as an internal port scanner;
    /// the operator falls back to entering the endpoints manually. Append-only.
    McpUpstreamOauthDiscoveryFailed,
    /// Automatic OAuth client registration (RFC 7591 dynamic client
    /// registration) was requested, but the upstream's authorization server
    /// advertises no `registration_endpoint` — it does not support DCR. The
    /// operator must register an OAuth app manually and enter the client ID and
    /// secret (e.g. GitHub). Distinct from the generic failure because it is an
    /// expected, actionable outcome for a successfully-discovered public IdP.
    /// Append-only.
    McpUpstreamDcrUnsupported,
    /// Automatic OAuth client registration (RFC 7591) failed for any other
    /// reason — discovery of the registration endpoint failed, the registration
    /// POST was refused/timed out, the response was unparseable, or a probed URL
    /// was rejected by the SSRF guard. A single generic code (like
    /// `McpUpstreamOauthDiscoveryFailed`) so the endpoint can't be used as an
    /// internal port scanner; the operator falls back to manual registration.
    /// Append-only.
    McpUpstreamDcrFailed,
    /// Portal-side: caller asked to connect a non-`per_user_oauth` upstream.
    /// Append-only.
    McpUpstreamNotPerUserOauth,
    /// Portal-side: pending-authorization row not found, expired, or doesn't
    /// belong to the requesting user. Append-only.
    McpPendingAuthorizationInvalid,
    /// Portal-side: the user has no stored credential for this upstream
    /// (used by the disconnect endpoint when there's nothing to disconnect).
    /// Append-only.
    McpUserCredentialNotFound,

    // --- A2A gateway ---
    A2aAgentNotFound,
    A2aAgentSlugInvalid,
    /// The `/a2a/<slug>` mount handle is globally unique across tenants (the
    /// pre-auth card endpoint resolves the tenant by slug alone). Append-only.
    A2aAgentSlugTaken,
    /// The fetched agent card is unusable: unreachable, oversized, not JSON,
    /// or missing a JSONRPC protocol-version 1.0 interface. One generic code
    /// for every fetch-failure mode so the endpoint can't be used as an
    /// internal port scanner. Append-only.
    A2aAgentCardInvalid,
    /// The fetched agent card was refused admission by the tenant's default
    /// guardrail profile: its prose was flagged as injection, could not be
    /// fully scanned, or the classifier errored while the profile fails
    /// closed. The card is never stored. Append-only.
    A2aAgentCardRejected,
    /// `auth_mode = service_account` with no credential available. Append-only.
    A2aCredentialRequired,
    /// A credential was supplied with a non-service-account `auth_mode`.
    /// Append-only.
    A2aCredentialNotAllowed,

    // --- Workspaces ---
    /// Referenced workspace id doesn't exist in this tenant. Append-only.
    WorkspaceNotFound,
    /// Caller tried to mint a key in a workspace the target user isn't a member
    /// of. Keys bill against the workspace budget; non-members can't hold one.
    /// Append-only.
    WorkspaceMembershipRequired,
    /// Caller tried a workspace-manager action (view the roster/usage, mint or
    /// revoke a member's key) without being a `manager` of that workspace.
    /// Append-only.
    WorkspaceManagerRequired,
    /// A workspace with this slug already exists in the tenant. Append-only.
    WorkspaceSlugTaken,
    /// A default member limit was set on the Agent or Inline-AI workspace, where
    /// one service member carries the whole organisation's automated traffic.
    /// Append-only.
    MemberDefaultsNotAllowed,
    /// A workspace manager tried to set, change or remove their OWN member
    /// exception — only an administrator may. Append-only.
    MemberLimitSelfEditForbidden,
    /// A workspace manager tried to set, change or remove the exception of
    /// ANOTHER manager of the workspace — a manager's limit is admin-only, or
    /// two managers could raise each other's. Append-only.
    MemberLimitManagerEditForbidden,
    /// Caller tried to delete the Default workspace (`role = 'default'`). It is
    /// the built-in workspace and cannot be removed (its members, allowlist, and
    /// rate-limit are otherwise editable like any workspace). Append-only.
    WorkspaceDefaultProtected,
    /// Caller tried to delete the Agent workspace (`role = 'agent'`). It is the
    /// built-in home of the internal analysis agent's key and cannot be removed
    /// (grants, budget, and profiles are editable like any workspace). Append-only.
    WorkspaceAgentProtected,
    /// Caller tried to delete the Inline AI workspace (`role = 'inline'`).
    /// It is the built-in home of the inline-AI managed key and cannot be
    /// removed (profiles, budget, and rate-limit are editable like any
    /// workspace). Append-only.
    WorkspaceInlineAiProtected,

    // --- Profiles (generic, all kinds) ---
    /// Referenced profile id doesn't exist in this tenant (or is the wrong kind,
    /// e.g. assigning a workspace to a profile that was deleted). Append-only.
    ProfileNotFound,
    /// A profile with this slug already exists in the tenant for its kind, or the
    /// reserved `default` slug was requested. Append-only. (Superseded by
    /// `ProfileNameTaken` — profiles dropped the vestigial slug; the code stays
    /// for the append-only contract.)
    ProfileSlugTaken,
    /// A profile with this name already exists in the tenant for its kind.
    /// Append-only.
    ProfileNameTaken,
    /// Caller tried to delete a kind's default profile (`is_default = true`). It
    /// is the fallback every workspace resolves to and cannot be removed.
    /// Append-only.
    ProfileDefaultProtected,
    /// The requested profile `kind` is not one this build knows. Append-only.
    ProfileKindInvalid,

    // --- MCP BYOT routing ---
    /// Operator tried to bind a `byot` upstream to a virtual server that already
    /// has another route. BYOT requires an unambiguous (single-route)
    /// destination because the client's bearer is forwarded to exactly one
    /// upstream. Append-only.
    McpKeyMultiUpstream,
    /// Caller tried to mutate a built-in `mcp_upstream_servers` row
    /// (`built_in = true`, e.g. the synthetic `internal://web`
    /// upstream). DELETE / PATCH / config-credential routes refuse with
    /// HTTP 409. Backend / settings edits go through the dedicated
    /// `web` admin endpoints (phase 2). Append-only.
    McpUpstreamServerBuiltInProtected,
    /// DELETE refused because the upstream is still wired into one or more
    /// `mcp_virtual_routes`. Operators detach the routes first (or delete the
    /// owning endpoint). The FK is `ON DELETE NO ACTION` deliberately — we
    /// surface the dependency rather than silently orphaning live keys.
    /// Append-only.
    McpUpstreamServerInUse,
    /// PATCH attempted to change `auth_mode` on an existing upstream. The
    /// four modes carry different credential shapes; mode flips would silently
    /// drop or strand credentials. Operators delete + recreate to switch.
    /// Append-only.
    McpUpstreamAuthModeLocked,

    // --- MCP spec-OAuth ---
    /// `client_id` lookup failed (manual/dcr/cimd registration not found).
    /// Append-only.
    McpOauthClientNotFound,
    /// `client_id` already registered for this tenant. Append-only.
    McpOauthClientIdTaken,
    /// `redirect_uri` doesn't match any registered URI for the client.
    /// Append-only.
    McpOauthRedirectUriMismatch,
    /// `code_challenge_method` is not `S256`. `plain` is rejected. Append-only.
    McpOauthInvalidChallengeMethod,
    /// Authorization code not found, expired, or already consumed. Append-only.
    McpOauthInvalidGrant,
    /// PKCE verifier did not match the stored challenge. Append-only.
    McpOauthInvalidVerifier,
    /// `resource` parameter (RFC 8707) doesn't resolve to a tenant virtual
    /// server, or the virtual server has `oauth_enabled=false`. Append-only.
    McpOauthInvalidResource,
    /// Issued JWT not found, or already revoked. Append-only.
    McpOauthTokenNotFound,
    /// No live `ssai login` session carries this token id — unknown, or
    /// already revoked. Append-only.
    CliSessionNotFound,
    /// `oauth_enabled=true` was attempted on a virtual server slug that's
    /// already used by another tenant. Spec-OAuth requires a globally-unique
    /// slug because the protected-resource-metadata path is unauthenticated.
    /// Append-only.
    McpOauthSlugCollision,
    /// `redirect_uris` empty, contains a non-`http(s)://` scheme, or contains
    /// a localhost-with-fragment URI (RFC 6749 §3.1.2). Append-only.
    McpOauthRedirectUriInvalid,
    /// Dynamic client registration (RFC 7591) is rejected because the input is
    /// malformed (missing `redirect_uris`, unsupported `grant_types`, etc.).
    /// Append-only.
    McpOauthDcrInvalidRequest,
    /// Dynamic client registration (RFC 7591) is rejected because the tenant
    /// has reached its per-tenant OAuth-client cap. Distinct from
    /// `RateLimitExceeded` (a request-rate throttle): this is a stored-resource
    /// quota, so the rejection is audited rather than dropped as throttle
    /// overflow. Append-only.
    McpOauthDcrCapReached,
    /// CIMD (Client ID Metadata Document) URL fetch failed — network error,
    /// non-200 response, body too large, or non-JSON. Append-only.
    McpOauthCimdFetchFailed,
    /// CIMD body parsed but is missing required fields (no `redirect_uris`,
    /// non-array, etc.). Append-only.
    McpOauthCimdInvalidMetadata,
    /// Sampling intercept was enabled on a virtual server without supplying
    /// both a credential and a model alias (or by clearing one of them while
    /// the toggle remained on). Append-only.
    McpSamplingMisconfigured,

    // --- Portal quickstart / client profiles ---
    /// `client_profile` id not found in this tenant's snapshot. Append-only.
    ClientProfileNotFound,
    /// The chosen key, virtual server, and template combination is invalid:
    /// e.g. `kind = mcp` template requested with no MCP key, a `byot` BYOT-only
    /// template requested with a non-BYOT key, or `template_index` out of
    /// range. Append-only.
    ClientProfileNotCompatible,
    /// Admin override of a `client_profile` body produced syntactically
    /// invalid output for its declared format (JSON / YAML / TOML). Append-only.
    ClientProfileTemplateInvalid,
    /// POST `/client-profiles` was called with an `id` that already exists in
    /// the tenant snapshot. Editing happens via PUT on the existing id.
    /// Append-only.
    ClientProfileIdExists,
    /// A saved `client_profile`'s LLM-bearing template renders a config with
    /// the gateway key nowhere in it — not inline, not in a companion file,
    /// not in an LLM-bearing sibling — and it does not declare
    /// `key_delivery = "environment"`. The user would be handed a config that
    /// cannot authenticate. Distinct from `ClientProfileTemplateInvalid`,
    /// which means the output did not parse: an operator seeing that code
    /// would hunt a syntax error that does not exist. Append-only.
    ClientProfileKeyUnreachable,

    // --- Public URLs (per-tenant with SYSTEM default) ---
    /// Neither tenant override nor SYSTEM platform default is set for
    /// `proxy_public_url`. The dependent surface (Quickstart snippet, MCP
    /// OAuth audience, MCP CORS) fails closed. Operators set the SYSTEM
    /// default under Settings → Proxy on the system tenant; tenant admins
    /// may override on their own Settings → Proxy page. Append-only.
    ProxyPublicUrlUnset,
    /// Neither tenant override nor SYSTEM platform default is set for
    /// `admin_public_url`. The dependent surface (login link, invite email,
    /// admin/portal CORS) fails closed. Same resolution path as above. Append-only.
    AdminPublicUrlUnset,
    /// Neither tenant override nor SYSTEM platform default is set for
    /// `api_public_url`. Optional setting — only meaningful when the admin-API
    /// is deployed on a hostname distinct from `admin_public_url`. Append-only.
    ApiPublicUrlUnset,
    /// Submitted URL didn't match the validator (must be `http(s)://host[:port]`,
    /// no path/query/fragment, no trailing slash). Append-only.
    PublicUrlInvalid,
    /// A SYSTEM-tenant PATCH to `/api/v1/admin/settings` carried a key that is
    /// not meaningful on SYSTEM (the SYSTEM tenant never proxies traffic).
    /// Only platform-default keys (`proxy_public_url`, `admin_public_url`,
    /// `api_public_url`, `log_level`) are accepted on SYSTEM. Append-only.
    SettingNotMeaningfulForSystem,

    // --- Web ---
    /// `POST /api/v1/admin/web/actions/test` was invoked while `web.backend` is unset.
    /// Operators must select a backend (and supply a credential for paid
    /// providers) before the test endpoint can dispatch. Append-only.
    WebBackendUnconfigured,
    /// `POST /api/v1/admin/web/actions/test` failed at the upstream — network error,
    /// credential rejected, SSRF guard refused, or the URL filter chain denied
    /// every hit. The error message carries the underlying [`WebError`]
    /// discriminator. Append-only.
    WebTestFailed,

    // --- CLI provisioning OAuth ---
    /// A provision-scoped CLI token attempted a portal route outside the
    /// provisioning allowlist (or tried to approve an OAuth consent grant —
    /// only an interactive portal session may consent). Append-only.
    ProvisionScopeForbidden,
    /// A run key was asked for and the login behind it is older than the
    /// workspace allows: sign in again. Append-only.
    SignInTooOld,
    /// A run key was asked for a key that cannot have one: gone, another
    /// person's, another workspace's, or a pass-through key. Append-only.
    RunKeyParentRefused,
    /// A run key was asked for a sandbox the workspace does not accept.
    /// Append-only.
    RunKeySandboxRefused,
    /// CLI OAuth surface: `client_id` is not the well-known CLI public
    /// client. Append-only.
    OauthClientNotFound,
    /// CLI OAuth surface: `code_challenge_method` is not `S256` (or the
    /// challenge is empty). Append-only.
    OauthInvalidChallengeMethod,
    /// CLI OAuth surface: `redirect_uri` is not a loopback URI. Append-only.
    OauthRedirectUriInvalid,
    /// CLI OAuth surface: `redirect_uri` at token exchange doesn't match the
    /// one the code was issued for. Append-only.
    OauthRedirectUriMismatch,
    /// CLI OAuth surface: invalid/expired/used authorization code, refresh
    /// token, grant type, or scope. Append-only.
    OauthInvalidGrant,
    /// CLI OAuth surface: PKCE verifier did not match the stored challenge.
    /// Append-only.
    OauthInvalidVerifier,
    /// CLI distribution surface: the requested download target is unknown or
    /// this deployment ships no CLI binary. Append-only.
    CliArtifactUnavailable,
    /// CLI OAuth device grant (RFC 8628): the user has not yet approved or
    /// denied the device code — the device keeps polling. Append-only.
    OauthAuthorizationPending,
    /// CLI OAuth device grant (RFC 8628): the device polled faster than the
    /// advertised interval — it must add 5 seconds to its polling interval.
    /// Append-only.
    OauthSlowDown,
    /// CLI OAuth device grant (RFC 8628): the user denied the authorization
    /// request. Append-only.
    OauthAccessDenied,
    /// CLI OAuth device grant (RFC 8628): the device code expired before the
    /// user approved or denied it — restart the login. Append-only.
    OauthExpiredToken,

    // --- Response cache ---
    /// `cache_preset` id not found in this tenant. Append-only.
    CachePresetNotFound,
    /// A cache preset with that name already exists in the tenant. Names are
    /// the operator's handle for the preset, so they are unique. Append-only.
    CachePresetNameTaken,

    // --- Upstream endpoints (replicas of a server) ---
    /// The endpoint id does not name an endpoint of this server. Append-only.
    EndpointNotFound,
    /// Another endpoint of this server already has that URL. Append-only.
    EndpointUrlTaken,
    /// The write would leave the server with no enabled endpoint — disable the
    /// server itself instead. Append-only.
    EndpointLastEnabled,
    /// A second endpoint was requested on a server that addresses a deployment
    /// rather than a replica (a non-default transport) or on a bring-your-own-key
    /// pass-through server, or the transport was switched while the server has
    /// several endpoints. Append-only.
    EndpointsUnsupported,
    /// An endpoint URL that is not an absolute http(s) URL, a weight out of
    /// range, or a reorder that does not list every endpoint once. Append-only.
    EndpointInvalid,

    // --- QoS classes (priority under load) ---
    /// The QoS class id does not name a class of this tenant. Append-only.
    QosClassNotFound,
    /// A QoS class with that name already exists in the tenant. Append-only.
    QosClassNameTaken,
    /// The class is still chosen by workspaces, keys or route targets. The
    /// response names how many of each; deleting it means reassigning them
    /// first. Append-only.
    QosClassInUse,
    /// Caller tried to delete the tenant's default class. It is what every
    /// workspace without a class of its own resolves to. Append-only.
    QosClassDefaultProtected,
    /// Caller asked for a class more important than their workspace's, which
    /// only a tenant admin may grant. Append-only.
    QosClassNotEntitled,
    /// Another class took that star (the tenant default, or a mint default)
    /// while this write was in flight. One star of each kind per tenant.
    /// Append-only.
    QosClassStarTaken,
    /// An edge-called v2 endpoint was sent no edge token, or one that names
    /// no active edge node. Append-only.
    EdgeTokenInvalid,
    /// The admin replica has not built its edge config cache yet; poll again.
    /// Append-only.
    EdgeSyncNotReady,
    /// Another edge node already has that name. Append-only.
    EdgeNodeNameTaken,
    /// An edge's media blob was refused for its data; a resend is refused the
    /// same way, so the edge drops it. Append-only.
    EdgeBlobRefused,
    /// A replica is busy reading other edges' blob uploads; the edge sends
    /// the blob again after its backoff. Append-only.
    EdgeBlobUploadsBusy,

    // --- Request shape and routing ---
    /// No API route answers this path. Also the answer of a surface that is
    /// switched off and must not advertise that it exists. Append-only.
    ApiRouteNotFound,
    /// The path exists but does not accept this HTTP method. Append-only.
    MethodNotAllowed,
    /// The request body's `Content-Type` is not one the endpoint reads
    /// (`application/json` unless documented otherwise). Append-only.
    UnsupportedMediaType,
    /// A refusal no handler gave a cause for (a bare 4xx status from a layer).
    /// Append-only.
    RequestRefused,
    /// The deployment lacks a setting this endpoint needs (an encryption or
    /// signing key, an auth backend); retrying will not help until an operator
    /// supplies it. Append-only.
    ServerMisconfigured,

    // --- Specific conflicts ---
    /// The OIDC sign-in names an account already bound to a different
    /// identity at the provider. Append-only.
    OidcIdentityConflict,
    /// A console account with that email already exists. Append-only.
    AccountEmailTaken,
    /// A downstream provider with that name already exists. Append-only.
    DownstreamNameTaken,
    /// An upstream server with that name already exists, or the name is used
    /// by a downstream provider. Append-only.
    ServerNameTaken,
    /// A route policy already exists for this provider and path pattern.
    /// Append-only.
    RoutePolicyTaken,
    /// A transform program with that name already exists. Append-only.
    TransformNameTaken,
    /// An expert on that axis already exists. Append-only.
    ExpertAxisTaken,
    /// The tenant has not finished first-start seeding; retry shortly.
    /// Append-only.
    TenantSeedingIncomplete,
    /// The tenant already has an active emergency invite. Append-only.
    EmergencyInviteActive,
    /// The invite is invalid, expired or already used; one answer for all
    /// three so the endpoint is not an oracle for which. Append-only.
    InviteUnusable,
    /// The platform's first-run setup has already been completed.
    /// Append-only.
    SetupAlreadyCompleted,
    /// The suggestion's proposed content changed since the reviewer read it
    /// (an agent re-proposal rewrote it); reload and review again.
    /// Append-only.
    SuggestionChanged,
    /// The identity provider gave no usable answer (an outage, not this
    /// deployment's configuration); try again. Append-only.
    OidcProviderUnreachable,
    /// The requested order cannot be served under a text search (a search
    /// pages through its matches newest or oldest first); filter instead.
    /// Append-only.
    SortUnsupportedWithSearch,
    /// The address is internal and the platform's egress list for that surface
    /// does not list it (or it is the cloud metadata endpoint, which no list
    /// opens). A platform administrator lists it. Append-only.
    EgressRefused,
    /// An egress list entry is not `*`, an IP address, a CIDR prefix or a host
    /// name. Append-only.
    EgressEntryInvalid,
    /// The request body did not arrive whole: it broke off, or did not arrive
    /// within its deadline. Sending it again may succeed. Append-only.
    RequestBodyIncomplete,
    /// The client is not offered to this workspace: the administrator has
    /// disabled it on the workspace's Portal & clients profile. Append-only.
    ClientDisabled,
    /// No destination list with that id in this tenant. Append-only.
    DestinationListNotFound,
    /// Another destination list of this tenant already has that name.
    /// Append-only.
    DestinationListNameTaken,
    /// A destination list entry is not a host name, `*.suffix`, an IP address
    /// or a CIDR prefix with optional ports, or names every destination.
    /// Append-only.
    DestinationEntryInvalid,
    /// The destination list is the built-in Web tool's only allowed list:
    /// deleting it would widen the Web tool to every public site. Detach it
    /// first. Append-only.
    DestinationListInUse,
    /// The appliance keeps this action for its operator, over SSH (backup
    /// settings the operator locked): waiting does not change it. The daemon's
    /// reason rides the message. Append-only.
    ApplianceOperatorOnly,
    /// A merged list (one built in memory from several sources) was asked for
    /// a page deeper than it answers: narrow the window or the filters.
    /// Append-only.
    PageTooDeep,
    /// A traffic-log search term shorter than the minimum (`MIN_SEARCH_CHARS`
    /// characters once trimmed): it would read every row in the window.
    /// Append-only.
    SearchTermTooShort,
    /// A model for the experts that the analysis agent could not call: no enabled text route
    /// serves it on a provider granted to the Agent workspace. Append-only.
    JudgeModelNotGranted,
    /// A `server.json` document, a remote's header declaration, its fillers or
    /// an input value break a rule (the message names it). Append-only.
    McpRemoteInvalid,
    /// A user tried to set an input the administrator fills. Append-only.
    McpInputLocked,
    /// An input id the upstream does not declare for this filler. Append-only.
    McpInputUnknown,
    /// A required input was left without a value. Append-only.
    McpInputRequired,
    /// Two upstreams routed on one virtual server would both read the same
    /// client-sent header. Append-only.
    McpClientHeaderCollision,
    /// `Authorization` declared on a per-user OAuth upstream, whose token it
    /// carries. Append-only.
    McpInputReserved,
    /// An upstream whose client fills `Authorization`, bound to a virtual
    /// server that signs its clients in with OAuth (whose `Authorization`
    /// carries the gateway's token): no client could ever reach it.
    /// Append-only.
    McpOauthClientAuthorization,
    /// A choice the profile kind does not take: a client-access profile that
    /// would be Layered or start blank, a workspace turned Off for client
    /// access, a client-access profile assigned to the Agent or Inline AI
    /// workspace, or a workspace turned Off for the guardrail while the Default
    /// profile locks a check. Append-only.
    ProfileChoiceUnsupported,
    /// Two profiles of one kind were set as default at the same time, and the
    /// other one won: reload and try again. Append-only.
    ProfileDefaultChanged,
    /// No local MCP server has this id (or the workspace is not granted it,
    /// on the portal). Append-only.
    McpLocalServerNotFound,
    /// A local MCP server's slug is taken by another local server or by an
    /// MCP endpoint. Append-only.
    McpLocalServerSlugTaken,
    /// A local MCP server's slug, name, description or command line breaks a
    /// rule, or a package adopt carries a remote's fields (the message names
    /// it). Append-only.
    McpLocalServerInvalid,
    /// One client config was asked for an MCP endpoint and a local MCP server
    /// with the same slug: it holds one entry per slug. Append-only.
    McpServerSlugClash,
    /// Not sent any more: a local MCP server is approved in a profile, never
    /// granted to a workspace. Append-only.
    #[allow(dead_code)]
    McpLocalServerWorkspaceIneligible,
    /// An edit naming another slug for a local MCP server: the slug is fixed
    /// at creation. Append-only.
    McpLocalServerSlugImmutable,
    /// The portal page this route serves is hidden for the caller: every
    /// workspace they belong to is on a Portal & clients profile that hides
    /// it. Append-only.
    PortalPageHidden,
    /// A Portal & clients profile's default container image is not an image
    /// reference from a registry, or its memory or CPU limit is out of range.
    /// Append-only.
    SandboxDefaultImageInvalid,
    /// `linked=top_level` or `linked=by_run` with a search term: the search's matches are listed
    /// as they are, so a match inside a sub-agent is never folded under a
    /// parent the search did not return. Append-only.
    TopLevelUnsupportedWithSearch,
    /// The Web tool's settings select a keyed search backend (Staan) with no
    /// API key stored, or clear the key it uses. Append-only.
    WebCredentialRequired,
    /// An agent loop guard whose thresholds break a bound: the note's count
    /// below 2, the refusal's less than two past it, or past 50. Append-only.
    InvalidLoopGuard,
    /// An own agent loop guard on the Agent workspace, whose analysis traffic
    /// is never guarded. Append-only.
    LoopGuardNotAllowed,
    /// The requested audit order needs a figure the listed kind does not
    /// record (cost and tokens are an LLM request's), or the listing
    /// interleaves kinds (`kind=all`), which is ordered by time only; pick a
    /// kind. Append-only.
    SortUnsupportedForKind,
    /// An order by figure needs a window — a `start`, and at most
    /// `FIGURE_SORT_MAX_DAYS` to its end: the order sorts every row of the
    /// window before the first page is known. Append-only.
    SortNeedsWindow,
    /// Another destination list of the tenant (a deleted seeded one
    /// included) holds the handle. Append-only.
    DestinationListHandleTaken,
    /// A destination list's handle is not lowercase letters, digits and `-`
    /// (at most 63), or an update sends one: a handle never changes.
    /// Append-only.
    DestinationListHandleInvalid,
    /// A list holding `@internet` attached to the Web tool, or `@internet`
    /// added to a list the Web tool attaches. Append-only.
    DestinationInternetNotForWeb,
    /// A client-access preset is refused: a bad or reserved name, too many,
    /// an unknown list handle or base, a cycle, a chain too deep, or an
    /// entry that does not read. Append-only.
    NetworkPresetInvalid,
    /// Two presets of one client-access profile share a name. Append-only.
    NetworkPresetNameTaken,
    /// A grant of a pass-through provider whose upstream server is off: it
    /// reaches nothing, so it is not granted. Append-only.
    PassthroughServerOff,
    /// A session export, its linked sessions included, is over the export
    /// size limit: it is refused, never truncated. Append-only.
    SessionExportTooLarge,
    /// Session export is not allowed for the caller: a workspace they act in
    /// is on a Portal & clients profile that does not allow it. Append-only.
    PortalExportDisabled,
    /// As many session exports as one replica builds at once are under way:
    /// retry shortly. Append-only.
    SessionExportBusy,
    /// No export destination has this id. Append-only.
    ExportDestinationNotFound,
    /// Another export destination has this name. Append-only.
    ExportDestinationNameTaken,
    /// An export rule is not one the gateway can apply: the message says why.
    /// Append-only.
    ExportRuleInvalid,
    /// The session's workspace offers no send by hand to this destination.
    /// Append-only.
    ExportNotOffered,
    /// The destination did not take what was sent: the message says why.
    /// Append-only.
    ExportSendFailed,
    /// The request is of no session, so there is nothing to send. Append-only.
    ExportRequestHasNoSession,
    /// No failed delivery has this id. Append-only.
    ExportDeliveryNotFound,
    /// No notification channel has this id. Append-only.
    NotificationChannelNotFound,
    /// Another notification channel has this name. Append-only.
    NotificationChannelNameTaken,
    /// The organisation has as many notification channels as it can have.
    /// Append-only.
    NotificationChannelLimit,
    /// The channel did not take the test message: the message says why.
    /// Append-only.
    NotificationSendFailed,
    /// The `ssai` CLI that sent the request is older than the oldest one this
    /// gateway's CLI API still serves (400): the message says how to update.
    /// Append-only.
    CliUpgradeRequired,
    /// A stored media blob was asked for a byte range it does not hold (416):
    /// the range starts past its end. Append-only.
    MediaRangeNotSatisfiable,
    /// A route would join a sign-in pass-through (a server carrying each
    /// client's own vendor sign-in) to another server: an override on the
    /// pass-through would hand the member's sign-in to another server, and a
    /// route of another provider would send other clients' requests onto one
    /// person's subscription. Append-only.
    SignInRouteRefused,
    /// No longer returned (app connections became apps). Append-only.
    IdpConnectionNotFound,
    /// No longer returned. Append-only.
    IdpConnectionTaken,
    /// Apps accept the tokens of AD FS and Keycloak only, and the organisation
    /// signs in with another provider. Append-only.
    IdpProviderUnsupported,
    /// No longer returned. Append-only.
    IdpIssuerInvalid,
    /// No longer returned. Append-only.
    IdpIssuerOwnOrigin,
    /// No longer returned. Append-only.
    IdpIssuerMultiTenant,
    /// No longer returned. Append-only.
    IdpClientIdsRequired,
    /// No longer returned. Append-only.
    IdpAudienceIsClientId,
    /// An app needs the organisation to sign in with its identity provider.
    /// Append-only.
    IdpIssuerNotSignIn,
    /// An app that acts on its own account names no active service account of
    /// this organisation. Append-only.
    IdpServiceAccountRequired,
    /// The provider's discovery document could not be fetched or read; the
    /// message names why. Append-only.
    IdpDiscoveryFailed,
    /// The provider's signing keys could not be fetched or hold no usable
    /// key; the message names why. Append-only.
    IdpKeysFetchFailed,
    /// No longer returned. Append-only.
    IdpAudienceNotTenantScoped,
    /// No longer returned. Append-only.
    IdpConnectionLimit,
    /// No longer returned. Append-only.
    IdpServiceAccountNotMember,
    /// An app names the Agent or the Inline AI workspace, which hold the
    /// gateway's own service keys. Append-only.
    IdpWorkspaceRefused,
    /// An app for each person, while the organisation's sign-in does not accept
    /// the account claim without a verification statement (an AD FS access token
    /// carries none). Append-only.
    IdpAccountClaimUnvouched,
    /// An app for each person, in a workspace that refuses people's requests from
    /// outside a sandboxed run. Append-only.
    IdpSandboxRequired,
    /// No longer returned. Append-only.
    IdpConnectionChanged,
    /// The new address is on another host and the write does not bring the
    /// stored credential again. Append-only.
    StoredSecretReentryRequired,
    /// The A2A agent changed while the request ran; reload it and send the
    /// request again. Append-only.
    A2aAgentChanged,
    /// No app with that id in this organisation. Append-only.
    OidcAppNotFound,
    /// Administration is not accepted from the caller's network address (the
    /// operator's `ADMIN_ALLOW` or `SYSTEM_ALLOW`). Says nothing about the
    /// credential or the account, and ends no session. Append-only.
    AdminAddressRefused,
    /// An upstream a workspace's merged connection cannot carry (it reads a
    /// header from the client, or uses the legacy SSE transport), on a virtual
    /// server some workspace reaches through it.
    McpSearchNotSupported,
    /// A guardrail profile asks for less than the Default profile's lock on
    /// that check. Append-only.
    GuardrailCheckLocked,
    /// No detector with that id in this organisation. Append-only.
    DetectorNotFound,
    /// Another detector of the organisation has this name. Append-only.
    DetectorNameTaken,
    /// A guardrail profile names the detector, which the message says: it cannot be
    /// deleted, or be left with no model to ask. Append-only.
    DetectorInUse,
    /// An expert profile switches the expert on, which the message names: it cannot
    /// be deleted, or be left with no model to ask. Append-only.
    ExpertInUse,
    /// A transform profile switches the program on, which the message names: it
    /// cannot be deleted. Append-only.
    TransformInUse,
    /// No access request with that id the caller may see. Append-only.
    AccessRequestNotFound,
    /// What is asked for, or its reason or answer, cannot be sent. Append-only.
    AccessRequestInvalid,
    /// The caller has the same request open. Append-only.
    AccessRequestExists,
    /// Too many requests open, or made in a day. Append-only.
    AccessRequestLimit,
    /// The request was answered or withdrawn already. Append-only.
    AccessRequestDecided,
    /// An automation key asked for access. Append-only.
    AccessRequestNeedsPerson,
    /// The list chosen for an approval is one the workspace's profile blocks.
    /// Append-only.
    AccessRequestListBlocks,
    /// No such skill, version of one, file in it or block. Append-only.
    SkillNotFound,
    /// What was given is not a skill, or a profile cannot approve it so; the
    /// message says why. Append-only.
    SkillInvalid,
    /// The version is known by its source alone: fetch it first. Append-only.
    SkillNotFetched,
    /// The profile is not in the state the change was made from.
    ProfileChanged,
    /// The source gives other files than the version's hash names. Append-only.
    SkillSourceChanged,
    /// The repository could not be fetched. Append-only.
    SkillSourceUnreachable,
    /// The skill is blocked already. Append-only.
    SkillBlockExists,
    /// The local MCP server is blocked already. Append-only.
    McpLocalBlockExists,
    /// "No personal keys" without the sandbox at `enforce`. Append-only.
    PersonalKeysNeedEnforce,
    /// A person's key where the workspace has none. Append-only.
    NoPersonalKeys,
    /// Personal keys are revoked together only where none can be made.
    /// Append-only.
    PersonalKeysAllowed,
    /// The key of the request was taken: it is shown once. Append-only.
    AccessRequestKeyCollected,
    /// A manager gives no more than the whole workspace has. Append-only.
    AccessRequestAbovePool,
    /// No client app with that id in this organisation. Append-only.
    AppNotFound,
    /// Another client app of the organisation has this id. Append-only.
    AppIdTaken,
    /// Another client app of the organisation has this pattern. Append-only.
    AppPatternTaken,
    /// A `secret://` reference that is not valid, or is not accepted there; the
    /// message says why. Append-only.
    SecretReferenceInvalid,
    /// The organisation may not use that secret of a store. Append-only.
    SecretNotGranted,
    /// No grant with that id in that organisation. Append-only.
    SecretStoreGrantNotFound,
    /// The organisation has that grant already. Append-only.
    SecretStoreGrantExists,
    /// The secret store gives no value now; the message says why. Append-only.
    SecretUnavailable,
}

/// Structured error response body matching the proxy's `ErrorResponse` format.
#[derive(Serialize, ToSchema)]
pub struct ApiErrorResponse {
    pub error: ApiErrorBody,
}

/// Error details within an API error response.
#[derive(Serialize, ToSchema)]
pub struct ApiErrorBody {
    pub message: String,
    pub r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<ApiErrorCode>,
}

/// Typed admin-api error that serializes to `{"error": {"message": ..., "type": ..., "code": ...}}`.
///
/// Use the convenience constructors (`bad_request`, `not_found`, etc.) to create errors
/// with the appropriate HTTP status code and error type, then attach a machine-readable
/// `ApiErrorCode` via `.code(ApiErrorCode::...)`.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    pub error_type: &'static str,
    pub code: ApiErrorCode,
}

impl ApiError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::BAD_REQUEST, message: msg.into(), error_type: "invalid_request", code: ApiErrorCode::ValidationFailed }
    }
    /// Build a 404. The code is an argument because no generic "not found" code
    /// is correct: the specific variant names the missing resource for clients.
    pub fn not_found(msg: impl Into<String>, code: ApiErrorCode) -> Self {
        Self { status: StatusCode::NOT_FOUND, message: msg.into(), error_type: "not_found", code }
    }
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::UNAUTHORIZED, message: msg.into(), error_type: "auth_error", code: ApiErrorCode::InvalidCredentials }
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::FORBIDDEN, message: msg.into(), error_type: "auth_error", code: ApiErrorCode::PermissionDenied }
    }
    /// Build a 409. The code is an argument because a conflict a client cannot
    /// tell apart (which name is taken, which state blocks it) is one it cannot
    /// offer to resolve.
    pub fn conflict(msg: impl Into<String>, code: ApiErrorCode) -> Self {
        Self { status: StatusCode::CONFLICT, message: msg.into(), error_type: "conflict", code }
    }
    /// Build a 500. The message is `&'static str` so no runtime text — a
    /// database or decryption error above all — can reach the response body:
    /// log the cause, answer a fixed sentence.
    pub fn internal(msg: &'static str) -> Self {
        Self { status: StatusCode::INTERNAL_SERVER_ERROR, message: msg.to_string(), error_type: "internal_error", code: ApiErrorCode::InternalError }
    }
    pub fn payload_too_large(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::PAYLOAD_TOO_LARGE, message: msg.into(), error_type: "invalid_request", code: ApiErrorCode::PayloadTooLarge }
    }
    pub fn too_many_requests(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::TOO_MANY_REQUESTS, message: msg.into(), error_type: "rate_limit_error", code: ApiErrorCode::RateLimitExceeded }
    }
    pub fn service_unavailable(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::SERVICE_UNAVAILABLE, message: msg.into(), error_type: "service_unavailable", code: ApiErrorCode::MaintenanceInProgress }
    }
    /// The 404 of a path no route answers — also the answer of a surface that
    /// is switched off and must look absent, so it matches the router's own
    /// 404 word for word.
    pub fn route_not_found() -> Self {
        Self::not_found("Not Found", ApiErrorCode::ApiRouteNotFound)
    }
    /// 503 for a deployment that lacks a setting the endpoint needs (a signing
    /// or encryption key, a service secret). Retrying does not help.
    pub fn server_misconfigured(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::SERVICE_UNAVAILABLE, message: msg.into(), error_type: "service_unavailable", code: ApiErrorCode::ServerMisconfigured }
    }
    /// 400 for an `ssai` CLI older than the CLI API serves (`cli_floor`).
    pub fn cli_upgrade_required(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::BAD_REQUEST, message: msg.into(), error_type: "upgrade_required", code: ApiErrorCode::CliUpgradeRequired }
    }
    pub fn bad_gateway(msg: impl Into<String>) -> Self {
        Self { status: StatusCode::BAD_GATEWAY, message: msg.into(), error_type: "upstream_error", code: ApiErrorCode::UpstreamUnreachable }
    }

    /// Attach a machine-readable `ApiErrorCode` to the error. Use this at every call site.
    pub fn code(mut self, code: ApiErrorCode) -> Self {
        self.code = code;
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ApiErrorResponse {
            error: ApiErrorBody {
                message: self.message,
                r#type: self.error_type.to_string(),
                code: Some(self.code),
            },
        };
        (self.status, Json(body)).into_response()
    }
}
