//! HTTP client for the gateway's CLI OAuth + portal provisioning surfaces.
//! Wire structs mirror the server's response shapes (the template /
//! placeholder types come straight from the shared
//! `streamscope-client-templates` crate, so a bundle deserializes into
//! exactly what the local renderer consumes).

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;

use streamscope_client_templates::{ClientProfileTemplate, Value};

use crate::{AuthRequired, UpgradeRequired};

pub const CLI_CLIENT_ID: &str = "streamscope-cli";

#[derive(Debug, Deserialize)]
pub struct ServerMetadata {
    /// Who this authorization server says it is. The login callback checks the
    /// RFC 9207 `iss` against it, so a code returned by a different server than
    /// the one discovery named is refused rather than exchanged.
    pub issuer: String,
    /// Browser-facing consent page URL (the gateway's public UI origin).
    pub authorization_endpoint: String,
    /// Token endpoint on the canonical admin-API origin.
    pub token_endpoint: String,
    /// RFC 8628 device-authorization endpoint, also on the API origin —
    /// the UI origin's passthrough is GET-only, so POSTing the device start
    /// anywhere else fails on split-vhost deploys.
    pub device_authorization_endpoint: String,
    /// The admin-API public origin — UI and API are separate vhosts on
    /// production deploys, and the discovery document may be fetched via
    /// either (the UI proxies the GET). Everything after discovery — token
    /// exchange, refresh, revoke, the portal provisioning API, downloads —
    /// targets this origin.
    pub api_origin: String,
}

#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub expires_in: i64,
    pub refresh_token: String,
}

#[derive(Debug, Deserialize)]
pub struct PortalMe {
    pub workspaces: Vec<PortalWorkspace>,
    pub downstream_providers: Vec<PortalProvider>,
    /// The administrator's Portal & clients profile has this CLI update
    /// itself, unasked, whenever the gateway ships a newer one.
    #[serde(default)]
    pub cli_auto_update: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PortalWorkspace {
    pub id: uuid::Uuid,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PortalProvider {
    pub id: uuid::Uuid,
    pub name: String,
    /// `true` for a BYOK pass-through downstream (provision a `vk-` key; the
    /// client forwards its own upstream credential). `false` for a normal
    /// gateway provider (`sk-` key + curated routes).
    pub byok: bool,
}

#[derive(Debug, Deserialize)]
pub struct QuickstartClients {
    pub clients: Vec<QuickstartClientSummary>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QuickstartClientSummary {
    pub id: String,
    pub compatible: bool,
    pub incompatibility_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ClientProfileWire {
    pub templates: Vec<ClientProfileTemplate>,
    /// The LLM template the gateway starts the client on, for the provider the
    /// read named.
    #[serde(default)]
    pub default_template: Option<DefaultTemplate>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DefaultTemplate {
    pub index: usize,
    /// The model whose protocol it speaks, when that is what chose it.
    #[serde(default)]
    pub follows_model: Option<String>,
}

/// One page of a portal list (`OffsetPage` / `TotalPage`); the fields the
/// walk needs.
#[derive(Debug, Deserialize)]
struct Page<T> {
    items: Vec<T>,
    has_more: bool,
}

/// Page size the CLI asks for — the server's cap.
const PAGE_LIMIT: usize = 500;

/// Pages a list may take before the walk gives up: a gateway that never says
/// `has_more: false` must fail the command, not grow it forever.
const MAX_PAGES: usize = 200;

#[derive(Debug, Clone, Deserialize)]
pub struct QuickstartKey {
    pub id: uuid::Uuid,
    pub forward_auth: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct McpVirtualServer {
    pub id: uuid::Uuid,
    pub slug: String,
    pub name: String,
    /// Per-user connection state: `none` | `connected` | `needs_connection`.
    /// `needs_connection` → warn the user to connect in the portal first. The
    /// server sends more fields (`requires_connection`, `built_in`, …); serde
    /// ignores the ones the CLI doesn't consume.
    pub connection_status: String,
    /// The headers this server's upstreams read from the MCP client itself
    /// (the written config carries a placeholder for each, to fill in).
    pub client_headers: Vec<String>,
    /// The server is reached on `/fwd/<key>/mcp/<slug>` (a client header is
    /// `Authorization`), which a sign-in (spec-OAuth) client setup cannot use.
    pub fwd_mount: bool,
    /// The workspace gives it to everyone. Absent from an earlier gateway.
    #[serde(default)]
    pub installed: bool,
}

/// A local MCP server the workspace is handed: one this machine starts.
#[derive(Debug, Clone, Deserialize)]
pub struct McpLocalServer {
    pub id: uuid::Uuid,
    pub slug: String,
    pub name: String,
    pub launch: LocalLaunch,
    /// The whole launch as one line — the administrator's environment values,
    /// the command and its arguments — as the gateway renders it.
    pub command_line: String,
    /// The workspace installs it for everyone. Absent from an earlier gateway.
    #[serde(default)]
    pub installed: bool,
}

/// What the CLI reads of a local MCP server's launch: the command (for the
/// notes that depend on its kind) and the variables. The whole launch, as it
/// is printed, is the server's `command_line`.
#[derive(Debug, Clone, Deserialize)]
pub struct LocalLaunch {
    pub command: String,
    pub env: Vec<LocalEnv>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LocalEnv {
    pub name: String,
    /// Absent: the developer fills it in the written config.
    pub value: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BundleResponse {
    pub bundle_etag: String,
    pub key: Option<BundleKey>,
    pub minted_secrets: MintedSecrets,
    pub clients: Vec<ClientBundle>,
    /// What the workspace is offered.
    pub client_access: ClientAccess,
}

/// What a workspace is offered (`GET /portal/client-access`, and the bundle's
/// `client_access`).
#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq)]
pub struct ClientAccess {
    /// Empty from a gateway of an earlier release.
    #[serde(default)]
    pub workspace_name: String,
    /// The ids of the clients the workspace is offered.
    pub clients: Vec<String>,
    pub sandbox: SandboxPolicy,
    /// Absent from a gateway of an earlier release: nothing is approved or
    /// blocked, and what is unknown is named.
    #[serde(default)]
    pub skills: streamscope_client_templates::trust::SkillTrust,
    #[serde(default)]
    pub local_mcp: streamscope_client_templates::trust::LocalMcpTrust,
    #[serde(default)]
    pub requests: OwnRequests,
}

/// What the caller asked their administrator for in this workspace.
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize, PartialEq)]
pub struct OwnRequests {
    /// The answers they were not shown yet. Never recorded: read back from a
    /// record, an answer would be told again.
    #[serde(default, skip_serializing)]
    pub answers: Vec<AccessRequest>,
}

/// How a server asked for starts; of a variable, its name alone.
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize, PartialEq)]
pub struct RequestedLaunch {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<RequestedVariable>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq)]
pub struct RequestedVariable {
    pub name: String,
}

/// What the developer has in a workspace (`GET /portal/access`).
#[derive(Debug, Clone, Deserialize)]
pub struct PortalAccess {
    pub workspace_name: String,
    pub models: AccessItems,
    pub mcp_servers: AccessItems,
    pub clients: AccessItems,
    pub skills: TrustedItems,
    pub local_mcp: TrustedItems,
    pub network: NetworkAccess,
    pub personal_keys: bool,
    pub limits: LimitStack,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccessItems {
    pub granted: Vec<AccessItem>,
    /// `None`: the gateway does not name what is missing.
    pub missing: Option<Vec<AccessItem>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccessItem {
    pub name: String,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub model_count: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrustedItems {
    pub mode: streamscope_client_templates::trust::TrustMode,
    pub approved: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NetworkAccess {
    pub offered: Vec<String>,
    pub own_profiles: bool,
    pub own_profiles_shown: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LimitStack {
    pub layers: Vec<LimitLayer>,
    pub currency: String,
}

/// One layer of limits; the developer's own is `member`.
#[derive(Debug, Clone, Deserialize)]
pub struct LimitLayer {
    pub bucket: String,
    pub requests_per_minute: LimitMeter,
    pub requests_per_minute_mcp: LimitMeter,
    pub requests_per_minute_a2a: LimitMeter,
    pub tokens_per_minute: LimitMeter,
    pub daily_budget: LimitMeter,
    pub monthly_budget: LimitMeter,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LimitMeter {
    /// `None`: no limit.
    pub cap: Option<f64>,
}

/// One of the limits of a person in a workspace.
#[derive(Debug, Clone, Copy, Deserialize, serde::Serialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum LimitMetric {
    /// LLM requests per minute.
    RequestsPerMinute,
    /// MCP requests per minute.
    RequestsPerMinuteMcp,
    /// Requests per minute to other agents.
    RequestsPerMinuteA2a,
    TokensPerMinute,
    /// In the currency of your organisation, as `monthly-budget`.
    DailyBudget,
    MonthlyBudget,
}

impl LimitMetric {
    pub fn label(self) -> &'static str {
        match self {
            Self::RequestsPerMinute => "LLM requests per minute",
            Self::RequestsPerMinuteMcp => "MCP requests per minute",
            Self::RequestsPerMinuteA2a => "A2A requests per minute",
            Self::TokensPerMinute => "tokens per minute",
            Self::DailyBudget => "daily budget",
            Self::MonthlyBudget => "monthly budget",
        }
    }
}

/// What a developer asks the administrator for.
#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccessRequestContent {
    Network {
        entries: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_profile: Option<String>,
    },
    Skill {
        name: String,
    },
    LocalServer {
        name: String,
        #[serde(default)]
        launch: RequestedLaunch,
    },
    Model {
        name: String,
    },
    /// A remote server, on the gateway; a local one is a `LocalServer`.
    McpServer {
        name: String,
    },
    Client {
        name: String,
    },
    NetworkProfile {
        name: String,
        #[serde(default)]
        document: streamscope_client_templates::network_profile::ProfileDocument,
    },
    Limit {
        metric: LimitMetric,
        amount: f64,
    },
    /// An account and a key for a program. The key is taken in the portal.
    AutomationKey {
        name: String,
        days: u16,
    },
    /// A kind a later gateway knows: listed, never sent.
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestStatus {
    Open,
    Approved,
    Declined,
    Withdrawn,
}

impl AccessRequestStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "pending",
            Self::Approved => "approved",
            Self::Declined => "declined",
            Self::Withdrawn => "withdrawn",
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct AccessRequest {
    pub id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub content: AccessRequestContent,
    pub status: AccessRequestStatus,
    #[serde(default)]
    pub answer: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// It is answered, and the developer was not shown the answer yet.
    #[serde(default)]
    pub unseen: bool,
    /// Its automation key waits in the portal.
    #[serde(default)]
    pub key_ready: bool,
}

#[derive(Debug, serde::Serialize)]
pub struct CreateAccessRequest {
    pub workspace_id: uuid::Uuid,
    pub content: AccessRequestContent,
    pub reason: String,
}

/// What the sandbox is offered: the groups (the tenant's destination lists,
/// by handle), the workspace network profile, the administrator's presets.
#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq)]
pub struct SandboxPolicy {
    pub groups: Vec<streamscope_client_templates::network_profile::Group>,
    pub workspace: streamscope_client_templates::network_profile::WorkspaceLists,
    pub presets: Vec<streamscope_client_templates::network_profile::Preset>,
    pub settings: SandboxSettings,
}

/// What a workspace's gateway asks of where a person's requests come from.
#[derive(Debug, Clone, Copy, Default, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    #[default]
    Off,
    /// A request from outside a sandboxed run passes and is marked.
    Observe,
    /// It is refused.
    Enforce,
}

/// `POST /portal/run-keys/actions/issue`.
#[derive(Debug, serde::Serialize)]
pub struct RunKeyRequest {
    pub workspace_id: uuid::Uuid,
    pub key_id: uuid::Uuid,
    pub run_id: uuid::Uuid,
    pub sandbox: &'static str,
    pub os: &'static str,
    pub refreshed: bool,
}

#[derive(Deserialize)]
pub struct RunKeyAnswer {
    pub key: String,
    pub expires_in: i64,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq)]
pub struct SandboxSettings {
    /// `ssai run --sandbox off` is refused.
    pub require_sandbox: bool,
    /// What the gateway asks of where a request comes from. A record made
    /// before it was asked reads `off`.
    #[serde(default)]
    pub requirement: Requirement,
    /// `ssai run --sandbox docker` is allowed.
    pub docker_tier: bool,
    /// The developer's own network profiles (`network.json`) are read.
    pub local_profiles: bool,
    /// The administrator is shown the ones a run uses. A gateway of an
    /// earlier release does not take them.
    #[serde(default)]
    pub own_profiles_shown: bool,
    /// The container sandbox's image for a project without a
    /// `.streamscopeai/sandbox.json`; none = such a project is refused.
    #[serde(default)]
    pub default_image: Option<streamscope_client_templates::sandbox_image::DefaultImage>,
}

impl Default for SandboxSettings {
    /// The server's default: the container sandbox is allowed.
    fn default() -> Self {
        Self { require_sandbox: false, requirement: Requirement::Off, docker_tier: true, local_profiles: true, own_profiles_shown: false, default_image: None }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BundleKey {
    pub id: uuid::Uuid,
    pub name: String,
    pub key_prefix: Option<String>,
    pub forward_auth: bool,
}

#[derive(Debug, Deserialize)]
pub struct MintedSecrets {
    pub api_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ClientBundle {
    pub client_id: String,
    pub label: String,
    pub template_index: usize,
    pub template: ClientProfileTemplate,
    pub placeholders: BTreeMap<String, Value>,
    pub rendered_body: String,
    pub rendered_instructions: Option<String>,
    /// Command that launches the tool (e.g. `claude`). `None` for GUI clients.
    pub launch_command: Option<String>,
    /// The selected MCP servers this client's config leaves out, and why.
    pub warnings: Vec<McpServerWarning>,
    /// The gateway's own address, where this client's was moved to the
    /// sandbox's ([`crate::gateway_address`]).
    #[serde(skip)]
    pub gateway_origin: Option<String>,
}

/// A selected MCP server a rendered config leaves out. The CLI prints the
/// server's own `message`, and reads the closed `reason` for the one it
/// answers itself (see [`LOCAL_SERVER_PROJECT_ONLY`]).
#[derive(Debug, Clone, Deserialize)]
pub struct McpServerWarning {
    pub reason: String,
    pub message: String,
}

/// The reason for a local MCP server a template writes only in a project's
/// own config file. The gateway renders the config outside a project, so it
/// says this for every such template; a project run writes the server and
/// does not repeat it.
pub const LOCAL_SERVER_PROJECT_ONLY: &str = "local_server_project_only";

/// The reason for an MCP server selected off on a template that holds a
/// server off only in a project's own settings. The gateway renders the config
/// outside a project, so it says this for every such template; a project run
/// writes the server off and does not repeat it.
pub const DISABLED_PROJECT_ONLY: &str = "disabled_project_only";

#[derive(Debug, serde::Serialize)]
pub struct BundleRequest {
    pub workspace_id: uuid::Uuid,
    pub clients: Vec<BundleSelection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<KeySpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_provider_id: Option<uuid::Uuid>,
    pub mcp_servers: Vec<McpSelection>,
    pub mcp_local_servers: Vec<McpLocalSelection>,
    /// This `ssai` has `run-key`.
    pub run_keys: bool,
}

#[derive(Debug, serde::Serialize)]
pub struct BundleSelection {
    pub client_id: String,
    pub template_index: usize,
}

#[derive(Debug, Default, serde::Serialize)]
pub struct KeySpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Backend derives the next free `<prefix>` / `<prefix>-N` name —
    /// CI mode mints under `ci`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reuse_key_id: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub forward_auth: bool,
    /// The caller holds the gateway key out-of-band
    /// (`STREAMSCOPE_GATEWAY_KEY`) — render with the sentinel, mint nothing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub external: bool,
}

impl KeySpec {
    /// Mint a fresh key. `name` wins over `name_prefix` (the backend derives
    /// the next free `<prefix>` / `<prefix>-N` when only the prefix is set).
    pub fn mint(
        name: Option<String>,
        name_prefix: Option<String>,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
        forward_auth: bool,
    ) -> Self {
        let name_prefix = if name.is_some() { None } else { name_prefix };
        Self {
            name,
            name_prefix,
            expires_at,
            forward_auth,
            ..Self::default()
        }
    }

    /// Reuse an existing key (its own mode wins server-side).
    pub fn reuse(key_id: uuid::Uuid, forward_auth: bool) -> Self {
        Self {
            reuse_key_id: Some(key_id),
            forward_auth,
            ..Self::default()
        }
    }

    /// A mint-nothing spec for a key supplied out-of-band; `forward_auth`
    /// states the key's mode (it decides the `/fwd/` URL shape).
    pub fn external(forward_auth: bool) -> Self {
        Self {
            forward_auth,
            external: true,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct McpSelection {
    pub virtual_server_id: uuid::Uuid,
    /// `false`: written OFF — listed, turned on in the client itself.
    pub enabled: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct McpLocalSelection {
    pub local_server_id: uuid::Uuid,
    /// `false`: written OFF — listed, turned on in the client itself.
    pub enabled: bool,
}

/// A refusal the gateway answered with its error envelope.
#[derive(Debug)]
pub struct GatewayError {
    /// The envelope's `code`, the one thing to branch on.
    pub code: Option<String>,
    detail: String,
}

impl std::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "gateway error: {}", self.detail)
    }
}

impl std::error::Error for GatewayError {}

/// The code a gateway refusal carried, anywhere in `e`'s chain.
pub fn error_code(e: &anyhow::Error) -> Option<&str> {
    e.chain().find_map(|c| c.downcast_ref::<GatewayError>()).and_then(|g| g.code.as_deref())
}

/// The refusal of a CLI older than the gateway's CLI API serves (400), in
/// the portal envelope's `code` (only the portal routes refuse).
const UPGRADE_REQUIRED: &str = "cli_upgrade_required";

/// The refusal for a client the administrator has disabled.
pub const CLIENT_DISABLED: &str = "client_disabled";

/// The portal path of a client read — the list, or one client — naming the
/// workspace it is for: the gateway refuses a read that names none.
fn clients_path(client_id: Option<&str>, workspace_id: uuid::Uuid) -> String {
    match client_id {
        Some(id) => format!("/quickstart/clients/{id}?workspace_id={workspace_id}"),
        None => format!("/quickstart/clients?workspace_id={workspace_id}"),
    }
}


#[derive(Debug, Deserialize)]
struct ApiErrorEnvelope {
    error: ApiErrorBody,
}

#[derive(Debug, Deserialize)]
struct ApiErrorBody {
    message: String,
    #[serde(default)]
    code: Option<String>,
}

pub struct ApiClient {
    http: reqwest::Client,
    pub origin: String,
    /// The address the user gave for this gateway ([`http_client`]).
    pub portal: String,
    /// Portal bearer: a provision-scoped access token or an `ak-` key.
    pub bearer: String,
}

impl ApiClient {
    pub fn new(origin: &str, portal: &str, bearer: &str) -> Result<Self> {
        Ok(Self {
            http: http_client(origin, portal)?,
            origin: origin.trim_end_matches('/').to_string(),
            portal: portal.trim_end_matches('/').to_string(),
            bearer: bearer.to_string(),
        })
    }

    fn portal_url(&self, path: &str) -> String {
        format!("{}/api/v1/portal{}", self.origin, path)
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T> {
        let resp = self
            .http
            .get(url)
            .bearer_auth(&self.bearer)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        decode_response(resp, &self.portal).await
    }

    pub async fn me(&self) -> Result<PortalMe> {
        self.get_json(&self.portal_url("/auth/me")).await
    }

    /// `me` with `downstream_providers` scoped to one workspace's grants — used
    /// after the workspace pick so the provider prompt lists only that
    /// workspace's providers.
    pub async fn me_for_workspace(&self, workspace_id: uuid::Uuid) -> Result<PortalMe> {
        self.get_json(&self.portal_url(&format!("/auth/me?workspace_id={workspace_id}")))
            .await
    }

    /// The clients `workspace_id` is offered — each workspace has its own set.
    pub async fn quickstart_clients(&self, workspace_id: uuid::Uuid) -> Result<QuickstartClients> {
        self.get_json(&self.portal_url(&clients_path(None, workspace_id))).await
    }

    /// One client's templates, as `workspace_id` is offered it.
    pub async fn client_profile(&self, id: &str, workspace_id: uuid::Uuid) -> Result<ClientProfileWire> {
        self.get_json(&self.portal_url(&clients_path(Some(id), workspace_id))).await
    }

    /// The template `id` starts on when it is set up with `provider_id`.
    pub async fn default_template(
        &self,
        id: &str,
        workspace_id: uuid::Uuid,
        provider_id: uuid::Uuid,
    ) -> Result<Option<DefaultTemplate>> {
        let path = format!("{}&provider_id={provider_id}", clients_path(Some(id), workspace_id));
        Ok(self.get_json::<ClientProfileWire>(&self.portal_url(&path)).await?.default_template)
    }

    /// Every item of a paged list, walking `offset` until `has_more` is false.
    /// `url` carries its own query string (or none).
    async fn get_all_pages<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<Vec<T>> {
        let sep = if url.contains('?') { '&' } else { '?' };
        let mut items = Vec::new();
        for _ in 0..MAX_PAGES {
            let page: Page<T> = self
                .get_json(&format!("{url}{sep}limit={PAGE_LIMIT}&offset={}", items.len()))
                .await?;
            let got = page.items.len();
            items.extend(page.items);
            if !page.has_more || got == 0 {
                return Ok(items);
            }
        }
        bail!("{url}: the gateway kept answering more pages after {MAX_PAGES}")
    }

    pub async fn quickstart_keys(&self, workspace_id: uuid::Uuid) -> Result<Vec<QuickstartKey>> {
        self.get_all_pages(&self.portal_url(&format!(
            "/quickstart/keys?workspace_id={workspace_id}"
        )))
        .await
    }

    /// The MCP virtual servers `workspace_id` grants — the ones a config
    /// provisioned for it can use.
    pub async fn mcp_virtual_servers(&self, workspace_id: uuid::Uuid) -> Result<Vec<McpVirtualServer>> {
        self.get_all_pages(&self.portal_url(&format!("/mcp/virtual-servers?workspace_id={workspace_id}")))
            .await
    }

    /// The local MCP servers `workspace_id` is handed.
    pub async fn mcp_local_servers(&self, workspace_id: uuid::Uuid) -> Result<Vec<McpLocalServer>> {
        self.get_all_pages(&self.portal_url(&format!("/local-mcp-servers?workspace_id={workspace_id}")))
            .await
    }

    /// What `workspace_id` is offered now.
    pub async fn client_access(&self, workspace_id: uuid::Uuid) -> Result<ClientAccess> {
        self.get_json(&self.portal_url(&format!("/client-access?workspace_id={workspace_id}"))).await
    }

    pub async fn access(&self, workspace_id: uuid::Uuid) -> Result<PortalAccess> {
        self.get_json(&self.portal_url(&format!("/access?workspace_id={workspace_id}"))).await
    }

    /// Say which network profile of the developer's own a run uses, and what it
    /// opens: `destinations`, and how many `more`.
    pub async fn report_network_profile(&self, workspace_id: uuid::Uuid, name: &str, destinations: &[String], more: usize) -> Result<()> {
        let url = self.portal_url("/access/actions/report-network-profile");
        let body = serde_json::json!({ "workspace_id": workspace_id, "name": name, "destinations": destinations, "more": more });
        let resp = self.http.post(&url).bearer_auth(&self.bearer).json(&body).send().await.with_context(|| format!("POST {url}"))?;
        decode_response::<serde_json::Value>(resp, &self.portal).await.map(|_| ())
    }

    /// The files of a skill `workspace` approves, as a ZIP.
    pub async fn approved_skill(&self, workspace: uuid::Uuid, hash: &str) -> Result<Vec<u8>> {
        use base64::Engine as _;
        #[derive(Deserialize)]
        struct Files {
            archive: String,
        }
        let mut url = reqwest::Url::parse(&self.portal_url("/skills/approved-files")).context("the gateway's address")?;
        url.query_pairs_mut().append_pair("workspace_id", &workspace.to_string()).append_pair("hash", hash);
        let files: Files = self.get_json(url.as_str()).await?;
        base64::engine::general_purpose::STANDARD.decode(files.archive).context("the skill's files do not read")
    }

    /// The caller's own requests, the latest first.
    pub async fn access_requests(&self) -> Result<Vec<AccessRequest>> {
        self.get_all_pages(&self.portal_url("/access-requests")).await
    }

    pub async fn create_access_request(&self, req: &CreateAccessRequest) -> Result<AccessRequest> {
        let url = self.portal_url("/access-requests");
        let resp = self.http.post(&url).bearer_auth(&self.bearer).json(req).send().await.with_context(|| format!("POST {url}"))?;
        decode_response(resp, &self.portal).await
    }

    /// Ask for a skill: its folder travels as a ZIP.
    pub async fn request_skill(&self, workspace: uuid::Uuid, reason: &str, zip: Vec<u8>) -> Result<AccessRequest> {
        let mut url = reqwest::Url::parse(&self.portal_url("/access-requests/actions/request-skill")).context("the gateway's address")?;
        url.query_pairs_mut().append_pair("workspace_id", &workspace.to_string()).append_pair("reason", reason);
        let resp = self
            .http
            .post(url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/zip")
            .bearer_auth(&self.bearer)
            .body(zip)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        decode_response(resp, &self.portal).await
    }

    pub async fn withdraw_access_request(&self, id: uuid::Uuid) -> Result<()> {
        let url = self.portal_url(&format!("/access-requests/{id}/actions/withdraw"));
        let resp = self.http.post(&url).bearer_auth(&self.bearer).send().await.with_context(|| format!("POST {url}"))?;
        decode_response::<serde_json::Value>(resp, &self.portal).await.map(|_| ())
    }

    /// Say which answers the developer was shown.
    pub async fn mark_answers_seen(&self, ids: &[uuid::Uuid]) -> Result<()> {
        let url = self.portal_url("/access-requests/actions/mark-seen");
        let body = serde_json::json!({ "ids": ids });
        let resp = self.http.post(&url).bearer_auth(&self.bearer).json(&body).send().await.with_context(|| format!("POST {url}"))?;
        decode_response::<serde_json::Value>(resp, &self.portal).await.map(|_| ())
    }

    /// A short-lived key for one run.
    pub async fn run_key(&self, req: &RunKeyRequest) -> Result<RunKeyAnswer> {
        let url = self.portal_url("/run-keys/actions/issue");
        let resp = self.http.post(&url).bearer_auth(&self.bearer).json(req).send().await.with_context(|| format!("POST {url}"))?;
        decode_response(resp, &self.portal).await
    }

    pub async fn provision_bundle(&self, req: &BundleRequest) -> Result<BundleResponse> {
        let url = self.portal_url("/provision/actions/bundle");
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.bearer)
            .json(req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        decode_response(resp, &self.portal).await
    }
}

/// The client for one gateway: `origin` is the address of the call, `portal`
/// the address the user gave for that gateway (the same one where it has a
/// single address). One client per gateway and process — reqwest::Client is an
/// Arc internally, so every call to a gateway shares its connection pool and
/// TLS session cache.
///
/// Trust is the OS store PLUS the roots the installer captured from this
/// gateway ([`captured_roots`]): declining the installer's offer to add a root
/// to the OS store must not leave the CLI unable to reach that gateway. The
/// platform verifier reads only the OS store — on Linux `SSL_CERT_FILE`
/// replaces it, on macOS only the keychain counts — so the roots are merged
/// here. **Another gateway's root is never among them**: whoever holds the key
/// of one private gateway's authority could else stand in for every other
/// gateway, and for the build `ssai update` installs from it.
/// An unusable file is warned about and skipped, never fatal: a gateway whose
/// certificate the OS trusts must stay reachable past a stale capture.
pub fn http_client(origin: &str, portal: &str) -> Result<reqwest::Client> {
    static CLIENTS: std::sync::Mutex<std::collections::BTreeMap<Vec<String>, reqwest::Client>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    let names = gateway_root_names(origin, portal, &crate::state::HostsFile::load().unwrap_or_default());
    let mut clients = CLIENTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(client) = clients.get(&names) {
        return Ok(client.clone());
    }
    let client = client_trusting(captured_roots(&names), || {
        reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(30))
            .user_agent(user_agent(&hostname()))
    })?;
    clients.insert(names, client.clone());
    Ok(client)
}

/// A client of `builder`'s making for the gateway at `origin`, trusting what
/// [`http_client`] does and the certificates of `files`.
pub fn client_for(
    origin: &str,
    portal: &str,
    files: &[std::path::PathBuf],
    builder: impl Fn() -> reqwest::ClientBuilder,
) -> Result<reqwest::Client> {
    let names = gateway_root_names(origin, portal, &crate::state::HostsFile::load().unwrap_or_default());
    client_trusting(captured_roots(&names).into_iter().chain(files.iter().cloned()).collect(), builder)
}

/// [`root_names`] of the gateway, with the API address `hosts` records for it
/// where the portal's is all the caller knows (a sign-in, `--host`). Never the
/// other way: a gateway names its own API address, so one that named another
/// gateway's would have its root trusted there.
fn gateway_root_names(origin: &str, portal: &str, hosts: &crate::state::HostsFile) -> Vec<String> {
    let names = root_names(origin, portal);
    if names.len() == 1 {
        for entry in hosts.hosts.values().filter(|e| root_names(&e.origin, &e.origin) == names) {
            let more = root_names(&entry.api_origin, portal);
            if more.len() > 1 {
                return more;
            }
        }
    }
    names
}

/// The names the installer keeps this gateway's roots under: `host` or
/// `host_port`, lowercase, of the address it was fetched from — the portal's
/// or the API's, so both are read.
fn root_names(origin: &str, portal: &str) -> Vec<String> {
    let name = |origin: &str| {
        let origin = crate::commands::update::origin_key(origin.trim_end_matches('/'));
        let host = origin.split_once("://").map_or(origin.as_str(), |(_, host)| host).to_lowercase();
        host.replace(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-')), "_")
    };
    let mut names = vec![name(portal), name(origin)];
    names.sort();
    names.dedup();
    names
}

/// The files of `gateway-ca.d/` named by `names`, those that exist.
fn captured_roots(names: &[String]) -> Vec<std::path::PathBuf> {
    let Ok(dir) = crate::state::gateway_ca_dir() else { return Vec::new() };
    names.iter().map(|n| dir.join(format!("{n}.pem"))).filter(|p| p.is_file()).collect()
}

/// A client of `builder`'s making that trusts the OS store and the
/// certificates of `files`.
fn client_trusting(files: Vec<std::path::PathBuf>, builder: impl Fn() -> reqwest::ClientBuilder) -> Result<reqwest::Client> {
    // reqwest's Display stops at "builder error": the cause is in the chain.
    let chain = |e: reqwest::Error| format!("{:#}", anyhow::Error::from(e));
    let mut roots = Vec::new();
    for path in files {
        // Each file is tried alone: one the TLS stack refuses is named and left out.
        let certs = std::fs::read(&path)
            .map_err(|e| format!("{:#}", anyhow::Error::from(e)))
            .and_then(|pem| reqwest::Certificate::from_pem_bundle(&pem).map_err(chain))
            .and_then(|certs| if certs.is_empty() { Err("no certificate in it".to_string()) } else { Ok(certs) })
            .and_then(|certs| builder().tls_certs_merge(certs.clone()).build().map(|_| certs).map_err(chain));
        match certs {
            Ok(certs) => roots.extend(certs),
            Err(why) => crate::ui::warn("", format_args!("ignoring the gateway CA {} ({why}) — remove it, or re-run its \
                 gateway's installer if that certificate is not otherwise trusted", path.display())),
        }
    }
    let client = if roots.is_empty() { builder().build() } else { builder().tls_certs_merge(roots).build() };
    client.map_err(|e| anyhow!("failed to build HTTP client: {}", chain(e)))
}

/// `ssai/<version> (<os>; <host>)` on every call: the gateway records it on
/// this machine's CLI sign-in, so the portal can name the host whose CLI is
/// older than the one it serves. The server accepts only this shape, so the
/// host is cut to what it records ([`short_host`]).
fn user_agent(raw_host: &str) -> String {
    format!("ssai/{} ({}; {})", crate::VERSION, std::env::consts::OS, short_host(raw_host))
}

/// A host name as the gateway records it: its first label (`laptop` of
/// `laptop.corp.example`), only ASCII letters, digits, `-` and `_`, at most
/// 63 characters; `unknown` when nothing is left.
fn short_host(raw: &str) -> String {
    let label = raw.trim().split('.').next().unwrap_or_default();
    let kept: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(63)
        .collect();
    if kept.is_empty() { "unknown".to_string() } else { kept }
}

/// This machine's name, as the OS reports it.
#[cfg(unix)]
pub(crate) fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for writes of its whole length, and
    // `gethostname` writes at most that many bytes into it.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return String::new();
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// This machine's name, as Windows sets it for every process.
#[cfg(windows)]
pub(crate) fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// The TLS error inside one link of an error chain. The connector hands it up
/// wrapped — in an `io::Error`, and that in a boxed error — and each wrapper's
/// `source()` skips the error it wraps, so each one is opened here.
fn tls_error<'a>(e: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    if let Some(tls) = e.downcast_ref::<rustls::Error>() {
        return Some(tls);
    }
    if let Some(io) = e.downcast_ref::<std::io::Error>() {
        return io.get_ref().and_then(|inner| tls_error(inner));
    }
    None
}

/// The plain first line `main` prints for a failure whose cause the CLI
/// knows, saying what to do; the error's own chain follows it as the
/// details. `None` for any other failure, whose own message is the line.
/// Each class is decided on a typed error in the chain, never on its text.
pub fn guidance(e: &anyhow::Error) -> Option<String> {
    untrusted_certificate_hint(e).or_else(|| unreachable_hint(e)).or_else(|| match error_code(e) {
        Some(TENANT_NOT_FOUND | TENANT_INACTIVE) => Some(
            "this gateway does not know this organization, or it is no longer active — check the portal \
             address (copy it from your portal's Quickstart page: https://<host>/portal/t/<organization>), or ask \
             your administrator"
                .to_string(),
        ),
        _ => None,
    })
}

/// The gateway's refusal of an organization it does not hold.
const TENANT_NOT_FOUND: &str = "tenant_not_found";
/// The gateway's refusal of an organization that is no longer active.
const TENANT_INACTIVE: &str = "tenant_inactive";

/// When `e` is a request that never connected to its server (the name does
/// not resolve, the connection is refused or timed out), which server and
/// what to check. A server that answered, however badly or slowly, is not one.
fn unreachable_hint(e: &anyhow::Error) -> Option<String> {
    // A refused certificate is a server that answered: its handshake failed,
    // and the details say why. reqwest reports it as a connect error too.
    if e.chain().any(|c| tls_error(c).is_some()) {
        return None;
    }
    // A connect error only (a connect timeout is one): a timeout after the
    // connection was made is a server that answered, slowly.
    let req = e.chain().find_map(|c| c.downcast_ref::<reqwest::Error>()).filter(|r| r.is_connect())?;
    let origin = req.url().map(|u| u.origin().ascii_serialization()).unwrap_or_else(|| "the gateway".to_string());
    Some(format!(
        "no answer from {origin} — check the address, and that this computer can reach it (network, VPN or proxy)"
    ))
}

/// When `e` is a refused TLS certificate, what to do about it: the gateway
/// whose certificate it was, and how its root comes to be trusted here.
fn untrusted_certificate_hint(e: &anyhow::Error) -> Option<String> {
    // An unknown issuer only: an expired or misnamed certificate is not one
    // a captured root would make trusted.
    let unknown_issuer = e.chain().any(|c| {
        matches!(tls_error(c), Some(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)))
    });
    if !unknown_issuer {
        return None;
    }
    let url = e.chain().find_map(|c| c.downcast_ref::<reqwest::Error>().and_then(reqwest::Error::url))?;
    let origin = url.origin().ascii_serialization();
    let roots = crate::state::gateway_ca_dir().map(|p| p.display().to_string()).unwrap_or_else(|_| "gateway-ca.d".into());
    let installer = installer_url(&origin);
    Some(format!(
        "{origin} presented a certificate this machine does not trust. Install the CLI from that gateway \
         again ({installer}): its installer captures the gateway's root CA into {roots}, \
         beside any other gateway's — check the fingerprint it prints against the one the gateway's operator \
         publishes before you accept it"
    ))
}

/// The gateway's installer for this platform: the PowerShell one on Windows.
pub fn installer_url(origin: &str) -> String {
    if cfg!(windows) { format!("{origin}/api/v1/cli/install.ps1") } else { format!("{origin}/api/v1/cli/install.sh") }
}

/// Fetch the CLI OAuth metadata for `(origin, slug)`.
pub async fn fetch_metadata(origin: &str, slug: &str) -> Result<ServerMetadata> {
    let url = format!(
        "{}/api/v1/cli/oauth/{}/.well-known/oauth-authorization-server",
        origin.trim_end_matches('/'),
        slug
    );
    let resp = http_client(origin, origin)?
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} — is this the right portal URL?"))?;
    let metadata: ServerMetadata = decode_response(resp, origin).await?;

    // Everything the CLI does after this point is aimed at an address this
    // document chose, so the document is checked here rather than at each use —
    // a later caller cannot remember a rule it never sees. The RFC 9207 `iss`
    // check does not help: it compares against this same document's `issuer`,
    // so a substituted one agrees with itself.
    for (endpoint, what) in [
        (metadata.api_origin.as_str(), "its API"),
        (metadata.token_endpoint.as_str(), "its token endpoint"),
        (
            metadata.device_authorization_endpoint.as_str(),
            "its device-authorization endpoint",
        ),
        (
            metadata.authorization_endpoint.as_str(),
            "its consent page",
        ),
    ] {
        crate::oauth::check_discovered_origin(endpoint, what)?;
    }
    Ok(metadata)
}

/// Exchange an authorization code (+ PKCE verifier) for a token pair at the
/// discovery-declared token endpoint.
pub async fn exchange_code(
    portal: &str,
    token_endpoint: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<TokenResponse> {
    let resp = http_client(token_endpoint, portal)?
        .post(token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", CLI_CLIENT_ID),
            ("code_verifier", code_verifier),
        ])
        .send()
        .await
        .with_context(|| format!("POST {token_endpoint}"))?;
    decode_oauth_response(resp).await
}

/// RFC 8628 §3.4 device-grant `grant_type` value.
const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

#[derive(Debug, Deserialize)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: i64,
    pub interval: i64,
}

/// Start an RFC 8628 device-authorization flow at the metadata-declared
/// endpoint (it rides the API origin — the UI origin's passthrough is
/// GET-only, so POSTing the device start anywhere else fails on split-vhost
/// deploys). Returns the user code to display and the device code to poll
/// with.
pub async fn device_authorization(
    portal: &str,
    device_authorization_endpoint: &str,
    device_name: &str,
) -> Result<DeviceAuthorizationResponse> {
    let resp = http_client(device_authorization_endpoint, portal)?
        .post(device_authorization_endpoint)
        .form(&[
            ("client_id", CLI_CLIENT_ID),
            ("scope", "provision"),
            ("device_name", device_name),
        ])
        .send()
        .await
        .with_context(|| format!("POST {device_authorization_endpoint}"))?;
    decode_oauth_response(resp).await
}

/// One device-grant poll outcome. `Pending`/`SlowDown`/`Retry` mean "keep
/// polling"; only a definitive grant decision (denied, expired, unknown
/// code) surfaces as `Err`.
pub enum DevicePoll {
    Token(TokenResponse),
    Pending,
    SlowDown,
    /// Transient hiccup — transport failure or a 5xx/garbled response. The
    /// device code is still valid server-side, so the caller keeps polling
    /// until its own deadline rather than orphaning an approved login.
    Retry(String),
}

/// Poll the token endpoint with a device code (RFC 8628 §3.4-3.5).
pub async fn poll_device_token(portal: &str, token_endpoint: &str, device_code: &str) -> Result<DevicePoll> {
    let resp = match http_client(token_endpoint, portal)?
        .post(token_endpoint)
        .form(&[
            ("grant_type", DEVICE_CODE_GRANT_TYPE),
            ("device_code", device_code),
            ("client_id", CLI_CLIENT_ID),
        ])
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(e) => return Ok(DevicePoll::Retry(format!("POST {token_endpoint}: {e}"))),
    };
    let status = resp.status();
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return Ok(DevicePoll::Retry(format!("read response: {e}"))),
    };
    if status.is_success() {
        let pair = serde_json::from_slice(&bytes).context("unexpected response shape from gateway")?;
        return Ok(DevicePoll::Token(pair));
    }
    // RFC 8628 §3.5 names these states in the `error` field itself. They are
    // what separates "the user hasn't clicked approve yet" from a real failure,
    // so reading the wrong field abandons a login mid-approval.
    let envelope = serde_json::from_slice::<OauthErrorEnvelope>(&bytes).ok();
    match envelope.as_ref().map(|e| e.error.as_str()) {
        Some("authorization_pending") => Ok(DevicePoll::Pending),
        Some("slow_down") => Ok(DevicePoll::SlowDown),
        Some("access_denied") => bail!("the login was denied on the approval page"),
        Some("expired_token") => {
            bail!("the device code expired before the login was approved — run `ssai login` again")
        }
        _ if status.is_client_error() => {
            let detail = envelope
                .map(|e| e.error_description.unwrap_or(e.error))
                .unwrap_or_else(|| format!("HTTP {status}"));
            bail!("gateway error: {detail}")
        }
        // 5xx, or a body that isn't the gateway's error envelope (a fronting
        // proxy's HTML 502, a rolling restart) — transient, keep polling.
        _ => Ok(DevicePoll::Retry(format!("HTTP {status}"))),
    }
}

/// Rotate a refresh token into a fresh access + refresh pair.
pub async fn refresh(origin: &str, portal: &str, slug: &str, refresh_token: &str) -> Result<TokenResponse> {
    let url = format!(
        "{}/api/v1/cli/oauth/{}/token",
        origin.trim_end_matches('/'),
        slug
    );
    let resp = http_client(origin, portal)?
        .post(&url)
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", CLI_CLIENT_ID),
        ])
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    decode_oauth_response(resp).await
}

/// RFC 7009 revocation — kills the refresh token and its paired access
/// token server-side.
pub async fn revoke(origin: &str, portal: &str, slug: &str, refresh_token: &str) -> Result<()> {
    let url = format!(
        "{}/api/v1/cli/oauth/{}/revoke",
        origin.trim_end_matches('/'),
        slug
    );
    let resp = http_client(origin, portal)?
        .post(&url)
        .form(&[("token", refresh_token)])
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let _: serde_json::Value = decode_oauth_response(resp).await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct CliVersionResponse {
    pub version: String,
    pub targets: Vec<CliTargetInfo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CliTargetInfo {
    pub target: String,
    pub sha256: String,
}

/// Shipped CLI version + sha256 manifest from the gateway's public
/// distribution surface — backs `ssai update` and the new-version notice
/// in `provision` and `sync`.
pub async fn cli_version(origin: &str, portal: &str) -> Result<CliVersionResponse> {
    let url = format!("{}/api/v1/cli/version", origin.trim_end_matches('/'));
    let resp = http_client(origin, portal)?
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    decode_response(resp, portal).await
}

/// Download the CLI binary for `target` from the gateway.
pub async fn cli_download(origin: &str, portal: &str, target: &str) -> Result<bytes::Bytes> {
    let url = format!(
        "{}/api/v1/cli/download/{target}",
        origin.trim_end_matches('/')
    );
    let resp = http_client(origin, portal)?
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    let bytes = resp.bytes().await.context("failed to read download body")?;
    if !status.is_success() {
        bail!("gateway error downloading the CLI: HTTP {status}");
    }
    Ok(bytes)
}

/// Decode a response from an RFC 6749 endpoint, whose errors are
/// `{"error": "invalid_grant", "error_description": "…"}`.
///
/// Deliberately separate from [`decode_response`]: the portal API answers with
/// a different envelope, and one function tolerating both shapes would be a
/// compatibility layer that hides which surface actually replied.
async fn decode_oauth_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T> {
    let status = resp.status();
    let bytes = resp.bytes().await.context("failed to read response body")?;
    if status.is_success() {
        return serde_json::from_slice(&bytes).context("unexpected response shape from gateway");
    }
    let envelope = serde_json::from_slice::<OauthErrorEnvelope>(&bytes).ok();
    let code = envelope.as_ref().map(|e| e.error.clone());
    let detail = envelope
        .map(|e| match e.error_description {
            Some(d) => format!("{d} ({})", e.error),
            None => e.error,
        })
        .unwrap_or_else(|| format!("HTTP {status}"));
    if status == reqwest::StatusCode::UNAUTHORIZED {
        bail!(AuthRequired(format!(
            "gateway rejected the session ({detail}) — run: ssai login <portal-url>"
        )));
    }
    Err(GatewayError { code, detail }.into())
}

#[derive(Debug, Deserialize)]
struct OauthErrorEnvelope {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

/// `portal`: the address the user gave for the gateway that answered.
async fn decode_response<T: serde::de::DeserializeOwned>(resp: reqwest::Response, portal: &str) -> Result<T> {
    let status = resp.status();
    let origin = resp.url().origin().ascii_serialization();
    let bytes = resp.bytes().await.context("failed to read response body")?;
    if status.is_success() {
        return serde_json::from_slice(&bytes).context("unexpected response shape from gateway");
    }
    let envelope = serde_json::from_slice::<ApiErrorEnvelope>(&bytes).ok();
    let code = envelope.as_ref().and_then(|e| e.error.code.clone());
    if code.as_deref() == Some(UPGRADE_REQUIRED)
        && let Some(e) = envelope
    {
        bail!(UpgradeRequired { origin, portal: portal.to_string(), message: e.error.message });
    }
    let detail = envelope
        .map(|e| match e.error.code {
            Some(code) => format!("{} ({code})", e.error.message),
            None => e.error.message,
        })
        .unwrap_or_else(|| format!("HTTP {status}"));
    if status == reqwest::StatusCode::UNAUTHORIZED {
        bail!(AuthRequired(format!(
            "gateway rejected the session ({detail}) — run: ssai login <portal-url>"
        )));
    }
    Err(GatewayError { code, detail }.into())
}

#[cfg(test)]
mod refusal_tests {
    use super::*;

    fn answer(status: u16, body: &str) -> reqwest::Response {
        use reqwest::ResponseBuilderExt;
        let url = reqwest::Url::parse("https://gw.example.com:8443/api/v1/portal/auth/me").unwrap();
        http::Response::builder().status(status).url(url).body(body.to_string()).unwrap().into()
    }

    fn refused(e: &anyhow::Error) -> Option<(&str, &str)> {
        e.chain().find_map(|c| c.downcast_ref::<UpgradeRequired>()).map(|u| (u.origin.as_str(), u.message.as_str()))
    }

    #[tokio::test]
    async fn a_floor_refusal_in_the_portal_envelope_names_its_gateway() {
        let body = r#"{"error":{"message":"too old - ssai update","type":"upgrade_required","code":"cli_upgrade_required"}}"#;
        let e = decode_response::<serde_json::Value>(answer(400, body), "https://portal.example.com").await.unwrap_err();
        assert_eq!(refused(&e), Some(("https://gw.example.com:8443", "too old - ssai update")));
        // Positive control: another code stays a plain gateway error.
        let body = r#"{"error":{"message":"no","type":"auth_error","code":"permission_denied"}}"#;
        let e = decode_response::<serde_json::Value>(answer(403, body), "https://portal.example.com").await.unwrap_err();
        assert!(refused(&e).is_none());
        assert_eq!(error_code(&e), Some("permission_denied"));
    }

    #[tokio::test]
    async fn an_oauth_refusal_keeps_its_code_and_an_unknown_organization_is_explained() {
        let body = r#"{"error":"tenant_not_found","error_description":"tenant not found"}"#;
        let e = decode_oauth_response::<serde_json::Value>(answer(404, body)).await.unwrap_err();
        assert_eq!(error_code(&e), Some("tenant_not_found"));
        assert_eq!(format!("{e:#}"), "gateway error: tenant not found (tenant_not_found)", "the details are as before");
        assert!(guidance(&e).is_some_and(|g| g.contains("does not know this organization") && g.contains("administrator")), "{e:#}");
        let body = r#"{"error":"tenant_inactive","error_description":"tenant inactive"}"#;
        let e = decode_oauth_response::<serde_json::Value>(answer(404, body)).await.unwrap_err();
        assert!(guidance(&e).is_some_and(|g| g.contains("no longer active")), "{e:#}");
        // Positive control: another OAuth code is typed too, with no guidance.
        let body = r#"{"error":"invalid_grant"}"#;
        let e = decode_oauth_response::<serde_json::Value>(answer(400, body)).await.unwrap_err();
        assert_eq!(error_code(&e), Some("invalid_grant"));
        assert_eq!(guidance(&e), None);
        // A body that is not the envelope carries no code.
        let e = decode_oauth_response::<serde_json::Value>(answer(502, "<html>")).await.unwrap_err();
        assert_eq!(error_code(&e), None);
        assert_eq!(format!("{e:#}"), "gateway error: HTTP 502 Bad Gateway");
    }

    #[tokio::test]
    async fn a_server_that_gives_no_answer_is_named_with_what_to_check() {
        // A port nothing listens on: bound, then released.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let sent = reqwest::Client::new().get(format!("http://127.0.0.1:{port}/x")).send().await;
        let e = anyhow::Error::new(sent.unwrap_err()).context("GET the metadata");
        let g = guidance(&e).expect("a refused connection is explained");
        assert!(g.starts_with(&format!("no answer from http://127.0.0.1:{port} — check the address")), "{g}");
        // A server that answered is not unreachable, nor is an error with no request in it.
        let e = decode_response::<serde_json::Value>(answer(500, "oops"), "https://portal.example.com").await.unwrap_err();
        assert_eq!(guidance(&e), None, "{e:#}");
        assert_eq!(guidance(&anyhow::anyhow!("something else")), None);
        // A server that accepts the connection and then says nothing: the
        // request times out after connecting — slow, not unreachable.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = silent.accept().await {
                held.push(s);
            }
        });
        let client = reqwest::Client::builder().timeout(std::time::Duration::from_millis(300)).build().unwrap();
        let e = anyhow::Error::new(client.get(format!("http://127.0.0.1:{port}/x")).send().await.unwrap_err());
        assert!(e.chain().any(|c| c.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_timeout)), "{e:#}");
        assert_eq!(guidance(&e), None, "{e:#}");
    }

    #[tokio::test]
    async fn a_refused_certificate_other_than_an_unknown_issuer_is_never_no_answer() {
        // A server that speaks plain TCP, not TLS: the handshake fails after
        // the connection was made — reqwest calls it a connect error.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            // Each socket is kept open after the write: closed at once, the
            // connection may be reset (Windows) before the client reads the
            // bytes its handshake refuses.
            let mut held = Vec::new();
            while let Ok((mut s, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\nnot tls").await;
                held.push(s);
            }
        });
        let sent = http_client(&format!("https://127.0.0.1:{port}"), "https://127.0.0.1").unwrap().get(format!("https://127.0.0.1:{port}/x")).send().await;
        let e = anyhow::Error::new(sent.unwrap_err());
        assert!(e.chain().any(|c| c.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_connect)), "{e:#}");
        assert!(e.chain().any(|c| tls_error(c).is_some()), "the positive control: a TLS error is in the chain: {e:#}");
        assert_eq!(guidance(&e), None, "{e:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::{gateway_root_names, root_names, short_host, user_agent};

    /// The names `install.sh` gives the file (`CA_NAME`), for the two
    /// addresses of one gateway and never for another's.
    #[test]
    fn a_gateways_roots_are_the_files_of_its_own_two_addresses() {
        assert_eq!(root_names("https://gw.example.com", "https://gw.example.com"), ["gw.example.com"]);
        assert_eq!(
            root_names("https://api.example.com:8443/", "https://Portal.example.com"),
            ["api.example.com_8443", "portal.example.com"]
        );
        // An endpoint is named by its origin, and a default port is not written.
        assert_eq!(root_names("https://gw.example.com:443/api/v1/cli/oauth/acme/token", "https://gw.example.com"), ["gw.example.com"]);
        assert_eq!(root_names("https://[::1]:9443", "https://[::1]:9443"), ["___1__9443"]);
        // Signed in once, the portal's address alone names both; the API's
        // never brings in the root of a portal that claims it.
        let hosts: crate::state::HostsFile = serde_json::from_value(serde_json::json!({ "hosts": { "https://portal.example.com#acme": {
            "origin": "https://portal.example.com", "api_origin": "https://api.example.com", "tenant_slug": "acme",
            "access_token": "", "refresh_token": "", "access_expires_at": "2026-01-01T00:00:00Z",
            "user_email": null, "device_name": null } } }))
        .unwrap();
        let known = |at: &str| gateway_root_names(at, at, &hosts);
        assert_eq!(known("https://portal.example.com"), ["api.example.com", "portal.example.com"]);
        assert_eq!(known("https://api.example.com"), ["api.example.com"]);
        assert_eq!(known("https://other.example.com"), ["other.example.com"]);
        // Another port of the same host is another gateway.
        assert_ne!(root_names("https://gw:1", "https://gw:1"), root_names("https://gw:2", "https://gw:2"));
    }

    #[test]
    fn the_host_is_its_first_label_in_the_characters_the_gateway_records() {
        assert_eq!(short_host("laptop.corp.example"), "laptop");
        assert_eq!(short_host("  build_01 \n"), "build_01");
        assert_eq!(short_host("Dev-MacBook-Pro.local"), "Dev-MacBook-Pro");
        assert_eq!(short_host("my box"), "mybox");
        assert_eq!(short_host("bôx"), "bx");
        assert_eq!(short_host(&"h".repeat(64)), "h".repeat(63));
        assert_eq!(short_host(&"h".repeat(63)), "h".repeat(63));
        assert_eq!(short_host(""), "unknown");
        assert_eq!(short_host(".corp"), "unknown");
    }

    #[test]
    fn the_user_agent_names_the_version_the_os_and_the_host() {
        assert_eq!(
            user_agent("laptop.corp"),
            format!("ssai/{} ({}; laptop)", crate::VERSION, std::env::consts::OS)
        );
    }
}
