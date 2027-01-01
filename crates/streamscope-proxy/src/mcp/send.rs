//! A call to an upstream with the credentials the gateway holds for it, sent once more
//! when the upstream refuses one that a secret store has replaced since.

use std::sync::{Arc, Mutex, PoisonError};

use axum::http::HeaderMap;
use streamscope_core::config::credentials::CredentialMiss;
use streamscope_core::config::mcp::McpUpstreamServer;
use streamscope_core::config::{TenantConfig, TenantId, TenantRegistry};
use streamscope_core::ids::{McpAccount, UpstreamId};
use streamscope_core::mcp::header_inputs::UpstreamAuth;
use streamscope_core::secret_store::cells::Miss;
use streamscope_core::secret_store::credential::Credential;

use super::handler::{AuthCtx, resolve_upstream_auth};
use super::jsonrpc::{JsonRpcRequest, JsonRpcResponse};
use super::legacy_sse::LegacySseSession;
use super::oauth::{OauthState, RotationSink};
use super::upstream::{self, UpstreamError, UpstreamReply};
use super::upstream_auth::{InputsMemo, StoredAccount};

/// [`upstream::call_with_auth`].
pub(super) async fn call(
    auth: &AuthCtx,
    upstream: &McpUpstreamServer,
    upstream_auth: &UpstreamAuth,
    request: &JsonRpcRequest,
    session: Option<&str>,
    version: Option<&str>,
) -> Result<(JsonRpcResponse, Option<String>), UpstreamError> {
    let answer = upstream::call_with_auth(upstream, upstream_auth, request, session, version).await;
    match replaced(auth, upstream, upstream_auth, answer.as_ref().err()).await {
        Some(current) => upstream::call_with_auth(upstream, &current, request, session, version).await,
        None => answer,
    }
}

/// [`upstream::call_with_auth_for_streaming`].
pub(super) async fn call_for_streaming(
    auth: &AuthCtx,
    upstream: &McpUpstreamServer,
    upstream_auth: &UpstreamAuth,
    request: &JsonRpcRequest,
    session: Option<&str>,
    version: Option<&str>,
) -> Result<UpstreamReply, UpstreamError> {
    let answer = upstream::call_with_auth_for_streaming(upstream, upstream_auth, request, session, version).await;
    match replaced(auth, upstream, upstream_auth, answer.as_ref().err()).await {
        Some(current) => upstream::call_with_auth_for_streaming(upstream, &current, request, session, version).await,
        None => answer,
    }
}

/// [`upstream::forward_client_response`].
pub(super) async fn answer(
    auth: &AuthCtx,
    upstream: &McpUpstreamServer,
    upstream_auth: &UpstreamAuth,
    body: &serde_json::Value,
    session: &str,
    version: Option<&str>,
    timeout_ms: i32,
) -> Result<u16, UpstreamError> {
    let url = &upstream.upstream_url;
    let answer = upstream::forward_client_response(url, upstream_auth, body, session, version, timeout_ms).await;
    match replaced(auth, upstream, upstream_auth, answer.as_ref().err()).await {
        Some(current) => upstream::forward_client_response(url, &current, body, session, version, timeout_ms).await,
        None => answer,
    }
}

/// [`LegacySseSession::call_request`]. `used` is what the connection was given.
pub(super) async fn call_sse(
    auth: &AuthCtx,
    upstream: &McpUpstreamServer,
    used: &UpstreamAuth,
    (channel, client): (&LegacySseSession, &reqwest::Client),
    request: &JsonRpcRequest,
) -> Result<JsonRpcResponse, UpstreamError> {
    let answer = channel.call_request(client, request).await;
    match replaced(auth, upstream, used, answer.as_ref().err()).await {
        Some(current) => {
            channel.refresh_auth(current);
            channel.call_request(client, request).await
        }
        None => answer,
    }
}

/// [`LegacySseSession::notify`]. `used` is what the connection was given.
pub(super) async fn notify_sse(
    auth: &AuthCtx,
    upstream: &McpUpstreamServer,
    used: &UpstreamAuth,
    (channel, client): (&LegacySseSession, &reqwest::Client),
    message: &JsonRpcRequest,
) -> Result<(), UpstreamError> {
    let answer = channel.notify(client, message).await;
    match replaced(auth, upstream, used, answer.as_ref().err()).await {
        Some(current) => {
            channel.refresh_auth(current);
            channel.notify(client, message).await
        }
        None => answer,
    }
}

/// What the messages after `used` are sent with: the credentials this request resolves
/// now, when a secret store holds one and a refusal may have replaced it.
pub(super) async fn current(auth: &AuthCtx, upstream: &McpUpstreamServer, used: UpstreamAuth) -> UpstreamAuth {
    if !holds_a_stored_secret(upstream) {
        return used;
    }
    match resolve_upstream_auth(auth, upstream).await {
        Ok(current) => current.redacting_also(&used),
        Err(_) => used,
    }
}

fn holds_a_stored_secret(upstream: &McpUpstreamServer) -> bool {
    upstream.admin_inputs.values().any(|value| value.secret().is_some())
}

/// What the gateway sends with while the answer of a call streams, after the request that
/// opened it has returned.
pub(super) struct StreamAuth {
    /// What the last message was sent with.
    used: Mutex<Arc<UpstreamAuth>>,
    renewal: Option<Renewal>,
}

impl StreamAuth {
    /// `used`: what opened the stream.
    pub(super) fn of(auth: &AuthCtx, upstream: &McpUpstreamServer, used: UpstreamAuth) -> Self {
        let renewal = Renewal::of(auth, upstream).map(|renewal| Renewal { client_inputs: auth.client_inputs.clone(), ..renewal });
        Self { used: Mutex::new(Arc::new(used)), renewal }
    }

    pub(super) fn used(&self) -> Arc<UpstreamAuth> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// [`answer`], to what the upstream asks on the stream.
    pub(super) async fn answer(
        &self,
        upstream: &McpUpstreamServer,
        body: &serde_json::Value,
        session: &str,
        version: Option<&str>,
        timeout_ms: i32,
    ) -> Result<u16, UpstreamError> {
        let (url, used) = (&upstream.upstream_url, self.used());
        let answer = upstream::forward_client_response(url, &used, body, session, version, timeout_ms).await;
        let Some(renewal) = self.renewal.as_ref().filter(|_| declined(answer.as_ref().err())) else { return answer };
        let Some(current) = renewal.replaced(&used).await else { return answer };
        let current = Arc::new(current);
        *self.used.lock().unwrap_or_else(PoisonError::into_inner) = current.clone();
        upstream::forward_client_response(url, &current, body, session, version, timeout_ms).await
    }
}

/// How a stream that outlives the request that opened it gets the credentials that replace
/// refused ones.
///
/// **It keeps no credential of the gateway's, only whose they are**: they are read from the
/// configuration of that moment, as a request's are. A copy would sign in again with a refresh token that was
/// used, and go on with a secret whose grant was withdrawn.
pub struct Renewal {
    registry: TenantRegistry,
    tenant_id: TenantId,
    account: McpAccount,
    upstream: UpstreamId,
    /// Where the stream connects.
    url: String,
    oauth_state: Arc<OauthState>,
    rotation_sink: Option<Arc<dyn RotationSink>>,
    /// What the client sent for itself: of a request's stream alone. A stream of the
    /// gateway's own goes to no upstream that has such an input.
    client_inputs: HeaderMap,
}

impl Renewal {
    /// `None`: no secret store holds a credential of this upstream.
    pub(super) fn of(auth: &AuthCtx, upstream: &McpUpstreamServer) -> Option<Self> {
        holds_a_stored_secret(upstream).then(|| Self {
            registry: auth.registry.clone(),
            tenant_id: auth.tenant_id,
            account: auth.account,
            upstream: upstream.typed_id(),
            url: upstream.upstream_url.clone(),
            oauth_state: auth.oauth_state.clone(),
            rotation_sink: auth.rotation_sink.clone(),
            client_inputs: HeaderMap::new(),
        })
    }

    /// The server as the configuration has it now. `None`: it is gone, has another address,
    /// or may not use its secret any more.
    fn server(config: &TenantConfig, id: UpstreamId, url: &str) -> Option<McpUpstreamServer> {
        let withdrawn = |value: &Credential| matches!(value.open(), Err(CredentialMiss::Store(Miss::NotGranted)));
        let server = config.mcp.upstream_servers.get(&id.uuid())?;
        (server.upstream_url == url && !server.admin_inputs.values().any(withdrawn)).then(|| server.clone())
    }

    /// Whether the stream may connect with the credentials it has: not while the server or
    /// the grant of its secret is out of the configuration. They may come back.
    pub(super) fn holds(&self) -> bool {
        let registry = self.registry.load();
        // A tenant that is not in the registry says nothing.
        registry.get(&self.tenant_id).is_none_or(|config| Self::server(config, self.upstream, &self.url).is_some())
    }

    /// What to connect with in place of `used`, which the upstream answered with a 401.
    pub(super) async fn replaced(&self, used: &UpstreamAuth) -> Option<UpstreamAuth> {
        let config = self.registry.load().get(&self.tenant_id).cloned()?;
        let upstream = &Self::server(&config, self.upstream, &self.url)?;
        let account = StoredAccount {
            tenant_id: self.tenant_id,
            account: self.account,
            inputs: config.mcp.user_inputs(self.account, self.upstream),
            credential: config.mcp.user_credential(self.account, self.upstream),
            oauth_state: &self.oauth_state,
            rotation_sink: self.rotation_sink.as_ref(),
        };
        another(used, Holder::Stream(&account, upstream, &InputsMemo::default(), &self.client_inputs)).await
    }
}

/// Who resolves the credentials again.
enum Holder<'a> {
    Request(&'a AuthCtx, &'a McpUpstreamServer),
    Stream(&'a StoredAccount<'a>, &'a McpUpstreamServer, &'a InputsMemo, &'a HeaderMap),
}

impl Holder<'_> {
    /// The credentials now, if they are not `used`. The upstream saw both, so they redact both.
    async fn other_than(&self, used: &UpstreamAuth) -> Option<UpstreamAuth> {
        let current = match self {
            Self::Request(auth, upstream) => resolve_upstream_auth(auth, upstream).await,
            Self::Stream(account, upstream, memo, client_inputs) => account.auth(upstream, memo, client_inputs).await,
        };
        current.ok().filter(|current| current.headers() != used.headers()).map(|current| current.redacting_also(used))
    }

    async fn ask_the_store(&self) -> bool {
        match self {
            Self::Request(auth, upstream) => auth.inputs_memo.admin_inputs_refused(upstream).await,
            Self::Stream(_, upstream, memo, _) => memo.admin_inputs_refused(upstream).await,
        }
    }
}

/// Only a 401 says that nothing was done with the request: a 403 may be about the tool,
/// and a tool must not run twice.
fn declined(failed: Option<&UpstreamError>) -> bool {
    matches!(failed, Some(UpstreamError::Http { status: 401, .. }))
}

/// What to send in place of `used`, if the upstream did not accept it and its secret
/// store gives another.
async fn replaced(
    auth: &AuthCtx,
    upstream: &McpUpstreamServer,
    used: &UpstreamAuth,
    failed: Option<&UpstreamError>,
) -> Option<UpstreamAuth> {
    if !declined(failed) || !holds_a_stored_secret(upstream) {
        return None;
    }
    another(used, Holder::Request(auth, upstream)).await
}

async fn another(used: &UpstreamAuth, holder: Holder<'_>) -> Option<UpstreamAuth> {
    // An earlier message may have met the refusal: what it found is resolved already, and
    // the store has nothing newer to say.
    if let Some(current) = holder.other_than(used).await {
        return Some(current);
    }
    if !holder.ask_the_store().await {
        return None;
    }
    holder.other_than(used).await
}
