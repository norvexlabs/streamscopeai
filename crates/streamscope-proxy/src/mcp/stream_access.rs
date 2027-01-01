//! Whether the caller of an open notification stream still has the access it
//! opened the stream with.
//!
//! A stream is authenticated once, when it opens, and then lives as long as its
//! client listens. This is the gateway's own rule for ending one; MCP asks for
//! none, and only says how a server closes a stream it ends.
//!
//! **Invariant: a stream ends only because the current configuration says the
//! access is gone.** It never ends because a credential expired (a token, a run
//! key and a key's own end date are checked when a request arrives, and a stream
//! is one request), nor because the configuration says nothing: a tenant that is
//! not in the registry, or a body with no list of active users, ends no stream.

use streamscope_core::auth::UserContext;
use streamscope_core::config::{Registry, TenantConfig, TenantId, TenantRegistry};
use streamscope_core::ids::{UserId, VirtualServerId, WorkspaceId};
use uuid::Uuid;

/// What the caller presented when the stream opened.
enum Holder {
    /// A gateway key, by the digest the registry indexes it under. A run key is
    /// its parent key here.
    Key([u8; 32]),
    /// An MCP access token, by its `jti`.
    Token(Uuid),
    /// A company token accepted for an app, by the app's id.
    App(Uuid),
}

pub(super) struct StreamAccess {
    registry: TenantRegistry,
    tenant: TenantId,
    virtual_server: VirtualServerId,
    user: UserId,
    /// The user was in the list of active users, at the opening or since. An
    /// account the list never named has not left it.
    user_listed: bool,
    /// The workspace the stream was opened in.
    workspace: WorkspaceId,
    /// `None` when the configuration the caller authenticated against names no
    /// key or app for it: only the server and the user are then followed.
    holder: Option<Holder>,
}

impl StreamAccess {
    /// `user` and `config` are the ones the request authenticated with.
    pub(super) fn new(registry: TenantRegistry, user: &UserContext, config: &TenantConfig, virtual_server: VirtualServerId) -> Self {
        let holder = user.key_id.and_then(|id| {
            if user.mcp_scope.is_some() {
                return Some(Holder::Token(id));
            }
            if config.apps.as_ref().is_some_and(|apps| apps.apps.contains_key(&id)) {
                return Some(Holder::App(id));
            }
            config.keys.iter().find(|(_, key)| key.key_id == Some(id)).map(|(digest, _)| Holder::Key(*digest))
        });
        Self {
            registry,
            tenant: user.tenant(),
            virtual_server,
            user: user.user(),
            workspace: user.workspace(),
            user_listed: is_listed(config, user.user()) == Some(true),
            holder,
        }
    }

    /// Whether the access holds under the current configuration.
    pub(super) fn holds(&mut self) -> bool {
        let registry = self.registry.load();
        self.holds_in(&registry)
    }

    fn holds_in(&mut self, registry: &Registry) -> bool {
        let Some(config) = registry.get(&self.tenant) else { return true };
        // A disabled server is not in the configuration.
        let Some(server) = config.mcp.virtual_servers.get(&self.virtual_server.uuid()) else { return false };
        if server.belongs_to_another(self.workspace.uuid()) || self.user_has_left(config) {
            return false;
        }
        match &self.holder {
            None => true,
            // A key leaves the configuration when it is revoked and when its
            // person is disabled; one given to another person is not this
            // caller's any more.
            Some(Holder::Key(digest)) => config
                .keys
                .get(digest)
                .is_some_and(|key| key.user() == self.user && key.allows_virtual_server(self.virtual_server.uuid())),
            Some(Holder::Token(jti)) => server.oauth_enabled && !config.mcp.revoked_jtis.contains(jti),
            Some(Holder::App(id)) => config
                .apps
                .as_ref()
                .and_then(|apps| apps.apps.get(id))
                .is_some_and(|app| app.context.allows_virtual_server(self.virtual_server.uuid())),
        }
    }

    fn user_has_left(&mut self, config: &TenantConfig) -> bool {
        let listed = is_listed(config, self.user);
        self.user_listed |= listed == Some(true);
        self.user_listed && listed == Some(false)
    }
}

/// Whether the tenant's list of active users names `user`; `None` when the
/// configuration carries no list.
fn is_listed(config: &TenantConfig, user: UserId) -> Option<bool> {
    config.mcp.active_users.as_ref().map(|users| users.contains(&user.uuid()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use streamscope_core::auth::virtual_key::key_digest;
    use streamscope_core::config::{new_tenant_registry, publish};

    const TENANT: Uuid = Uuid::from_u128(10);
    const SERVER: Uuid = Uuid::from_u128(2);
    const WORKSPACE: Uuid = Uuid::from_u128(3);
    const DANA: Uuid = Uuid::from_u128(4);
    const OMAR: Uuid = Uuid::from_u128(5);
    const KEY: Uuid = Uuid::from_u128(6);
    const JTI: Uuid = Uuid::from_u128(7);
    const APP: Uuid = Uuid::from_u128(8);

    fn user(user_id: Uuid, key_id: Uuid) -> UserContext {
        serde_json::from_value(serde_json::json!({
            "user_id": user_id, "tenant_id": TENANT, "workspace_id": WORKSPACE, "key_id": key_id,
            "model_map": { "mappings": {} }, "tenant_budget": null,
            "rate_limit": streamscope_core::auth::RateLimitConfig::unlimited(),
            "allowed_virtual_server_ids": [SERVER],
        }))
        .expect("a caller's context")
    }

    fn token_of(user_id: Uuid) -> UserContext {
        UserContext { mcp_scope: Some("mcp:invoke".into()), ..user(user_id, JTI) }
    }

    /// Dana's key, one app of the workspace, and both people active.
    fn config() -> TenantConfig {
        let server = |id: Uuid| {
            serde_json::from_value(serde_json::json!({
                "id": id, "tenant_id": TENANT, "slug": "srv", "name": "srv", "oauth_enabled": true,
            }))
            .expect("a virtual server")
        };
        let mut mcp = streamscope_core::config::mcp::McpConfig::from_rows(vec![], vec![server(SERVER)], vec![]);
        mcp.active_users = Some(HashSet::from([DANA, OMAR]));
        let apps = serde_json::from_value(serde_json::json!({
            "issuer": {
                "provider_kind": "adfs", "token_issuer": "http://idp/trust", "keys": [],
                "addresses": { "account_claim": "upn", "accept_unstated": true, "allowed_domains": null },
            },
            "apps": [{
                "id": APP, "workspace_id": WORKSPACE, "name": "app", "audience": "https://gw/app",
                "client_id": "c", "mode": "each_user", "required_role": null, "context": user(Uuid::nil(), APP),
            }],
            "members": [],
        }))
        .expect("an app");
        let mut config = TenantConfig {
            mcp,
            apps: Some(Arc::new(streamscope_core::auth::apps::TenantApps::compile(apps))),
            ..TenantConfig::default()
        };
        config.keys.insert(key_digest("sk-dana"), Arc::new(user(DANA, KEY)));
        config
    }

    fn change_key(config: &mut TenantConfig, change: impl FnOnce(&mut UserContext)) {
        let mut key = user(DANA, KEY);
        change(&mut key);
        config.keys.insert(key_digest("sk-dana"), Arc::new(key));
    }

    type Change = fn(&mut TenantConfig);

    /// Whether a stream opened by `caller` under [`config`] is still held once
    /// `change` is published.
    fn held_after(caller: &UserContext, change: Change) -> bool {
        let registry = new_tenant_registry();
        let mut access = StreamAccess::new(registry.clone(), caller, &config(), VirtualServerId::new(SERVER));
        let mut after = config();
        change(&mut after);
        publish(&registry, Registry::new(HashMap::from([(TenantId::from_config(TENANT), Arc::new(after))])));
        access.holds()
    }

    /// Each credential against each change that ends it, and the same change
    /// aimed at another person, key or token, which ends nothing.
    #[test]
    fn a_stream_ends_when_its_own_access_is_gone_and_for_nobody_elses() {
        let (key, token, app) = (user(DANA, KEY), token_of(DANA), user(DANA, APP));
        let ends: [(&str, &UserContext, Change); 13] = [
            ("the key is revoked, or its person disabled", &key, |c| c.keys.clear()),
            ("the key is another person's", &key, |c| change_key(c, |k| k.user_id = OMAR)),
            ("the key's workspace loses the server", &key, |c| change_key(c, |k| k.allowed_virtual_server_ids.clear())),
            ("the server is gone", &key, |c| c.mcp.virtual_servers.clear()),
            ("the token is revoked", &token, |c| c.mcp.revoked_jtis = HashSet::from([JTI])),
            ("the token's person is disabled or deleted", &token, |c| c.mcp.active_users = Some(HashSet::from([OMAR]))),
            ("nobody is active", &token, |c| c.mcp.active_users = Some(HashSet::new())),
            ("the server is gone", &token, |c| c.mcp.virtual_servers.clear()),
            ("the server takes no sign-in", &token, |c| {
                c.mcp.virtual_servers.get_mut(&SERVER).expect("the server").oauth_enabled = false;
            }),
            ("the app is gone", &app, |c| c.apps = None),
            ("the app's person is disabled or deleted", &app, |c| c.mcp.active_users = Some(HashSet::from([OMAR]))),
            ("the app's workspace loses the server", &app, |c| {
                let apps = Arc::get_mut(c.apps.as_mut().expect("apps")).expect("one owner");
                apps.apps.get_mut(&APP).expect("the app").context.allowed_virtual_server_ids.clear();
            }),
            ("the server is gone", &app, |c| c.mcp.virtual_servers.clear()),
        ];
        for (what, caller, change) in ends {
            assert!(!held_after(caller, change), "{what}: the stream stayed open");
        }
        let others: [(&str, &UserContext, Change); 5] = [
            ("nothing changed", &key, |_| {}),
            ("nothing changed", &token, |_| {}),
            ("nothing changed", &app, |_| {}),
            ("another person is disabled", &token, |c| c.mcp.active_users = Some(HashSet::from([DANA]))),
            ("another token is revoked", &token, |c| c.mcp.revoked_jtis = HashSet::from([KEY])),
        ];
        for (what, caller, change) in others {
            assert!(held_after(caller, change), "{what}: the stream ended");
        }
    }

    /// The end of a credential's own life ends no stream, nor does a
    /// configuration that says nothing about the caller.
    #[test]
    fn an_expired_credential_and_a_silent_configuration_end_no_stream() {
        let (key, token) = (user(DANA, KEY), token_of(DANA));
        assert!(held_after(&key, |c| change_key(c, |k| k.expires_at = Some(chrono::DateTime::UNIX_EPOCH))));
        assert!(held_after(&token, |c| c.mcp.active_users = None), "no list of active users");

        // The tenant is not in the registry: nothing is known, nothing ends.
        for caller in [&key, &token] {
            assert!(StreamAccess::new(new_tenant_registry(), caller, &config(), VirtualServerId::new(SERVER)).holds());
        }
    }

    /// Only a person the list has named can leave it: at the opening, or in a
    /// configuration that came later.
    #[test]
    fn a_person_the_list_never_named_has_not_left_it() {
        let registry = new_tenant_registry();
        let new_colleague = Uuid::from_u128(9);
        let mut access = StreamAccess::new(registry.clone(), &token_of(new_colleague), &config(), VirtualServerId::new(SERVER));
        let mut serve = |active: &[Uuid]| {
            let mut now = config();
            now.mcp.active_users = Some(active.iter().copied().collect());
            publish(&registry, Registry::new(HashMap::from([(TenantId::from_config(TENANT), Arc::new(now))])));
            access.holds()
        };
        assert!(serve(&[DANA]), "not in the list yet");
        assert!(serve(&[DANA, new_colleague]));
        assert!(!serve(&[DANA]), "was in the list, and left it");
    }

    /// A merged connection belongs to one workspace, whatever its key's grants say.
    #[test]
    fn a_merged_connection_ends_when_it_is_another_workspaces() {
        let theirs: Change = |c| {
            c.mcp.virtual_servers.get_mut(&SERVER).expect("the server").merged =
                Some(serde_json::from_value(serde_json::json!({ "workspace_id": OMAR, "servers": [] })).expect("merged"));
        };
        let ours: Change = |c| {
            c.mcp.virtual_servers.get_mut(&SERVER).expect("the server").merged =
                Some(serde_json::from_value(serde_json::json!({ "workspace_id": WORKSPACE, "servers": [] })).expect("merged"));
        };
        assert!(!held_after(&user(DANA, KEY), theirs));
        assert!(held_after(&user(DANA, KEY), ours));
    }
}
