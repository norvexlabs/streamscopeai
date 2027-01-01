//! The run key of one `ssai run`: asked of the gateway with the developer's
//! sign-in, held here — outside the sandbox — and given to the client.
//!
//! Two ways in, one key source:
//! * a client that runs a command for its key is configured with
//!   `ssai run-key`, which asks the sandbox's egress guard for it
//!   ([`RUN_KEY_HOST`]); the guard answers from [`RunKeys::for_helper`], which
//!   renews it, so a long run never ends on an expired key;
//! * any other client reads it once from a variable set at launch, so that key
//!   lives as long as the administrator allows and the client is started again
//!   after it.
//!
//! The sign-in itself never enters the sandbox.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};

/// The name the key command asks the guard for, over plain HTTP through the
/// proxy. `.invalid` never resolves, so it shadows no real destination.
pub const RUN_KEY_HOST: &str = "run-key.ssai.invalid";

/// How long the guard waits for the gateway's answer.
const MINT_TIMEOUT: Duration = Duration::from_secs(20);

/// What a run's keys are asked with.
#[derive(Debug, Clone)]
pub struct RunIdentity {
    pub host_key: String,
    pub workspace_id: uuid::Uuid,
    pub key_id: uuid::Uuid,
    pub run_id: uuid::Uuid,
    /// `native` or `docker`.
    pub sandbox: &'static str,
}

struct Held {
    key: String,
    /// On both clocks: the monotonic one stands still while a computer sleeps,
    /// and the key's end does not; the wall clock may be set back.
    minted: Instant,
    minted_at: SystemTime,
    life: Duration,
}

impl Held {
    /// The key's age by the clock that says it is older.
    fn age(&self, now: Instant, wall: SystemTime) -> Duration {
        now.duration_since(self.minted).max(wall.duration_since(self.minted_at).unwrap_or_default())
    }

    /// Whether it is given out as it is: more than a quarter of its life left.
    fn fresh(&self) -> bool {
        self.age(Instant::now(), SystemTime::now()) < self.life.mul_f64(0.75)
    }

    fn live(&self) -> bool {
        self.age(Instant::now(), SystemTime::now()) < self.life
    }
}

/// One run's keys for its client's key command.
pub struct RunKeys {
    source: Source,
    /// The workspace the keys are of: a config may hold another gateway's
    /// servers too, and they are never sent this one's key.
    workspace: Option<uuid::Uuid>,
    /// What the run's own processes present to be given the key: the guard
    /// listens where another account of the computer can connect too.
    secret: String,
}

/// The header carrying [`RunKeys::secret`].
pub const SECRET_HEADER: &str = "x-ssai-run";
/// The header naming the workspace the asking config is for.
pub const WORKSPACE_HEADER: &str = "x-ssai-workspace";

fn new_secret() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

enum Source {
    /// Keys of the run's own.
    Minted { identity: RunIdentity, held: tokio::sync::Mutex<Option<Held>> },
    /// The key the client's config stands for: the workspace asks for no run
    /// key, or lets a run go on without one. A config that asks
    /// `ssai run-key` then still works.
    Parent(String),
    /// A new key for each request, the last one kept.
    #[cfg(test)]
    Listed(std::sync::Mutex<Vec<String>>),
}

/// Never the key.
impl std::fmt::Debug for RunKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.source {
            Source::Minted { identity, .. } => write!(f, "RunKeys(run {})", identity.run_id),
            Source::Parent(_) => f.write_str("RunKeys(the config's key)"),
            #[cfg(test)]
            Source::Listed(_) => f.write_str("RunKeys(listed)"),
        }
    }
}

impl RunKeys {
    /// Ask for the run's first key, so that a refusal is the launch's, told
    /// before the client starts.
    pub async fn start(identity: RunIdentity) -> Result<Arc<Self>> {
        let first = mint(&identity, true).await?;
        Ok(Arc::new(Self {
            workspace: Some(identity.workspace_id),
            source: Source::Minted { identity, held: tokio::sync::Mutex::new(Some(first)) },
            secret: new_secret(),
        }))
    }

    /// Keys asked for when one is first needed: a tool the client may never
    /// start must not hold up, or refuse, its launch.
    pub fn later(identity: RunIdentity) -> Arc<Self> {
        Arc::new(Self {
            workspace: Some(identity.workspace_id),
            source: Source::Minted { identity, held: tokio::sync::Mutex::new(None) },
            secret: new_secret(),
        })
    }

    /// A run on the key its client's config stands for.
    pub fn parent(key: String, workspace: Option<uuid::Uuid>) -> Arc<Self> {
        Arc::new(Self { source: Source::Parent(key), workspace, secret: new_secret() })
    }

    #[cfg(test)]
    pub fn listed(keys: &[&str]) -> Arc<Self> {
        let keys = std::sync::Mutex::new(keys.iter().map(ToString::to_string).collect());
        Arc::new(Self { source: Source::Listed(keys), workspace: None, secret: new_secret() })
    }

    /// Whether the keys are the run's own: with the config's key there is
    /// nothing for a config to be told of.
    pub fn minted(&self) -> bool {
        matches!(self.source, Source::Minted { .. })
    }

    /// The value of [`IN_RUN`] in the run's environment.
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// Whether `presented` is this run's secret, compared in constant time.
    pub fn is_from_this_run(&self, presented: Option<&str>) -> bool {
        presented.is_some_and(|p| {
            p.len() == self.secret.len() && p.bytes().zip(self.secret.bytes()).fold(0, |d, (a, b)| d | (a ^ b)) == 0
        })
    }

    /// The key for the client's key command: the held one, renewed in the last
    /// quarter of its life. A renewal that fails gives the held key while it
    /// lives.
    pub async fn for_helper(&self, workspace: Option<&str>) -> Result<String> {
        if let (Some(asked), Some(own)) = (workspace, self.workspace)
            && asked.parse() != Ok(own)
        {
            anyhow::bail!("this run is on another gateway's workspace: it has no key for this one");
        }
        match &self.source {
            Source::Parent(key) => Ok(key.clone()),
            #[cfg(test)]
            Source::Listed(keys) => listed_next(keys),
            Source::Minted { identity, held } => renewed(held, || mint(identity, true)).await,
        }
    }

    /// A key for a client that reads it once, at start.
    pub async fn for_variable(&self) -> Result<String> {
        match &self.source {
            Source::Parent(key) => Ok(key.clone()),
            #[cfg(test)]
            Source::Listed(keys) => listed_next(keys),
            Source::Minted { identity, .. } => Ok(mint(identity, false).await?.key),
        }
    }
}

#[cfg(test)]
fn listed_next(keys: &std::sync::Mutex<Vec<String>>) -> Result<String> {
    let mut keys = keys.lock().unwrap();
    let last = keys.len() == 1;
    let next = keys.first().cloned().context("the gateway refused")?;
    if !last {
        keys.remove(0);
    }
    Ok(next)
}

async fn renewed<F: Future<Output = Result<Held>>>(
    held: &tokio::sync::Mutex<Option<Held>>,
    renew: impl FnOnce() -> F,
) -> Result<String> {
    // Held across the request: several commands asking at once make one.
    let mut held = held.lock().await;
    if let Some(h) = held.as_ref().filter(|h| h.fresh()) {
        return Ok(h.key.clone());
    }
    match renew().await {
        Ok(new) => Ok(held.insert(new).key.clone()),
        Err(e) => match held.as_ref().filter(|h| h.live()) {
            Some(h) => Ok(h.key.clone()),
            None => Err(e),
        },
    }
}

async fn mint(identity: &RunIdentity, refreshed: bool) -> Result<Held> {
    // The session opens outside the timeout: it may rotate the refresh token,
    // and an answer dropped after the rotation would end the sign-in.
    let session = crate::commands::session::open(Some(&identity.host_key)).await?;
    let (asked, asked_at) = (Instant::now(), SystemTime::now());
    let answer = tokio::time::timeout(
        MINT_TIMEOUT,
        session.api.run_key(&crate::api::RunKeyRequest {
            workspace_id: identity.workspace_id,
            key_id: identity.key_id,
            run_id: identity.run_id,
            sandbox: identity.sandbox,
            os: OS,
            refreshed,
        }),
    )
    .await
    .context("the gateway did not answer")??;
    Ok(Held { key: answer.key, minted: asked, minted_at: asked_at, life: Duration::from_secs(answer.expires_in.max(0).unsigned_abs()) })
}

/// This system, as the gateway names it.
const OS: &str = if cfg!(target_os = "macos") {
    "macos"
} else if cfg!(windows) {
    "windows"
} else if cfg!(target_os = "freebsd") {
    "freebsd"
} else {
    "linux"
};

/// The settings that make Claude Code's gateway MCP servers send `key`: they
/// read it from a variable its own settings set, which no variable of the
/// run's environment can change.
pub fn claude_settings(key: &str) -> String {
    serde_json::json!({ "env": { "STREAMSCOPE_MCP_KEY": key } }).to_string()
}

/// The command a config asks for the key with.
pub const COMMAND: &str = "run-key";

/// The variable that carries the gateway key and nothing else: a config names
/// it where the client's own variable may hold another provider's key.
pub const KEY_VAR: &str = "SSAI_KEY";

/// The agent `client` is — a client id or a launch command — by the first
/// name of its sandbox profile: an administrator's own client profile has an
/// id of its own and launches the same program.
pub fn agent(client: &str) -> &'static str {
    crate::sandbox::profiles::agent_for(client).map_or("", |a| a.names[0])
}

/// The variables only a gateway's config reads, each with the value `key`
/// gives it.
pub fn gateway_variables(client: &str, key: &str) -> Vec<(String, String)> {
    match agent(client) {
        "gemini" | "freehand" | "cn" | "opencode" | "ocr" => vec![(KEY_VAR.into(), key.into())],
        // Its model key is asked of `ssai run-key`; its MCP header is not: the
        // command it runs for one is not given the run's environment.
        "codex" => vec![("SSAI_MCP_AUTH".into(), Form::Header.of(key))],
        _ => Vec::new(),
    }
}

/// The client's own variables for its model provider's key. Each wins over the
/// key its config holds, which is what it falls back to outside a run. **Only
/// for a client whose models come from the gateway**: the developer's own
/// provider would be sent the gateway's key. Claude Code, Crush and Pi have
/// none: their configs ask `ssai run-key` every time.
pub fn model_variables(client: &str, key: &str) -> Vec<(String, String)> {
    let names: &[&str] = match agent(client) {
        "gemini" => &["GEMINI_API_KEY"],
        "qwen" | "goose" => &["OPENAI_API_KEY"],
        "freehand" | "vibe" => &["STREAMSCOPE_API_KEY"],
        // Aider's config file beats the providers' own variables, and these
        // beat the file.
        "aider" => &["AIDER_OPENAI_API_KEY", "AIDER_ANTHROPIC_API_KEY"],
        _ => &[],
    };
    names.iter().map(|n| ((*n).to_string(), key.to_string())).collect()
}

/// The variable OpenCode reads a configuration from above its files.
pub const OPENCODE_INLINE: &str = "OPENCODE_CONFIG_CONTENT";

/// What replaces an MCP server's gateway key in OpenCode's configuration for a
/// run: the variable [`gateway_variables`] gives it.
const OPENCODE_HEADER: &str = "Bearer {env:SSAI_KEY}";

/// OpenCode's configuration with every MCP server that sends `parent` sending
/// the run's key instead, or `None` when no server does. OpenCode has no
/// fallback for a variable that is not set, so its file keeps the key and only
/// a run carries this.
fn opencode_servers(config: &serde_json::Value, parent: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    let sent = format!("Bearer {parent}");
    let servers: serde_json::Map<String, serde_json::Value> = config
        .pointer("/mcp/servers")?
        .as_object()?
        .iter()
        .filter(|(_, s)| s.pointer("/headers/Authorization").and_then(|v| v.as_str()) == Some(sent.as_str()))
        .map(|(slug, s)| {
            let mut server = s.clone();
            server["headers"]["Authorization"] = OPENCODE_HEADER.into();
            (slug.clone(), server)
        })
        .collect();
    (!servers.is_empty()).then_some(servers)
}

/// The configuration a run gives OpenCode above its file: the servers of
/// [`opencode_servers`], each whole — OpenCode replaces a server, it does not
/// merge one.
pub fn opencode_override(config: &str, parent: &str) -> Result<Option<serde_json::Value>> {
    let config = crate::writer::json::parse_jsonc(config)?;
    Ok(opencode_servers(&config, parent).map(|servers| serde_json::json!({ "mcp": { "servers": servers } })))
}

/// Put `over`'s MCP servers into the configuration `inline` holds, the
/// servers of `inline` it does not name kept; `inline` as it is when it is not
/// a configuration.
pub fn with_servers(inline: &str, over: &serde_json::Value) -> String {
    let Ok(serde_json::Value::Object(mut doc)) = crate::writer::json::parse_jsonc(inline) else {
        return inline.to_string();
    };
    let Some(servers) = over.pointer("/mcp/servers").and_then(|s| s.as_object()) else { return inline.to_string() };
    let mcp = doc.entry("mcp").or_insert_with(|| serde_json::json!({}));
    let Some(mcp) = mcp.as_object_mut() else { return inline.to_string() };
    let Some(held) = mcp.entry("servers").or_insert_with(|| serde_json::json!({})).as_object_mut() else {
        return inline.to_string();
    };
    held.extend(servers.clone());
    serde_json::Value::Object(doc).to_string()
}

/// How `ssai run-key` prints the key: what each client's key or header command
/// must answer with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Key,
    /// The value of an `Authorization` header.
    Header,
    /// A JSON object of request headers.
    Headers,
}

impl Form {
    fn of(self, key: &str) -> String {
        match self {
            Self::Key => key.to_string(),
            Self::Header => format!("Bearer {key}"),
            Self::Headers => serde_json::json!({ "Authorization": format!("Bearer {key}") }).to_string(),
        }
    }
}

/// Set in a sandboxed run, to the secret the guard asks for: `ssai run-key`
/// then asks the guard, the only place it can ask.
pub const IN_RUN: &str = "SSAI_RUN";

/// `ssai run-key <client>`: print the key `client` sends to the gateway — in a
/// run the run's, from the guard; outside one the key its config stands for,
/// unless the workspace refuses requests from outside a sandboxed run. What it
/// cannot give it explains on stderr: the client shows that text.
pub async fn print_key(client: &str, workspace: Option<uuid::Uuid>, form: Form) -> Result<()> {
    let key = match std::env::var_os(IN_RUN) {
        Some(secret) => ask_guard(&secret.to_string_lossy(), workspace).await?,
        None => crate::commands::run::key_outside_a_run(client, workspace).await?,
    };
    println!("{}", form.of(&key));
    Ok(())
}

async fn ask_guard(secret: &str, workspace: Option<uuid::Uuid>) -> Result<String> {
    let proxy = std::env::var("HTTP_PROXY").context("no HTTP_PROXY set — `ssai run` sets it")?;
    let http = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(&proxy).context("read HTTP_PROXY")?)
        .timeout(MINT_TIMEOUT * 2)
        .build()?;
    let mut ask = http.get(format!("http://{RUN_KEY_HOST}/")).header(SECRET_HEADER, secret);
    if let Some(workspace) = workspace {
        ask = ask.header(WORKSPACE_HEADER, workspace.to_string());
    }
    let answer = ask.send().await.context("ask this run for its key")?;
    let status = answer.status();
    let text = answer.text().await.context("read this run's key")?;
    match status {
        reqwest::StatusCode::OK => Ok(text),
        reqwest::StatusCode::NOT_FOUND => anyhow::bail!("this run has no gateway key"),
        _ => anyhow::bail!("{text}"),
    }
}

/// Whether this is a CI job, on a service account's key: never asked where it
/// runs.
pub(crate) fn ci_job() -> bool {
    std::env::var("STREAMSCOPE_AK").is_ok_and(|v| !v.is_empty())
}

/// Whether a config asks `ssai run-key` for its key. Codex holds the command
/// and its argument apart.
pub(crate) fn asks_for_a_run_key(contents: &str) -> bool {
    contents.contains("ssai") && contents.contains(COMMAND)
}

/// Such a config names `ssai` alone, and a tool started directly finds it only
/// on its `PATH` (`ssai run` adds it for its own). Said once.
pub(crate) fn warn_if_ssai_is_not_on_path() {
    static SAID: std::sync::Once = std::sync::Once::new();
    if crate::program::find("ssai").is_some() {
        return;
    }
    SAID.call_once(|| {
        let folder = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.display().to_string())).unwrap_or_default();
        crate::ui::warn("", format_args!(
            "ssai is not on your PATH, and your tools ask it for their key: one you start without `ssai run` gets none — add {folder} to your PATH"
        ));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_config_that_asks_for_the_key_is_known_however_it_writes_the_command() {
        assert!(asks_for_a_run_key(r#"{"apiKeyHelper": "ssai run-key claude-code --workspace w"}"#));
        assert!(asks_for_a_run_key("command = \"ssai\"\nargs = [\"run-key\", \"codex\"]"));
        assert!(!asks_for_a_run_key(r#"{"env": {"ANTHROPIC_AUTH_TOKEN": "sk-x"}}"#));
    }

    fn held(key: &str, age: Duration) -> Held {
        Held {
            key: key.into(),
            minted: Instant::now().checked_sub(age).unwrap(),
            minted_at: SystemTime::now() - age,
            life: Duration::from_secs(100),
        }
    }

    fn slot(first: Held) -> tokio::sync::Mutex<Option<Held>> {
        tokio::sync::Mutex::new(Some(first))
    }

    #[tokio::test]
    async fn a_key_is_renewed_in_the_last_quarter_of_its_life() {
        let early = slot(held("old", Duration::from_secs(70)));
        let got = renewed(&early, || async { panic!("asked the gateway for a key it did not need") }).await;
        assert_eq!(got.unwrap(), "old");

        let late = slot(held("old", Duration::from_secs(80)));
        assert_eq!(renewed(&late, || async { Ok(held("new", Duration::ZERO)) }).await.unwrap(), "new");
        // And the new one is kept.
        let again = renewed(&late, || async { panic!("asked twice") }).await;
        assert_eq!(again.unwrap(), "new");
    }

    #[tokio::test]
    async fn a_failed_renewal_gives_the_held_key_only_while_it_lives() {
        let failing = || async { anyhow::bail!("the gateway did not answer") };
        let live = slot(held("old", Duration::from_secs(80)));
        assert_eq!(renewed(&live, failing).await.unwrap(), "old");
        let dead = slot(held("old", Duration::from_secs(101)));
        assert!(renewed(&dead, failing).await.is_err());
    }

    #[test]
    fn opencode_sends_the_runs_key_to_the_servers_that_sent_its_parent() {
        let config = r#"{"mcp":{"servers":{
            "ours":{"type":"remote","url":"u","headers":{"Authorization":"Bearer sk-a","X-Mine":"1"}},
            "theirs":{"type":"remote","url":"v","headers":{"Authorization":"Bearer other"}},
            "local":{"type":"local","command":["x"]}}}}"#;
        let over = opencode_override(config, "sk-a").unwrap().expect("one server");
        assert_eq!(
            over,
            serde_json::json!({ "mcp": { "servers": { "ours": {
                "type": "remote", "url": "u",
                "headers": { "Authorization": "Bearer {env:SSAI_KEY}", "X-Mine": "1" } } } } })
        );
        assert!(opencode_override(config, "sk-b").unwrap().is_none());
        // A commented file, as the writer leaves one.
        let commented = format!("// my servers\n{config}");
        assert_eq!(opencode_override(&commented, "sk-a").unwrap().as_ref(), Some(&over));
        assert!(opencode_override("{", "sk-a").is_err());

        // Into a configuration the run already gives it: the rest is kept.
        let held = r#"{"skills":{"paths":["p"]},"mcp":{"servers":{"mine":{"type":"local"}}}}"#;
        let both: serde_json::Value = serde_json::from_str(&with_servers(held, &over)).unwrap();
        assert_eq!(both["skills"]["paths"][0], "p");
        assert_eq!(both["mcp"]["servers"].as_object().unwrap().len(), 2);
        assert_eq!(with_servers("not json", &over), "not json");
    }

    #[test]
    fn a_key_is_printed_in_the_form_the_client_reads() {
        assert_eq!(Form::Key.of("rk-a"), "rk-a");
        assert_eq!(Form::Header.of("rk-a"), "Bearer rk-a");
        assert_eq!(Form::Headers.of("rk-a"), r#"{"Authorization":"Bearer rk-a"}"#);
    }

    /// A key minted an hour ago is old though the computer slept through it.
    #[test]
    fn a_key_ages_while_the_computer_sleeps() {
        let slept = Held { minted_at: SystemTime::now() - Duration::from_secs(101), ..held("old", Duration::from_secs(10)) };
        assert!(!slept.fresh() && !slept.live());
        // A wall clock set back does not make it younger either.
        let back = Held { minted_at: SystemTime::now() + Duration::from_secs(500), ..held("old", Duration::from_secs(80)) };
        assert!(!back.fresh() && back.live());
    }

    #[test]
    fn only_the_runs_own_secret_is_its_secret() {
        let (a, b) = (RunKeys::parent("k".into(), None), RunKeys::parent("k".into(), None));
        assert!(a.is_from_this_run(Some(a.secret())));
        assert!(!a.is_from_this_run(Some(b.secret())) && !a.is_from_this_run(None) && !a.is_from_this_run(Some("")));
    }

    #[tokio::test]
    async fn another_gateways_config_is_not_given_this_ones_key() {
        let own = uuid::Uuid::from_u128(1);
        let keys = RunKeys::parent("k".into(), Some(own));
        assert_eq!(keys.for_helper(Some(&own.to_string())).await.unwrap(), "k");
        assert_eq!(keys.for_helper(None).await.unwrap(), "k");
        for other in [uuid::Uuid::from_u128(2).to_string(), "x".into()] {
            assert!(keys.for_helper(Some(&other)).await.is_err());
        }
    }

    /// A client's own provider variable is set only with its models.
    #[test]
    fn the_gateways_variables_are_no_providers() {
        for client in ["gemini-cli", "freehand", "continue", "opencode", "open-code-review", "codex", "goose", "qwen-code", "vibe"] {
            assert!(gateway_variables(client, "k").iter().all(|(n, _)| n.starts_with("SSAI_")), "{client}");
        }
        assert_eq!(model_variables("gemini", "k"), model_variables("gemini-cli", "k"), "by command or by id");
        assert_eq!(model_variables("gemini-cli", "k"), [("GEMINI_API_KEY".to_string(), "k".to_string())]);
    }

    #[test]
    fn the_key_is_not_in_the_debug_text() {
        assert!(!format!("{:?}", RunKeys::parent("sk-secret".into(), None)).contains("sk-secret"));
    }
}
