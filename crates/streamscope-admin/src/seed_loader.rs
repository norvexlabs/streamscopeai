//! Unified seed loader — reads all seed data from disk at runtime.
//!
//! Directory layout:
//! ```text
//! seeds/
//! ├── apps/        *.json  — one file per app
//! ├── destination_lists/ *.json — one file per destination list
//! ├── experts/     *.txt   — YAML frontmatter + prompt
//! ├── scripts/     *.py    — # key = "value" header metadata
//! ├── models/      models.json   (model catalog seed data)
//! ├── snippets/    *.md    — YAML frontmatter + content
//! └── tool-policy/ rules.json
//! ```
//!
//! All seed data is loaded at runtime (not `include_str!()`).
//! Missing directories/files are silently skipped — the system degrades gracefully.

use std::path::{Path, PathBuf};

use streamscope_core::config::tool_profile_seed::{self, ToolProfile, ToolProfileSeed};
use streamscope_core::config::tool_rules::Rule;

use crate::routes::apps::AppInfo;
use streamscope_client_templates::ClientProfile;
use streamscope_core::pricing::Rates;

/// A seeded destination list, loaded from `seeds/destination_lists/*.json`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationListSeed {
    /// The seed's stable handle (`destination_lists.seed_key`).
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Canonical entries once loaded.
    pub entries: Vec<String>,
    /// How "Use the developer defaults" attaches the list to the sandbox;
    /// absent = not part of the developer defaults. Metadata of the seed, not
    /// of the list.
    #[serde(default)]
    pub sandbox_default: Option<crate::routes::destination_lists::DestinationMode>,
}

/// A script definition loaded from a `.py` file.
#[derive(Debug, Clone)]
pub struct ScriptDef {
    pub name: String,
    pub description: String,
    pub source: String,
    pub phase: String,
    pub scope: String,
    pub priority: i32,
    pub model_filter: Option<String>,
    pub app_filter: Option<String>,
    pub trigger_regex: Option<String>,
    pub match_mode: Option<String>,
}

/// An expert definition loaded from a `.txt` file with YAML frontmatter.
#[derive(Debug, Clone)]
pub struct ExpertSeed {
    pub axis: String,
    pub description: String,
    pub raw_prompt: String,
    pub input_types: Vec<String>,
    pub output_types: Vec<String>,
    /// Whether this expert pools into merged analysis calls (frontmatter
    /// `merge:`, default true). Applied on INSERT only — the DB flag is admin
    /// state that seed-sync never overwrites.
    pub merge_enabled: bool,
}

/// A question a new organisation starts with, among the detectors of its guardrail:
/// answered with yes or no, yes being the finding. It names no model.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuestionSeed {
    pub name: String,
    pub instructions: String,
    /// The probability of yes from which it is a problem.
    pub problem_from: f32,
    /// The texts it reads in the Default profile, where it records what it finds.
    #[serde(default)]
    pub records_at: Vec<streamscope_core::guardrail::checks::Checkpoint>,
}

/// A catalog entry loaded from `models.json`.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct CatalogEntry {
    pub provider: String,
    pub model: String,
    /// Published prices for this model, each at its unit's natural scale (per 1M
    /// for token units, per unit otherwise).
    ///
    /// A unit absent from the map is a price the feed does not publish, which
    /// resolves as *unknown*: it bills at a floor of zero and badges the request.
    /// A rate of `0.0` is genuinely free. Collapsing the two would report an
    /// unpriced request as costing nothing, and — because budget accrual skips a
    /// zero cost — turn an enforcing budget into a no-op cap. An entry with no
    /// `rates` key at all supplies capabilities only.
    #[serde(default = "Rates::unknown")]
    pub rates: Rates,
    #[serde(default)]
    pub context_window: Option<i32>,
    #[serde(default)]
    pub max_output_tokens: Option<i32>,
    #[serde(default)]
    pub supports_caching: Option<bool>,
    #[serde(default)]
    pub supports_reasoning: Option<bool>,
    #[serde(default)]
    pub supports_vision: Option<bool>,
    #[serde(default)]
    pub supports_function_calling: Option<bool>,
    #[serde(default)]
    pub supports_audio_input: Option<bool>,
    #[serde(default)]
    pub supports_audio_output: Option<bool>,
    #[serde(default)]
    pub supports_video_input: Option<bool>,
    #[serde(default)]
    pub supports_pdf_input: Option<bool>,
    #[serde(default)]
    pub supports_response_schema: Option<bool>,
    #[serde(default)]
    pub supports_system_messages: Option<bool>,
    #[serde(default)]
    pub deprecation_date: Option<String>,
    #[serde(default)]
    pub model_type: Option<String>,
    #[serde(default)]
    pub output_vector_size: Option<i32>,
}

/// An MCP catalog entry loaded from `mcp_servers/catalog.json`: a canonical
/// `server.json` document under its stable per-tenant seed key.
///
/// The shape mirrors the offline import script's output. `source_name` is the
/// stable per-tenant seed key.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct McpCatalogSeed {
    #[serde(default)]
    pub source: Option<String>,
    pub source_name: String,
    pub server_json: streamscope_core::mcp::header_inputs::ServerJson,
}

/// Parse the MCP catalog seed and validate every entry's `server.json`.
pub(crate) fn parse_mcp_catalog(content: &str) -> Result<Vec<McpCatalogSeed>, String> {
    let entries: Vec<McpCatalogSeed> =
        serde_json::from_str(content).map_err(|e| format!("invalid MCP catalog seed: {e}"))?;
    for e in &entries {
        e.server_json
            .validate()
            .map_err(|err| format!("invalid MCP catalog seed entry '{}': {err}", e.source_name))?;
    }
    Ok(entries)
}

/// A skill the product offers: where one exact version of it is, never its text.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillSeed {
    /// The stable per-tenant seed key.
    pub key: String,
    pub name: String,
    pub description: String,
    pub publisher: String,
    pub licence: String,
    pub source: String,
    pub warning: String,
    pub url: String,
    pub commit: String,
    pub hash: String,
    pub file_count: i32,
    pub has_scripts: bool,
}

pub(crate) fn parse_skills(content: &str) -> Result<Vec<SkillSeed>, String> {
    let seeds: Vec<SkillSeed> = serde_json::from_str(content).map_err(|e| format!("invalid skills seed: {e}"))?;
    for s in &seeds {
        if !streamscope_client_templates::skill::is_skill_name(&s.name)
            || !streamscope_client_templates::trust::is_skill_hash(&s.hash)
            || !crate::routes::skills::is_fetchable(&s.url, &s.source, &s.commit)
        {
            return Err(format!("invalid skills seed entry '{}'", s.key));
        }
    }
    Ok(seeds)
}

/// A QoS class loaded from `seeds/qos_classes/classes.json`.
///
/// `is_default` and `mint_default_for` are read ONLY when a tenant is created:
/// they place the tenant's three stars once, and the restart reconcile never
/// writes them, because an admin may have moved one.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct QosClassSeed {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub rank: i32,
    #[serde(default)]
    pub sheddable: bool,
    #[serde(default)]
    pub queue_ttl_ms: Option<i32>,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub mint_default_for: Option<String>,
}

/// A prompt snippet loaded from a `.md` file with YAML frontmatter.
#[derive(Debug, Clone)]
pub struct SnippetEntry {
    pub key: String,
    pub label: String,
    pub content: String,
}

/// Loads seed data from disk.
/// A provider definition loaded from `seeds/providers/providers.json` — the
/// single canonical source of provider identity: display label, brand icon,
/// default upstream URL + native protocol, and built-in BYOK pass-through config.
///
/// This file is the root: the frontend catalog
/// (`admin-ui/src/lib/generated/providers.ts`) is generated from it, and the
/// `Provider` enum stays a pure protocol/translation discriminant carrying no
/// URL/format data. Added OpenAI-compatible SaaS legitimately map to
/// `Provider::Custom` and route by their explicit `default_api_format` (the proxy
/// dispatches on the format string, not the brand).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ProviderSeed {
    /// Provider key. For the concrete `Provider` variants this is the
    /// ecosystem string (`openai`, `google_gemini`, `azure_openai`, …, matching
    /// the DB/frontend convention — NOT the enum's serde Display); an added
    /// OpenAI-compatible SaaS uses its own name (mapped to `Provider::Custom`).
    pub provider: String,
    pub label: String,
    /// 24x24 fill SVG path, rendered by the frontend `<ProviderIcon>`.
    pub icon: String,
    /// Official upstream base URL, or `None` for self-hosted providers requiring
    /// an explicit URL. The proxy appends the canonical protocol path
    /// (`/v1/chat/completions`, …), so this base must yield the real endpoint.
    #[serde(default)]
    pub default_url: Option<String>,
    /// Native protocol a freshly-added manual upstream defaults to.
    pub default_api_format: String,
    /// Override for the appended chat-completions endpoint path when this
    /// provider's OpenAI-compatible chat endpoint is not `{default_url}/v1/chat/completions`
    /// (e.g. Writer `/chat`, DeepInfra `/chat/completions` with no `/v1`). None =
    /// the canonical `/v1/chat/completions`. Seeded onto the keyless BYOK upstream.
    #[serde(default)]
    pub chat_endpoint_path: Option<String>,
    /// How a freshly-added upstream for this provider is carried — the URL shape
    /// and credential header (`upstream_servers.transport`). None = `default`, a
    /// plain bearer-auth endpoint on canonical `/v1/...` paths. Set for providers
    /// whose endpoint is not shaped that way (Azure OpenAI, AWS Bedrock, Google
    /// Vertex). Such a provider's endpoint belongs to the deployment, so it carries
    /// no `default_url` and cannot be `byok_builtin`.
    #[serde(default)]
    pub default_transport: Option<String>,
    /// Seed a keyless built-in BYOK pass-through downstream for this provider and
    /// auto-grant it to the Inline AI workspace.
    #[serde(default)]
    pub byok_builtin: bool,
    /// BYOK downstream display name. **Immutable once shipped** — it is the
    /// `(tenant_id, name)` upsert key, so changing it on a deployed DB does not
    /// rename anything: the seed sync inserts a *second* downstream under the new
    /// name beside the old one. A rename is therefore a reset-db change (or needs
    /// a data migration over `is_builtin AND byok` rows). Present iff `byok_builtin`.
    #[serde(default)]
    pub byok_display_name: Option<String>,
    /// BYOK pass-through protocol; defaults to `default_api_format` when unset
    /// (only OpenAI differs — `responses` for Codex vs `chat_completions`).
    #[serde(default)]
    pub byok_api_format: Option<String>,
    /// Icon-registry-only entry (e.g. `google`, `meta`) — surfaced to the icon
    /// picker but excluded from the provider dropdown / provider-defaults / BYOK.
    #[serde(default)]
    pub icon_only: bool,
}

impl ProviderSeed {
    /// The BYOK pass-through protocol, falling back to `default_api_format`.
    pub fn effective_byok_api_format(&self) -> &str {
        self.byok_api_format.as_deref().unwrap_or(&self.default_api_format)
    }
}

pub struct SeedLoader {
    base_dir: PathBuf,
}

impl SeedLoader {
    /// Create a new SeedLoader. Uses centralized settings for seed directory.
    pub fn new() -> Self {
        let base_dir = PathBuf::from(crate::settings::admin_settings().seeds_dir.clone());
        Self { base_dir }
    }

    /// A fingerprint of **everything the startup seed reconcile's writes depend
    /// on**: the seed tree and the build applying it. The reconcile reads no
    /// operator setting; one it starts reading must be hashed here too, or a
    /// change to it with no release and no seed edit is silently skipped.
    ///
    /// Both are load-bearing. The seed bytes are the content being merged.
    /// The **build version** covers the sync code itself — a release that adds a
    /// backfill must re-run against byte-identical seeds.
    ///
    /// Each component is length-prefixed, so two different input sets cannot
    /// produce the same byte stream by concatenation (`{a:"xy",b:"z"}` must not
    /// collide with `{a:"x",b:"yz"}`).
    ///
    /// `None` when the tree cannot be read. The caller must then reconcile
    /// unconditionally: an unreadable stamp may never be taken as "unchanged".
    pub fn content_stamp(&self) -> Option<String> {
        use sha2::{Digest, Sha256};

        let mut files = Vec::new();
        collect_files_recursive(&self.base_dir, &mut files).ok()?;
        files.sort();

        let mut hasher = Sha256::new();
        let feed = |bytes: &[u8], h: &mut Sha256| {
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        };
        feed(streamscope_core::VERSION.as_bytes(), &mut hasher);
        for path in &files {
            let rel = path.trim_prefix(&self.base_dir);
            feed(rel.to_string_lossy().as_bytes(), &mut hasher);
            feed(&std::fs::read(path).ok()?, &mut hasher);
        }
        Some(hex::encode(hasher.finalize()))
    }

    /// Load all app definitions from `seeds/apps/*.json`.
    pub fn load_apps(&self) -> Vec<AppInfo> {
        let dir = self.base_dir.join("apps");
        let mut apps = Vec::new();
        for path in read_dir_sorted(&dir, "json") {
            match std::fs::read_to_string(&path) {
                Ok(content) => match serde_json::from_str::<AppInfo>(&content) {
                    Ok(mut app) => {
                        app.builtin = true; // seed files are always builtin
                        apps.push(app);
                    }
                    Err(e) => tracing::warn!(path = %path.display(), error = %e, "invalid app seed"),
                },
                Err(e) => tracing::warn!(path = %path.display(), error = %e, "failed to read app seed"),
            }
        }
        tracing::info!(count = apps.len(), "loaded app seeds");
        apps
    }

    /// Load the canonical provider catalog from `seeds/providers/providers.json`.
    /// Gracefully returns an empty vec if the file is missing/malformed (logged).
    pub fn load_providers(&self) -> Vec<ProviderSeed> {
        let path = self.base_dir.join("providers/providers.json");
        match std::fs::read_to_string(&path) {
            Ok(content) => match serde_json::from_str::<Vec<ProviderSeed>>(&content) {
                Ok(entries) => {
                    tracing::info!(count = entries.len(), "loaded provider seeds");
                    entries
                }
                Err(e) => {
                    tracing::warn!(error = %e, "invalid provider seed");
                    Vec::new()
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "failed to read provider seed");
                Vec::new()
            }
        }
    }

    /// Load all expert definitions from `seeds/experts/*.txt`.
    /// Files prefixed with `_` are reference files and are skipped.
    pub fn load_experts(&self) -> Vec<ExpertSeed> {
        let dir = self.base_dir.join("experts");
        let mut experts = Vec::new();
        for path in read_dir_sorted(&dir, "txt") {
            // Skip reference files (prefixed with _)
            if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('_')) {
                continue;
            }
            match std::fs::read_to_string(&path) {
                Ok(content) => match parse_expert_frontmatter(&content) {
                    Some(expert) => experts.push(expert),
                    None => tracing::warn!(path = %path.display(), "invalid expert seed (missing frontmatter)"),
                },
                Err(e) => tracing::warn!(path = %path.display(), error = %e, "failed to read expert seed"),
            }
        }
        tracing::info!(count = experts.len(), "loaded expert seeds");
        experts
    }

    /// Load all scripts from `seeds/scripts/*.py`.
    pub fn load_scripts(&self) -> Vec<ScriptDef> {
        let dir = self.base_dir.join("scripts");
        let mut scripts = Vec::new();
        for path in read_dir_sorted(&dir, "py") {
            match std::fs::read_to_string(&path) {
                Ok(content) => match parse_script(&content) {
                    Some(script) => scripts.push(script),
                    None => tracing::warn!(path = %path.display(), "invalid script seed (missing name)"),
                },
                Err(e) => tracing::warn!(path = %path.display(), error = %e, "failed to read script seed"),
            }
        }
        tracing::info!(count = scripts.len(), "loaded script seeds");
        scripts
    }

    /// Load catalog entries from `seeds/models/models.json`.
    pub fn load_catalog(&self) -> Vec<CatalogEntry> {
        let path = self.base_dir.join("models/models.json");
        match std::fs::read_to_string(&path) {
            Ok(content) => match serde_json::from_str::<Vec<CatalogEntry>>(&content) {
                Ok(entries) => {
                    tracing::info!(count = entries.len(), "loaded catalog seeds");
                    entries
                }
                Err(e) => {
                    tracing::warn!(error = %e, "invalid catalog seed");
                    Vec::new()
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "failed to read catalog seed");
                Vec::new()
            }
        }
    }

    /// Load MCP catalog entries from `seeds/mcp_servers/catalog.json`. Every
    /// entry's document must parse and validate: a file that does not is an
    /// error, never an empty catalog (a reset would otherwise wipe the tenant's
    /// catalog and re-seed nothing).
    pub fn load_mcp_catalog(&self) -> Result<Vec<McpCatalogSeed>, String> {
        let mut entries = Vec::new();
        // The remote servers and the packages a machine runs: each file is
        // generated whole from its own source.
        for file in ["catalog.json", "local.json"] {
            let content = std::fs::read_to_string(self.base_dir.join("mcp_servers").join(file))
                .map_err(|e| format!("failed to read MCP catalog seed {file}: {e}"))?;
            entries.extend(parse_mcp_catalog(&content)?);
        }
        tracing::info!(count = entries.len(), "loaded MCP catalog seeds");
        Ok(entries)
    }

    /// Load the skills offered from `seeds/skills/skills.json`. One entry that
    /// does not read fails the whole load: a part of the list would take the
    /// rest for skills it no longer offers.
    pub fn load_skills(&self) -> Result<Vec<SkillSeed>, String> {
        let content = std::fs::read_to_string(self.base_dir.join("skills/skills.json"))
            .map_err(|e| format!("failed to read the skills seed: {e}"))?;
        parse_skills(&content)
    }

    /// The questions a new organisation's guardrail starts with.
    pub fn load_guardrail_questions(&self) -> Result<Vec<QuestionSeed>, String> {
        let content = std::fs::read_to_string(self.base_dir.join("guardrail/questions.json"))
            .map_err(|e| format!("failed to read the guardrail questions seed: {e}"))?;
        serde_json::from_str(&content).map_err(|e| format!("invalid guardrail questions seed: {e}"))
    }

    /// Load prompt snippets from `seeds/snippets/*.md`.
    pub fn load_snippets(&self) -> Vec<SnippetEntry> {
        let dir = self.base_dir.join("snippets");
        let mut snippets = Vec::new();
        for path in read_dir_sorted(&dir, "md") {
            match std::fs::read_to_string(&path) {
                Ok(content) => match parse_snippet_frontmatter(&content) {
                    Some(snippet) => snippets.push(snippet),
                    None => tracing::warn!(path = %path.display(), "invalid snippet seed (missing frontmatter)"),
                },
                Err(e) => tracing::warn!(path = %path.display(), error = %e, "failed to read snippet seed"),
            }
        }
        tracing::info!(count = snippets.len(), "loaded snippet seeds");
        snippets
    }

    /// Load the QoS classes from `seeds/qos_classes/classes.json`.
    pub fn load_qos_classes(&self) -> Vec<QosClassSeed> {
        let path = self.base_dir.join("qos_classes/classes.json");
        match std::fs::read_to_string(&path) {
            Ok(content) => match serde_json::from_str::<Vec<QosClassSeed>>(&content) {
                Ok(classes) => {
                    tracing::info!(count = classes.len(), "loaded QoS class seeds");
                    classes
                }
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "invalid QoS class seed");
                    Vec::new()
                }
            },
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "failed to read QoS class seed");
                Vec::new()
            }
        }
    }

    /// Load all client-config profiles from `seeds/client_profiles/*.json`.
    /// Builtin flag is forced to `true` on every loaded profile — admins can
    /// flip it to `false` per-tenant by overriding via the admin API.
    pub fn load_client_profiles(&self) -> Vec<ClientProfile> {
        let dir = self.base_dir.join("client_profiles");
        let mut profiles = Vec::new();
        for path in read_dir_sorted(&dir, "json") {
            match std::fs::read_to_string(&path) {
                Ok(content) => match serde_json::from_str::<ClientProfile>(&content) {
                    Ok(mut profile) => {
                        profile.builtin = true;
                        profiles.push(profile);
                    }
                    Err(e) => tracing::warn!(path = %path.display(), error = %e, "invalid client profile seed"),
                },
                Err(e) => tracing::warn!(path = %path.display(), error = %e, "failed to read client profile seed"),
            }
        }
        tracing::info!(count = profiles.len(), "loaded client profile seeds");
        profiles
    }

    /// Load the seeded destination lists from `seeds/destination_lists/*.json`,
    /// each entry canonicalised. A file that does not parse, or names an entry
    /// the destination syntax refuses, is skipped with a warning.
    pub fn load_destination_lists(&self) -> Vec<DestinationListSeed> {
        self.load_destination_lists_checked().0
    }

    /// The keys the shipped destination-list seeds hold — of each that reads,
    /// and the name of each file (a seed's file is named by its key), so a
    /// file that does not read still keeps its key from an admin's list.
    pub fn destination_list_keys(&self) -> Vec<String> {
        let dir = self.base_dir.join("destination_lists");
        let mut keys: Vec<String> = read_dir_sorted(&dir, "json")
            .iter()
            .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(str::to_string))
            .chain(self.load_destination_lists().into_iter().map(|s| s.key))
            .collect();
        keys.sort_unstable();
        keys.dedup();
        keys
    }

    /// [`Self::load_destination_lists`], and whether every seed file loaded —
    /// a prune of the lists the seed no longer ships may only read a complete
    /// load, or one broken file would delete its list in every tenant.
    pub fn load_destination_lists_checked(&self) -> (Vec<DestinationListSeed>, bool) {
        let dir = self.base_dir.join("destination_lists");
        let mut lists = Vec::new();
        let mut complete = true;
        for path in read_dir_sorted(&dir, "json") {
            let parsed = std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|c| serde_json::from_str::<DestinationListSeed>(&c).map_err(|e| e.to_string()))
                .and_then(|mut seed| {
                    let set = streamscope_client_templates::destination::DestinationSet::parse(&seed.entries)
                        .map_err(|e| e.to_string())?;
                    seed.entries = set.canonical();
                    Ok(seed)
                });
            match parsed {
                Ok(seed) => lists.push(seed),
                Err(e) => {
                    complete = false;
                    tracing::warn!(path = %path.display(), error = %e, "invalid destination list seed");
                }
            }
        }
        tracing::info!(count = lists.len(), "loaded destination list seeds");
        (lists, complete)
    }

    /// Load tool risk rules from `seeds/tool-policy/rules.json`.
    pub fn load_tool_rules(&self) -> Vec<serde_json::Value> {
        let path = self.base_dir.join("tool-policy/rules.json");
        match std::fs::read_to_string(&path) {
            Ok(content) => match serde_json::from_str::<Vec<serde_json::Value>>(&content) {
                Ok(rules) => {
                    tracing::info!(count = rules.len(), "loaded tool risk seeds");
                    rules
                }
                Err(e) => {
                    tracing::warn!(error = %e, "invalid tool risk seed");
                    Vec::new()
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "failed to read tool risk seed");
                Vec::new()
            }
        }
    }

    /// The ready-made tool profiles of `seeds/tool-policy/profiles.json`, each
    /// with every rule it holds. `None` when either file cannot be read or does
    /// not parse: a profile short of its blocks is never written.
    pub fn load_tool_profiles(&self) -> Option<Vec<ToolProfile>> {
        let path = self.base_dir.join("tool-policy/profiles.json");
        let seeds: Result<Vec<ToolProfileSeed>, String> = std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| e.to_string()));
        let base: Result<Vec<Rule>, String> = self
            .load_tool_rules()
            .into_iter()
            .map(|rule| serde_json::from_value(rule).map_err(|e| e.to_string()))
            .collect();
        let expanded = seeds.and_then(|seeds| {
            let base = base?;
            if base.is_empty() {
                return Err("no rule in rules.json".to_string());
            }
            tool_profile_seed::expand(&seeds, &base)
        });
        expanded
            .inspect_err(|e| tracing::error!(path = %path.display(), error = %e, "invalid tool profile seed"))
            .ok()
    }

    /// Load tool field profiles from the curated + machine-imported seed
    /// files (sorted alphabetically so load order is deterministic). Returns
    /// the merged array as raw `serde_json::Value` entries — the proxy-side
    /// `config_sync` deserialises each into a typed `FieldProfile` and skips
    /// malformed entries individually.
    pub fn load_tool_field_profiles(&self) -> Vec<serde_json::Value> {
        let dir = self.base_dir.join("tool-policy");
        let candidates = [
            "tool_field_profiles.json",
            "tool_field_profiles_mcp.json",
        ];
        let mut merged: Vec<serde_json::Value> = Vec::new();
        for name in candidates {
            let path = dir.join(name);
            if !path.exists() {
                continue;
            }
            match std::fs::read_to_string(&path) {
                Ok(content) => match serde_json::from_str::<Vec<serde_json::Value>>(&content) {
                    Ok(entries) => {
                        tracing::info!(
                            file = name,
                            count = entries.len(),
                            "loaded tool field profile seeds"
                        );
                        merged.extend(entries);
                    }
                    Err(e) => tracing::warn!(file = name, error = %e, "invalid tool field profile seed"),
                },
                Err(e) => tracing::warn!(file = name, error = %e, "failed to read tool field profile seed"),
            }
        }
        merged
    }
}

/// The set of stable rule ids in the builtin seed file. Cached once at
/// process start — the seed is source-shipped and static. Used by the
/// `/tool-rules` handlers to compute `is_builtin` per rule at response
/// time, and by `actions/reset` / seed-sync to know what "restore builtins"
/// means.
pub fn builtin_tool_rule_ids() -> &'static std::collections::HashSet<String> {
    static CACHE: std::sync::OnceLock<std::collections::HashSet<String>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        let loader = SeedLoader::new();
        loader
            .load_tool_rules()
            .iter()
            .filter_map(|r| r.get("id").and_then(|v| v.as_str()).map(String::from))
            .collect()
    })
}

/// The canonical provider catalog, loaded once from
/// `seeds/providers/providers.json`. The single source of provider identity/URL/
/// format data — the `Provider` enum is a discriminant only.
pub fn provider_catalog() -> &'static [ProviderSeed] {
    static CACHE: std::sync::OnceLock<Vec<ProviderSeed>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| SeedLoader::new().load_providers())
}

/// Resolve the provider seed row for a (possibly aliased) provider string.
/// Matches by **variant equality** through `Provider::from_str_relaxed` (so
/// `"gemini"`/`"azure"`/`"open_ai"` resolve to the concrete variant's row —
/// never via the enum's serde Display, which differs from the ecosystem keys);
/// an added OpenAI-compatible SaaS maps to `Custom` and is matched by exact key.
/// `icon_only` rows are never returned.
pub fn provider_seed_for(provider: &str) -> Option<&'static ProviderSeed> {
    use streamscope_core::config::model_map::Provider;
    let want = Provider::from_str_relaxed(provider);
    if matches!(want, Provider::Custom) {
        let key = provider.to_ascii_lowercase();
        provider_catalog().iter().find(|p| !p.icon_only && p.provider == key)
    } else {
        provider_catalog()
            .iter()
            .find(|p| !p.icon_only && Provider::from_str_relaxed(&p.provider) == want)
    }
}

/// Canonical default upstream base URL for a provider, or `None` for self-hosted
/// providers (and unknown ones). Replaces the former hardcoded `default_url()`.
pub fn provider_default_url(provider: &str) -> Option<String> {
    provider_seed_for(provider).and_then(|p| p.default_url.clone())
}

/// Native upstream API format a freshly-added upstream defaults to, or `None`
/// when the provider is unknown (caller falls back to `chat_completions`).
pub fn provider_default_api_format(provider: &str) -> Option<String> {
    provider_seed_for(provider).map(|p| p.default_api_format.clone())
}

/// Provider seed's chat-completions endpoint-path override, or `None` (the
/// canonical `/v1/chat/completions`). Populated for OpenAI-compatible providers
/// whose chat endpoint sits at a non-canonical sub-path (e.g. Writer `/chat`).
pub fn provider_chat_endpoint_path(provider: &str) -> Option<String> {
    provider_seed_for(provider).and_then(|p| p.chat_endpoint_path.clone())
}

/// Provider seed's transport, or `None` (a plain bearer-auth endpoint). Set for
/// providers whose endpoint is shaped differently, so choosing the provider
/// selects the right transport with no extra operator step.
pub fn provider_default_transport(provider: &str) -> Option<String> {
    provider_seed_for(provider).and_then(|p| p.default_transport.clone())
}

/// A single entry in `seeds/tool-policy/frameworks.json` — a reference to an
/// external security framework category (OWASP LLM Top-10, MITRE ATLAS, CWE)
/// that the framework-aware expert cites when proposing rules, and that the
/// UI uses to render context when an operator clicks a framework chip.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct SecurityFramework {
    /// Stable id, prefixed by framework family
    /// (`OWASP-LLM01`, `MITRE-ATLAS-AML-T0048`, `CWE-78`, …).
    pub id: String,
    /// Family name — `OWASP-LLM-TOP-10`, `MITRE-ATLAS`, `CWE`, `OWASP-ASI`, ….
    pub framework: String,
    pub version: String,
    pub title: String,
    pub summary: String,
    /// Short bullet-list of tool-risk patterns that typically map to this
    /// framework entry. Surfaced to the agent + the UI side-panel.
    #[serde(default)]
    pub tool_risk_hints: Vec<String>,
}

/// One entry in the canonical `tool_id` taxonomy shipped with the engine.
/// `seeds/tool-policy/tool_ids.json` is documentation + UI hint, not an
/// enforced enum — operators can introduce custom ids via the modal.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ToolIdEntry {
    pub id: String,
    pub category: String,
    pub description: String,
}

/// Load the canonical `tool_id` taxonomy from
/// `seeds/tool-policy/tool_ids.json`. Cached once at process start — the seed is
/// source-shipped and static. Gracefully returns an empty slice if the file is
/// missing or malformed (logged) so the UI degrades to a free-form input.
pub fn load_tool_ids() -> &'static [ToolIdEntry] {
    load_id_taxonomy("tool_ids.json", "tool_id")
}

/// Load the canonical `resource_id` taxonomy from
/// `seeds/tool-policy/resource_ids.json`. Same shape as [`load_tool_ids`] —
/// surfaced via `GET /api/v1/admin/resource-ids` for the rule editor's
/// autocomplete.
pub fn load_resource_ids() -> &'static [ToolIdEntry] {
    load_id_taxonomy("resource_ids.json", "resource_id")
}

/// Load the canonical `prompt_id` taxonomy from
/// `seeds/tool-policy/prompt_ids.json`. Surfaced via
/// `GET /api/v1/admin/prompt-ids`.
pub fn load_prompt_ids() -> &'static [ToolIdEntry] {
    load_id_taxonomy("prompt_ids.json", "prompt_id")
}

/// Shared loader for the three id taxonomies. Each variant has its own
/// `OnceLock` cache (the closure captures the filename) so cached values
/// don't bleed across taxonomies.
fn load_id_taxonomy(filename: &'static str, kind: &'static str) -> &'static [ToolIdEntry] {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    // OnceLock<HashMap> rather than a per-name macro to keep this concise;
    // first read populates, subsequent reads share.
    static CACHES: OnceLock<std::sync::Mutex<HashMap<&'static str, &'static [ToolIdEntry]>>> =
        OnceLock::new();
    let map = CACHES.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    {
        let guard = map.lock().expect("taxonomy cache mutex poisoned");
        if let Some(entries) = guard.get(filename) {
            return entries;
        }
    }
    let loader = SeedLoader::new();
    let path = loader.base_dir.join("tool-policy").join(filename);
    let entries: Vec<ToolIdEntry> = match std::fs::read_to_string(&path) {
        Ok(content) => match serde_json::from_str::<Vec<ToolIdEntry>>(&content) {
            Ok(entries) => {
                tracing::info!(count = entries.len(), kind, "loaded id taxonomy");
                entries
            }
            Err(e) => {
                tracing::warn!(error = %e, kind, "invalid id taxonomy seed — shipping empty taxonomy");
                Vec::new()
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, kind, "failed to read id taxonomy seed — shipping empty taxonomy");
            Vec::new()
        }
    };
    let leaked: &'static [ToolIdEntry] = Box::leak(entries.into_boxed_slice());
    let mut guard = map.lock().expect("taxonomy cache mutex poisoned");
    guard.entry(filename).or_insert(leaked);
    leaked
}

/// Load the security-framework knowledge pack from
/// `seeds/tool-policy/frameworks.json`. Cached once at process start — the seed
/// is source-shipped and static. Gracefully returns an empty slice if the
/// file is missing or malformed (logged) so the system degrades without
/// blocking agent runs.
pub fn load_security_frameworks() -> &'static [SecurityFramework] {
    static CACHE: std::sync::OnceLock<Vec<SecurityFramework>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        let loader = SeedLoader::new();
        let path = loader.base_dir.join("tool-policy/frameworks.json");
        match std::fs::read_to_string(&path) {
            Ok(content) => match serde_json::from_str::<Vec<SecurityFramework>>(&content) {
                Ok(entries) => {
                    tracing::info!(count = entries.len(), "loaded security framework pack");
                    entries
                }
                Err(e) => {
                    tracing::warn!(error = %e, "invalid security framework seed — shipping empty pack");
                    Vec::new()
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "failed to read security framework seed — shipping empty pack");
                Vec::new()
            }
        }
    })
}

/// How a provider-form field's value is produced when the OAuth-setup guide
/// renders. `redirect`/`homepage` are resolved client-side from tenant settings
/// (they can't be baked into a static seed); `literal`/`note` carry their text.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OauthFieldValue {
    /// The gateway's server-derived OAuth redirect/callback URI (copyable).
    Redirect,
    /// The gateway's public homepage URL (copyable).
    Homepage,
    /// A fixed suggested value, e.g. an app name (copyable).
    Literal { text: String },
    /// A non-copyable instruction, e.g. "leave unchecked".
    Note { text: String },
}

/// One row in a provider's OAuth-app registration form.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct OauthProviderField {
    /// The label the provider's console uses for this field.
    pub label: String,
    pub value: OauthFieldValue,
    /// Optional short clarifier shown under the field.
    #[serde(default)]
    pub hint: Option<String>,
}

/// A provider-specific recipe for hand-registering a per-user-OAuth MCP
/// upstream: which console to open, the fields it asks for and the value to
/// paste into each, ordered steps, and suggested scopes. Static help content
/// shipped in `seeds/mcp_servers/oauth_provider_recipes.json`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct OauthProviderRecipe {
    pub id: String,
    pub label: String,
    /// Hostname needles matched (as suffixes) against the upstream/issuer host
    /// to auto-detect the provider. Empty for the generic fallback recipe.
    #[serde(default)]
    pub host_patterns: Vec<String>,
    /// Deep link to the provider page that creates an OAuth app.
    #[serde(default)]
    pub console_url: Option<String>,
    /// Whether the provider advertises RFC 7591 dynamic client registration
    /// (i.e. whether "Register client automatically" is expected to work).
    pub supports_dcr: bool,
    pub fields: Vec<OauthProviderField>,
    pub steps: Vec<String>,
    #[serde(default)]
    pub suggested_scopes: Vec<String>,
}

/// Load the OAuth provider setup guides from
/// `seeds/mcp_servers/oauth_provider_recipes.json`. Cached once at process
/// start — the seed is source-shipped and static. Gracefully returns an empty
/// slice if the file is missing or malformed (logged) so the modal degrades to
/// its manual-entry fields without the guide.
pub fn load_oauth_provider_recipes() -> &'static [OauthProviderRecipe] {
    static CACHE: std::sync::OnceLock<Vec<OauthProviderRecipe>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        let loader = SeedLoader::new();
        let path = loader.base_dir.join("mcp_servers/oauth_provider_recipes.json");
        match std::fs::read_to_string(&path) {
            Ok(content) => match serde_json::from_str::<Vec<OauthProviderRecipe>>(&content) {
                Ok(entries) => {
                    tracing::info!(count = entries.len(), "loaded OAuth provider recipes");
                    entries
                }
                Err(e) => {
                    tracing::warn!(error = %e, "invalid OAuth provider recipe seed — shipping empty set");
                    Vec::new()
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "failed to read OAuth provider recipe seed — shipping empty set");
                Vec::new()
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

/// Parse `# key = "value"` metadata from a script header.
fn parse_script(raw: &str) -> Option<ScriptDef> {
    let mut name = String::new();
    let mut description = String::new();
    let mut phase = "request".to_string();
    let mut scope = "global".to_string();
    let mut priority = 100;
    let mut model_filter: Option<String> = None;
    let mut app_filter: Option<String> = None;
    let mut trigger_regex: Option<String> = None;
    let mut match_mode: Option<String> = None;
    let mut source_start = 0;

    for (i, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("# ") {
            if let Some((key, val)) = trimmed
                .trim_start_matches("# ")
                .split_once(" = ")
            {
                let val = val.trim_matches('"');
                match key {
                    "name" => name = val.to_string(),
                    "description" => description = val.to_string(),
                    "phase" => phase = val.to_string(),
                    "scope" => scope = val.to_string(),
                    "priority" => priority = val.parse().unwrap_or(100),
                    "model_filter" => model_filter = Some(val.to_string()),
                    "app_filter" => app_filter = Some(val.to_string()),
                    "trigger_regex" => trigger_regex = Some(val.to_string()),
                    "match_mode" => match_mode = Some(val.to_string()),
                    _ => {}
                }
            }
            source_start = i + 1;
        } else {
            // The first line that is no header ends it: a comment below belongs to the script.
            source_start += usize::from(trimmed.is_empty());
            break;
        }
    }

    if name.is_empty() {
        return None;
    }

    let source: String = raw.lines().skip(source_start).collect::<Vec<_>>().join("\n");

    Some(ScriptDef {
        name,
        description,
        source,
        phase,
        scope,
        priority,
        model_filter,
        app_filter,
        trigger_regex,
        match_mode,
    })
}

/// Parse YAML frontmatter from an expert `.txt` file.
///
/// Format:
/// ```text
/// ---
/// axis: security
/// description: Detects prompt injection...
/// input_types: [session]
/// output_types: [alert]
/// ---
///
/// <prompt content>
/// ```
fn parse_expert_frontmatter(content: &str) -> Option<ExpertSeed> {
    let (frontmatter, body) = split_frontmatter(content)?;

    let mut axis = String::new();
    let mut description = String::new();
    let mut input_types = Vec::new();
    let mut output_types = Vec::new();
    let mut merge_enabled = true;

    for line in frontmatter.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once(':') {
            let key = key.trim();
            let val = val.trim();
            match key {
                "axis" => axis = val.to_string(),
                "description" => description = val.to_string(),
                "input_types" => input_types = parse_yaml_list(val),
                "output_types" => output_types = parse_yaml_list(val),
                "merge" => merge_enabled = val != "false",
                _ => {}
            }
        }
    }

    if axis.is_empty() {
        return None;
    }

    // Validate input/output type values against the typed enums so unknown
    // entries surface at seed-load time instead of producing silent runtime
    // warnings later. We only warn (not abort) so a single malformed expert
    // doesn't stop the rest of the seed pack from loading.
    use crate::agent::experts::{ExpertInput, ExpertOutput};
    for raw in &input_types {
        if let Err(e) = raw.parse::<ExpertInput>() {
            tracing::warn!(axis = %axis, value = %raw, "invalid expert input_type in seed: {e}");
        }
    }
    for raw in &output_types {
        if let Err(e) = raw.parse::<ExpertOutput>() {
            tracing::warn!(axis = %axis, value = %raw, "invalid expert output_type in seed: {e}");
        }
    }

    Some(ExpertSeed {
        axis,
        description,
        raw_prompt: body.to_string(),
        input_types,
        output_types,
        merge_enabled,
    })
}

/// Parse YAML frontmatter from a snippet `.md` file.
fn parse_snippet_frontmatter(content: &str) -> Option<SnippetEntry> {
    let (frontmatter, body) = split_frontmatter(content)?;

    let mut key = String::new();
    let mut label = String::new();

    for line in frontmatter.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "key" => key = v.to_string(),
                "label" => label = v.to_string(),
                _ => {}
            }
        }
    }

    if key.is_empty() {
        return None;
    }

    Some(SnippetEntry {
        key,
        label,
        content: body.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Split content at YAML frontmatter delimiters (`---`).
/// Returns `(frontmatter_text, body_text)`.
fn split_frontmatter(content: &str) -> Option<(&str, &str)> {
    let content = content.trim_start();
    if !content.starts_with("---") {
        return None;
    }
    // Find the closing ---
    let after_first = &content[3..].trim_start_matches(['\r', '\n']);
    let closing = after_first.find("\n---")?;
    let frontmatter = &after_first[..closing];
    let body = &after_first[closing + 4..]; // skip \n---
    // Skip the rest of the closing --- line
    let body = body.trim_start_matches(|c: char| c != '\n');
    let body = body.trim_prefix('\n');
    Some((frontmatter, body))
}

/// Parse a simple YAML inline list: `[a, b, c]` → `vec!["a", "b", "c"]`.
fn parse_yaml_list(s: &str) -> Vec<String> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    s.split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// Collect every file under `dir`, recursively, into `out` (unsorted).
///
/// Errors propagate: a directory that cannot be walked must not silently
/// produce a short file list, since [`SeedLoader::content_stamp`] would then
/// hash a partial tree and could match across genuinely different seed sets.
fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_files_recursive(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

/// Read all files with the given extension from a directory, sorted by name.
fn read_dir_sorted(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        tracing::debug!(dir = %dir.display(), "seed directory not found, skipping");
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some(ext))
        .collect();
    paths.sort();
    paths
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "seed_loader_tests.rs"]
mod tests;
