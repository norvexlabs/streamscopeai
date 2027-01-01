//! Stable test placeholder dictionary used to validate template bodies
//! without a live tenant: admin save-time validation renders every edited
//! template against it, and the crate's seed test renders every shipped
//! profile against it. Values are chosen to be syntactically safe in every
//! format and to resolve every documented placeholder, so a body whose only
//! invalid syntax lives inside an `{{#each}}` block still fails fast (the
//! lists below are non-empty for exactly that reason).

use std::collections::BTreeMap;

use crate::render::{
    mcp_client_header_placeholder, mcp_header_item, mcp_local_server_item, Value, API_KEY_PLACEHOLDER, MCP_ITEM_ENABLED,
};
use crate::types::{
    bare_host_error, companion_project_path, ChannelId, ClientProfile, KeyDelivery, LocalMcpForm, McpDisabledForm,
    TemplateFormat, TemplateKind, VENDOR_URL_PREFIX,
};
use crate::RenderError;

/// Build the canonical validation placeholder map. Keep the key set in sync
/// with the server-side placeholder builder — every placeholder the server
/// can emit must resolve here, or admins could save templates that validate
/// but break at render time.
pub fn validation_placeholders() -> BTreeMap<String, Value> {
    let mut phs: BTreeMap<String, Value> = BTreeMap::new();
    // Stable test values — chosen to be syntactically safe in every format.
    let strs = [
        ("api_key", "<paste-your-api-key-here>"),
        ("api_key_name", "test-key"),
        ("api_key_prefix", "sk-test-1234"),
        ("tenant_slug", "acme"),
        ("tenant_name", "Acme"),
        ("provider_name", "anthropic"),
        ("provider_key", "streamscope_acme_anthropic"),
        ("provider_id", "00000000-0000-0000-0000-000000000000"),
        ("provider_icon", ""),
        ("model_alias", "claude-sonnet-4-5"),
        ("model_slot_default", "claude-sonnet-4-5"),
        ("model_slot_fast", "claude-haiku-4-5"),
        ("model_slot_plan", "claude-opus-4-8"),
        ("upstream_model", "claude-sonnet-4-5"),
        ("model_type", "text"),
        ("upstream_api_format", "anthropic_messages"),
        ("reasoning_effort", "medium"),
        ("base_url", "https://gw.example.com"),
        ("endpoint_chat_completions", "https://gw.example.com/v1/chat/completions"),
        ("endpoint_responses", "https://gw.example.com/v1/responses"),
        ("endpoint_anthropic_messages", "https://gw.example.com/v1/messages"),
        ("endpoint_gemini_generate", "https://gw.example.com/v1beta/models/x:generateContent"),
        ("endpoint_gemini_stream", "https://gw.example.com/v1beta/models/x:streamGenerateContent"),
    ];
    for (k, v) in strs {
        phs.insert(k.into(), Value::String(v.into()));
    }
    for k in [
        "supports_vision", "supports_reasoning", "supports_function_calling",
        "supports_caching", "supports_audio_input", "supports_audio_output",
        "supports_video_input", "supports_pdf_input", "supports_response_schema",
        "supports_system_messages", "client_reasoning",
    ] {
        phs.insert(k.into(), Value::Bool(true));
    }
    // Who decides reasoning: the client (above), so the gateway does not.
    phs.insert("gateway_reasoning".into(), Value::Bool(false));
    for k in ["context_window", "max_output_tokens", "client_context_window"] {
        phs.insert(k.into(), Value::Int(200_000));
    }
    phs.insert("slots_context_window".into(), Value::Int(200_000));
    phs.insert("slots_max_output_tokens".into(), Value::Int(50_000));
    // Whether the bound pass-through's transport is a sign-in backend
    // (`validate_profile` renders both values), and each vendor channel's URL
    // (the minimal pass drops it).
    phs.insert("sign_in".into(), Value::Bool(false));
    for channel in ChannelId::ALL {
        phs.insert(channel.placeholder(), Value::String(channel.url("https://gw.example.com", API_KEY_PLACEHOLDER)));
    }

    // Seed a representative `routes` list so `{{#each routes}}…{{/each}}`
    // bodies actually iterate at validation time.
    let mut item: BTreeMap<String, Value> = BTreeMap::new();
    item.insert("model_alias".into(), Value::String("claude-sonnet-4-5".into()));
    item.insert("upstream_model".into(), Value::String("claude-sonnet-4-5".into()));
    item.insert("upstream_api_format".into(), Value::String("anthropic_messages".into()));
    item.insert("base_url".into(), Value::String("https://gw.example.com/v1".into()));
    item.insert("context_window".into(), Value::Int(200_000));
    item.insert("max_output_tokens".into(), Value::Int(8192));
    for k in [
        "supports_vision", "supports_reasoning", "supports_function_calling",
        "supports_caching", "supports_audio_input", "supports_audio_output",
        "supports_video_input", "supports_pdf_input", "supports_response_schema",
        "supports_system_messages", "client_reasoning",
    ] {
        item.insert(k.into(), Value::Bool(true));
    }
    item.insert("gateway_reasoning".into(), Value::Bool(false));
    // Two DISTINCT aliases: a real routes list is one entry per alias, and a
    // keyed array's identities must be unique.
    let mut second = item.clone();
    second.insert("model_alias".into(), Value::String("claude-haiku-4-5".into()));
    second.insert("upstream_model".into(), Value::String("claude-haiku-4-5".into()));
    phs.insert("routes".into(), Value::List(vec![item, second]));

    // Seed two MCP servers so `{{#each mcp_servers}}` bodies actually iterate
    // at validation time — same rationale as the `routes` list above.
    phs.insert(
        "mcp_servers".into(),
        Value::List(vec![mcp_server_item("fs", true), mcp_server_item("web", true)]),
    );

    phs
}

/// The client header every validation MCP server declares beside the gateway
/// key: a header the user's client sends itself (a client-filled input).
pub const FIXTURE_CLIENT_HEADER: &str = "X-Client-Token";

/// One validation `mcp_servers[]` item, shaped as the server's placeholder
/// builder shapes it. `gateway_key` puts the gateway key's
/// `Authorization: Bearer …` first in `headers` — a static-key template on the
/// `/mcp/<slug>` mount; without it the list carries the client header only, as
/// for a spec-OAuth template, whose client signs in instead.
pub fn mcp_server_item(slug: &str, gateway_key: bool) -> BTreeMap<String, Value> {
    let mut m: BTreeMap<String, Value> = BTreeMap::new();
    m.insert("slug".into(), Value::String(slug.into()));
    m.insert("name".into(), Value::String(format!("{slug} server")));
    m.insert("description".into(), Value::String(format!("{slug} mcp")));
    m.insert(MCP_ITEM_ENABLED.into(), Value::Bool(true));
    m.insert(
        "url".into(),
        Value::String(format!("https://gw.example.com/mcp/{slug}")),
    );
    // DELIBERATELY NOT `API_KEY_PLACEHOLDER`, which is what production
    // gateway mode actually puts here and in the gateway header. The
    // divergence is load-bearing: it is the only thing that lets a single
    // substring test tell the GATEWAY credential apart from an MCP key nested
    // inside an `{{#each mcp_servers}}` block, which is what both delivery
    // rules in `validate_profile` turn on. Aligning this with production would
    // silently gut them.
    let key = format!("<paste-your-{slug}-mcp-key-here>");
    let mut headers = Vec::new();
    if gateway_key {
        headers.push(mcp_header_item("Authorization", format!("Bearer {key}")));
    }
    headers.push(mcp_header_item(
        FIXTURE_CLIENT_HEADER,
        mcp_client_header_placeholder(slug, FIXTURE_CLIENT_HEADER),
    ));
    m.insert("api_key".into(), Value::String(key));
    m.insert("headers".into(), Value::List(headers));
    m.insert("fwd_prefix".into(), Value::String("https://gw.example.com/fwd/".into()));
    m.insert(
        "transport_hint".into(),
        Value::String("streamable_http".into()),
    );
    m.insert(
        "oauth_authorize_url".into(),
        Value::String(format!("https://gw.example.com/mcp/{slug}/oauth/authorize")),
    );
    // The `/mcp/<slug>` mount: `true` is the `/fwd/{key}/mcp/<slug>` one, which
    // a server whose client sends its own `Authorization` is reached on.
    m.insert("forward_auth".into(), Value::Bool(false));
    m.insert(
        "auth_mode".into(),
        Value::String(if gateway_key { "static" } else { "spec_oauth" }.into()),
    );
    m
}

/// The command of the validation local MCP server: a string no gateway item
/// and no template text holds, so its presence in a render is the local form
/// having written it.
pub const FIXTURE_LOCAL_COMMAND: &str = "fixture-local-mcp-runner";

/// The validation local MCP server, shaped as the server's placeholder builder
/// shapes one: arguments that need escaping in every format, arguments and a
/// value that read as a number or a boolean and must stay strings (`--port
/// 8080`, `--python 3.12`, `DEBUG=true`), and one variable left for the
/// developer.
pub fn mcp_local_item(slug: &str) -> BTreeMap<String, Value> {
    mcp_local_server_item(
        slug,
        &format!("{slug} server"),
        Some(&format!("{slug} local mcp")),
        FIXTURE_LOCAL_COMMAND,
        &[
            "-y".to_string(),
            "@scope/pkg@1.0.0".to_string(),
            "a \"quoted\" arg".to_string(),
            "--port".to_string(),
            "8080".to_string(),
            "--python".to_string(),
            "3.12".to_string(),
        ],
        &[
            ("LOG_LEVEL".to_string(), Some("info".to_string())),
            ("DEBUG".to_string(), Some("true".to_string())),
            ("API_TOKEN".to_string(), None),
        ],
    )
}

/// The validation placeholders a template is rendered with: the shared map,
/// plus — for a template that declares a local form, as the server merges a
/// local server only into such a template — one local MCP server appended to
/// `mcp_servers`.
pub fn validation_placeholders_for(template: &crate::types::ClientProfileTemplate) -> BTreeMap<String, Value> {
    let mut phs = validation_placeholders();
    append_local(&mut phs, template.local_mcp);
    phs
}

fn append_local(phs: &mut BTreeMap<String, Value>, form: LocalMcpForm) {
    if form.is_none() {
        return;
    }
    if let Some(Value::List(servers)) = phs.get_mut("mcp_servers")
        && !servers.is_empty()
    {
        servers.push(mcp_local_item("localfs"));
    }
}

/// `phs` with the `mcp_servers[]` item `slug` handed OFF.
pub fn with_server_off(phs: &BTreeMap<String, Value>, slug: &str) -> BTreeMap<String, Value> {
    let mut off = phs.clone();
    if let Some(Value::List(servers)) = off.get_mut("mcp_servers") {
        for item in servers.iter_mut() {
            if matches!(item.get("slug"), Some(Value::String(s)) if s == slug) {
                item.insert(MCP_ITEM_ENABLED.into(), Value::Bool(false));
            }
        }
    }
    off
}

/// What a render of `tmpl` writes: its body, every companion with a path, in
/// order, and what `ssai run` gives — never a printed step.
fn written_files(tmpl: &crate::types::ClientProfileTemplate, phs: &BTreeMap<String, Value>) -> Result<Vec<String>, RenderError> {
    let mut out = vec![crate::render::render(&tmpl.body, tmpl.format, phs)?];
    out.extend(
        crate::companions::companion_files(tmpl, phs)?
            .into_iter()
            .filter(|c| c.path.is_some() || c.project_path.is_some())
            .map(|c| c.body),
    );
    out.push(serde_json::Value::Object(crate::run_mcp::rendered(tmpl, phs)?).to_string());
    Ok(out)
}

/// The fixture's number-looking arguments and boolean-looking environment
/// value, as a YAML document must NOT hold them: the number 8080 or 3.12
/// anywhere, or a non-string under the key `DEBUG`. `None` when the document
/// holds neither.
fn retyped_local_value(doc: &yaml_serde::Value) -> Option<&'static str> {
    use yaml_serde::Value as Y;
    match doc {
        Y::Number(n) if n.as_f64().is_some_and(|f| f == 8080.0 || f == 3.12) => Some("argument"),
        Y::Sequence(items) => items.iter().find_map(retyped_local_value),
        Y::Mapping(map) => map.iter().find_map(|(k, v)| {
            if k.as_str() == Some("DEBUG") && !v.is_string() {
                return Some("environment value");
            }
            retyped_local_value(k).or_else(|| retyped_local_value(v))
        }),
        _ => None,
    }
}

/// Drop the optional, server-omittable placeholders (`context_window`,
/// `reasoning_effort`, and the vendor channel URLs) from the top-level map AND every `routes` item, so the
/// validation exercises the `{{#if …}}`-absent branch of each template — a
/// self-hosted route resolves none of these, and a body that renders broken
/// config when they're missing must fail at build time, not in the field.
fn strip_optional_fields(phs: &mut BTreeMap<String, Value>) {
    for k in ["context_window", "slots_context_window", "slots_max_output_tokens", "reasoning_effort"] {
        phs.remove(k);
    }
    for channel in ChannelId::ALL {
        phs.remove(&channel.placeholder());
    }
    if let Some(Value::List(routes)) = phs.get_mut("routes") {
        for item in routes.iter_mut() {
            item.remove("context_window");
            item.remove("reasoning_effort");
        }
    }
}

/// Why a profile is not savable. Render failures are reported before the
/// delivery rules, so an unparseable body is never misreported as a delivery
/// problem.
#[derive(Debug, thiserror::Error)]
pub enum ProfileInvalid {
    /// A body, instructions block, or companion body failed to render, or
    /// produced invalid output for its declared format.
    #[error("template '{title}' failed validation: {error}")]
    Render { title: String, error: RenderError },
    /// An LLM-bearing template renders a config with the gateway key nowhere
    /// in it and no companion carries one — nor, for a print-only snippet, an
    /// LLM-bearing sibling.
    #[error(
        "template '{title}' renders an LLM config with no API key in it — add \
         {{{{api_key}}}} to the body, add a companion file that carries it, or set \
         key_delivery = \"environment\" if the tool reads the key from the shell"
    )]
    KeyUnreachable { title: String },
    /// A non-LLM template declares a companion carrying the GATEWAY key. That
    /// placeholder is never populated for such a render, so the file would
    /// land with an empty credential.
    #[error(
        "template '{title}' companion '{path}' uses the gateway key, but this template's \
         kind never resolves one — the file would be written with an empty credential"
    )]
    CompanionOutOfScope { title: String, path: String },
    /// A companion path the CLI would refuse, or should never be asked, to
    /// write. Checked here rather than at the write so a seed diff and an
    /// admin save both see it.
    #[error("template '{title}' companion path '{path}' is invalid: {reason}")]
    CompanionPathInvalid {
        title: String,
        path: String,
        reason: &'static str,
    },
    /// A declared keyed array the CLI could not merge entry by entry: the
    /// declaration itself is malformed, or a render puts something there that
    /// is not an array of objects each carrying a unique string identity.
    #[error("template '{title}' keyed array '{pointer}' is invalid: {reason}")]
    KeyedArrayInvalid {
        title: String,
        pointer: String,
        reason: String,
    },
    /// A template declares a local MCP form and a render handed a local server
    /// writes its command nowhere: the developer would be told the server is
    /// configured and find nothing.
    #[error(
        "template '{title}' declares local_mcp = \"{form}\" but a render with a local MCP server \
         writes its command nowhere — write it inside {{{{#each mcp_servers}}}} under {{{{#if local}}}}, \
         or remove the declaration"
    )]
    LocalMcpUnwritten { title: String, form: &'static str },
    /// A YAML template writes a local MCP server's argument or environment
    /// value where YAML reads it as a number or a boolean: `--port 8080` would
    /// reach the client as the integer 8080.
    #[error(
        "template '{title}' writes a local MCP server's {what} in a bare YAML position, where it is \
         read as a number or a boolean instead of a string — write it with {{{{quoted value}}}}"
    )]
    LocalMcpValueRetyped { title: String, what: &'static str },
    /// A template declares its local MCP form project-only and writes a local
    /// server outside a project too.
    #[error(
        "template '{title}' declares local_mcp = \"project\" but writes a local MCP server outside a \
         project scope — declare \"config\", or skip local items there with {{{{#unless local}}}}"
    )]
    LocalMcpOutsideProject { title: String },
    /// A template declares a way to write an MCP server off, and a render
    /// handed a server off writes it as it writes one handed on — in a scope
    /// the form names: the developer would be told it is off and find it on.
    #[error(
        "template '{title}' declares mcp_disabled = \"{form}\" but writes an MCP server handed off \
         ({server}) exactly as one handed on — write the client's off form under {{{{#unless enabled}}}}, \
         or remove the declaration"
    )]
    McpDisabledUnwritten { title: String, form: &'static str, server: &'static str },
    /// A template writes an MCP server handed off differently from one handed
    /// on, where it declares no way to: the server would never hand it one
    /// off there, so the form is dead, or the declaration is missing.
    #[error(
        "template '{title}' writes an MCP server handed off differently {scope}, but declares no off form \
         there — declare mcp_disabled, or write nothing that reads `enabled`"
    )]
    McpDisabledUndeclared { title: String, scope: &'static str },
    /// A template uses a vendor channel placeholder naming no channel the
    /// gateway serves: it would render empty.
    #[error(
        "template '{title}' uses {{{{vendor_url_{channel}}}}}, and the gateway serves no vendor channel \"{channel}\""
    )]
    VendorChannelUnknown { title: String, channel: String },
    /// A template uses a vendor channel it does not declare: the server hands
    /// a template only the channels it declares, so it would render empty.
    #[error(
        "template '{title}' uses {{{{vendor_url_{channel}}}}} without declaring it — add \"{channel}\" to its vendor_channels"
    )]
    VendorChannelUndeclared { title: String, channel: String },
    /// A host the profile's vendor traffic names is not a bare host name.
    #[error("vendor traffic host '{host}' is invalid: {reason}")]
    VendorHostInvalid { host: String, reason: &'static str },
}

/// What one template hands the user, observed on a real render rather than by
/// reading its source. Recorded on the gateway-mode pass only — see
/// [`validate_profile`].
#[derive(Default, Clone, Copy)]
struct Delivered {
    body: bool,
    instructions: bool,
    companion: bool,
}

impl Delivered {
    /// Whether a render of this template puts the gateway key in the user's
    /// hands. `Instructions` templates count their prose because prose is that
    /// template's whole deliverable (Cursor's settings-panel walkthrough).
    fn delivers(self, kind: TemplateKind) -> bool {
        self.body
            || self.companion
            || (matches!(kind, TemplateKind::Instructions) && self.instructions)
    }

    /// Keep only what BOTH passes delivered — a channel that carries the key
    /// on one optional-field shape and not the other does not deliver.
    fn and(self, other: Self) -> Self {
        Self {
            body: self.body && other.body,
            instructions: self.instructions && other.instructions,
            companion: self.companion && other.companion,
        }
    }
}

/// Why the CLI could not merge the array at `pointer` of this rendered `body`
/// entry by entry, keyed by `key` — `None` when it can. Checked on a RENDER
/// because what sits at the pointer is decided by the template's data, not its
/// source. An absent or null value is fine: the render then contributes no
/// entries, and the ones it wrote before are removed.
fn keyed_array_error(format: TemplateFormat, body: &str, pointer: &str, key: &str) -> Option<String> {
    if !pointer.starts_with('/') {
        return Some("must be a JSON pointer, e.g. `/models`".into());
    }
    if key.trim().is_empty() {
        return Some("names no identity field".into());
    }
    if key == crate::types::STRING_ENTRIES && matches!(format, TemplateFormat::Toml) {
        return Some("a TOML array of strings cannot be merged entry by entry".into());
    }
    // An unreadable render is refused here too, not waved through: the CLI's
    // writer parses the same body and would fail on every provision.
    let parsed: Option<serde_json::Value> = match format {
        TemplateFormat::Json => serde_json::from_str(body).ok(),
        TemplateFormat::Yaml => yaml_serde::from_str::<yaml_serde::Value>(body)
            .ok()
            .and_then(|v| serde_json::to_value(v).ok()),
        TemplateFormat::Toml => toml::from_str::<toml::Table>(body)
            .ok()
            .and_then(|v| serde_json::to_value(v).ok()),
        TemplateFormat::Shell | TemplateFormat::Text => {
            return Some(format!("a {format:?} file has no arrays to merge"));
        }
    };
    let Some(doc) = parsed else {
        return Some(format!("the render does not parse as {format:?}"));
    };
    let entries = match doc.pointer(pointer) {
        None | Some(serde_json::Value::Null) => return None,
        Some(serde_json::Value::Array(entries)) => entries,
        Some(_) => return Some("the render puts something other than an array there".into()),
    };
    // A scalar identifies an entry — a numeric-looking alias parses as a
    // number — as the CLI's writers read it.
    let mut seen: Vec<String> = Vec::new();
    for entry in entries {
        let Some(id) = crate::types::keyed_entry_identity(entry, key) else {
            return Some(if key == crate::types::STRING_ENTRIES {
                "an entry is not a string".into()
            } else {
                format!("an entry has no `{key}` to identify it by")
            });
        };
        if seen.contains(&id) {
            return Some(format!("two entries share `{key}` = {id:?}"));
        }
        seen.push(id);
    }
    None
}

/// Reject a companion path the CLI must never be handed. `path` is a literal
/// (never rendered), so this is decidable here.
fn companion_path_error(path: &str) -> Option<&'static str> {
    if path.trim().is_empty() {
        return Some("empty");
    }
    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return Some("contains a `..` segment");
    }
    None
}

/// A declared project-scope path is relative to the project root and stays
/// under it.
fn companion_project_path_error(path: &str) -> Option<&'static str> {
    if path.trim().is_empty() {
        return Some("empty project path");
    }
    if path.trim() != path {
        return Some("project path starts or ends with a space");
    }
    if path.starts_with(['/', '\\', '~']) || path.chars().nth(1) == Some(':') {
        return Some("project path is not relative to the project");
    }
    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return Some("project path contains a `..` segment");
    }
    if path.ends_with(['/', '\\']) || path.split(['/', '\\']).all(|seg| seg.is_empty() || seg == ".") {
        return Some("project path names a folder, not a file");
    }
    None
}

/// The vendor channel names a template's text uses (`vendor_url_<name>`), in
/// any spelling a placeholder can take (`{{ vendor_url_x }}`, `{{../vendor_url_x}}`):
/// read from the source, since a renderer resolves an unknown name to nothing
/// rather than failing. Body, instructions and every companion's text.
fn vendor_channel_names(tmpl: &crate::types::ClientProfileTemplate) -> Vec<String> {
    let texts = [tmpl.body.as_str(), tmpl.instructions.as_deref().unwrap_or_default()]
        .into_iter()
        .chain(tmpl.companions.iter().flat_map(|c| [c.body.as_str(), c.instructions.as_str(), c.title.as_str()]));
    let mut names = Vec::new();
    for text in texts {
        let mut rest = text;
        while let Some(at) = rest.find(VENDOR_URL_PREFIX) {
            let after = &rest[at + VENDOR_URL_PREFIX.len()..];
            let len = after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(after.len());
            names.push(after[..len].to_string());
            rest = &after[len..];
        }
    }
    names
}

/// The profile's vendor declarations hold: every vendor channel a template
/// uses is one of the closed set and declared by that template (else the
/// server would hand it no URL, and the client's side traffic would go
/// wherever its default points), and every host the profile names is a bare
/// host name with a port.
fn vendor_declarations_error(profile: &ClientProfile) -> Result<(), ProfileInvalid> {
    for tmpl in &profile.templates {
        for name in vendor_channel_names(tmpl) {
            match ChannelId::from_name(&name) {
                None => return Err(ProfileInvalid::VendorChannelUnknown { title: tmpl.title.clone(), channel: name }),
                Some(channel) if !tmpl.vendor_channels.contains(&channel) => {
                    return Err(ProfileInvalid::VendorChannelUndeclared { title: tmpl.title.clone(), channel: name });
                }
                Some(_) => {}
            }
        }
    }
    let traffic = &profile.vendor_traffic;
    let hosts = traffic
        .direct_hosts
        .iter()
        .map(|d| (d.host.as_str(), Some(d.port)))
        .chain(traffic.known_destinations.iter().map(|k| (k.host.as_str(), None)));
    for (host, port) in hosts {
        let reason = bare_host_error(host).or((port == Some(0)).then_some("has port 0"));
        if let Some(reason) = reason {
            return Err(ProfileInvalid::VendorHostInvalid { host: host.to_string(), reason });
        }
    }
    Ok(())
}

/// Validate a profile: every template — body, instructions and companions —
/// renders cleanly for its declared format, and every LLM-bearing template can
/// actually put the gateway key in the user's hands.
///
/// Rendering runs across the matrix of:
///   * `forward_auth` — gateway (`false`) and BYOK host-only (`true`), so a
///     `{{#unless forward_auth}}` block stays valid in either branch;
///   * optional-field presence — full placeholders AND the minimal set with the
///     optional fields stripped and no MCP server selected, so a body that
///     breaks when a route omits `context_window` / `reasoning_effort`, or
///     when a run wires no MCP server, fails here.
///
/// The two delivery rules read the **rendered** output of the gateway-mode
/// passes — the full-placeholder one AND the minimal one, which wires no MCP
/// server — never the template source. Two reasons, both of
/// which have bitten:
///   * a raw `contains("{{api_key}}")` cannot tell a gateway key from a
///     per-server MCP bearer nested in `{{#each mcp_servers}}` — gemini-cli's
///     LLM template carries only the latter, so a source scan passes it while
///     a render with no MCP servers selected delivers nothing at all;
///   * a source scan also misses `{{ api_key }}`, `{{{api_key}}}` and
///     `{{../api_key}}`, reading each as "does not deliver".
///
/// Gateway mode specifically: under BYOK the sentinel is embedded in
/// `base_url` (`/fwd/<sentinel>/v1`), so any body mentioning `{{base_url}}`
/// would "deliver" trivially and the rule would be vacuous.
pub fn validate_profile(profile: &ClientProfile) -> Result<(), ProfileInvalid> {
    vendor_declarations_error(profile)?;
    // `None` until the first gateway pass fills it; later gateway passes AND
    // into it, so a template counts as delivering only where it delivers on
    // EVERY optional-field shape. A key reachable only under
    // `{{#if context_window}}` is not delivered by a self-hosted route that
    // resolves none of those fields — which is the shape `strip_optional_fields`
    // exists to exercise.
    let mut delivered: Vec<Option<Delivered>> = vec![None; profile.templates.len()];

    // `project_scope` is a third axis: a body that is broken only in its
    // project-local branch must fail here, not on a user's `--local` run.
    // `sign_in` is a fourth, under BYOK only (the server sets it only for a
    // forward key bound to a sign-in backend): a body broken only in its
    // sign-in branch must fail here too.
    let passes = [false, true].into_iter().flat_map(|f| {
        [false, true].into_iter().flat_map(move |m| {
            [false, true].into_iter().flat_map(move |p| [false, true].map(move |s| (f, m, p, s)))
        })
    });
    let passes = passes.filter(|&(forward_auth, _, _, sign_in)| forward_auth || !sign_in);
    for (forward_auth, minimal, project_scope, sign_in) in passes {
        let mut phs = validation_placeholders();
        phs.insert("sign_in".into(), Value::Bool(sign_in));
        if minimal {
            strip_optional_fields(&mut phs);
            // A key reached only through an MCP server's loop
            // (`{{../api_key}}` inside `{{#each mcp_servers}}`) is not
            // delivered by a run that wires none.
            phs.insert("mcp_servers".into(), Value::List(Vec::new()));
        }
        phs.insert("forward_auth".into(), Value::Bool(forward_auth));
        phs.insert(crate::render::PROJECT_SCOPE.into(), Value::Bool(project_scope));
        // Delivery is read on the gateway passes only: under BYOK the
        // sentinel rides `base_url` (`/fwd/<sentinel>/v1`), so any body
        // mentioning `{{base_url}}` would "deliver" and the rule would be
        // vacuous.
        let observing = !forward_auth;

        for (i, tmpl) in profile.templates.iter().enumerate() {
            let fail = |error: RenderError| ProfileInvalid::Render {
                title: tmpl.title.clone(),
                error,
            };
            // A template that declares a local form is rendered with a local
            // server beside the gateway's (the minimal pass wires none).
            let with_local;
            let phs = if tmpl.local_mcp.is_none() {
                &phs
            } else {
                with_local = {
                    let mut p = phs.clone();
                    append_local(&mut p, tmpl.local_mcp);
                    p
                };
                &with_local
            };
            let body = crate::render::render(&tmpl.body, tmpl.format, phs).map_err(fail)?;
            let instructions = match tmpl.instructions.as_deref() {
                Some(text) => crate::render::render(text, TemplateFormat::Text, phs)
                    .map_err(fail)?,
                None => String::new(),
            };
            let companions =
                crate::companions::companion_files(tmpl, phs).map_err(fail)?;
            crate::run_mcp::rendered(tmpl, phs).map_err(fail)?;

            // The branches for a workspace that asks for the sandbox: broken only
            // there, a template would fail at that workspace's provisioning.
            if observing {
                for enforced in [false, true] {
                    let mut asked = phs.clone();
                    crate::render::set_run_keys(&mut asked, true, enforced, "00000000-0000-0000-0000-000000000000");
                    crate::render::render(&tmpl.body, tmpl.format, &asked).map_err(fail)?;
                    crate::companions::companion_files(tmpl, &asked).map_err(fail)?;
                    crate::run_mcp::rendered(tmpl, &asked).map_err(fail)?;
                }
            }

            // A local server may be the only one selected: the same template
            // must render valid output with no gateway server before it (a
            // separator written for "the next gateway item" breaks only then).
            if !minimal && !tmpl.local_mcp.is_none() {
                let mut local_only = phs.clone();
                local_only.insert("mcp_servers".into(), Value::List(vec![mcp_local_item("localfs")]));
                crate::render::render(&tmpl.body, tmpl.format, &local_only).map_err(fail)?;
                crate::companions::companion_files(tmpl, &local_only).map_err(fail)?;
            }

            // A local server's arguments and values are strings, whatever
            // they read as. In YAML a bare position would retype the
            // fixture's `8080`, `3.12` and `true`.
            if !minimal && !tmpl.local_mcp.is_none() {
                let yaml_docs = std::iter::once((tmpl.format, body.as_str()))
                    .chain(companions.iter().map(|c| (c.format, c.body.as_str())))
                    .filter(|(format, _)| *format == TemplateFormat::Yaml);
                for (_, text) in yaml_docs {
                    if let Ok(doc) = yaml_serde::from_str::<yaml_serde::Value>(text)
                        && let Some(what) = retyped_local_value(&doc)
                    {
                        return Err(ProfileInvalid::LocalMcpValueRetyped { title: tmpl.title.clone(), what });
                    }
                }
            }

            // The declared local form is a claim about the render: a local
            // server's command lands in a file the CLI writes (the body, or a
            // companion with a path) in every scope the form names, and in no
            // file outside them.
            if !minimal && !tmpl.local_mcp.is_none() {
                let written = body.contains(FIXTURE_LOCAL_COMMAND)
                    || companions
                        .iter()
                        .filter(|c| c.path.is_some() || c.project_path.is_some())
                        .any(|c| c.body.contains(FIXTURE_LOCAL_COMMAND));
                let anywhere = written || companions.iter().any(|c| c.body.contains(FIXTURE_LOCAL_COMMAND));
                match (tmpl.local_mcp, project_scope) {
                    (LocalMcpForm::Config, _) | (LocalMcpForm::Project, true) if !written => {
                        return Err(ProfileInvalid::LocalMcpUnwritten {
                            title: tmpl.title.clone(),
                            form: if tmpl.local_mcp == LocalMcpForm::Config { "config" } else { "project" },
                        });
                    }
                    (LocalMcpForm::Project, false) if anywhere => {
                        return Err(ProfileInvalid::LocalMcpOutsideProject { title: tmpl.title.clone() });
                    }
                    _ => {}
                }
            }

            // The declared off form is a claim about the render: a server
            // handed off is written differently from one handed on wherever
            // the form names (a gateway server, and a local one where the
            // template writes it), and alike everywhere else. No part of a
            // template without a project form is written in a project.
            if !minimal && !(project_scope && tmpl.project_filename.is_none()) {
                let on = written_files(tmpl, phs).map_err(fail)?;
                let off = |slug| written_files(tmpl, &with_server_off(phs, slug)).map_err(fail);
                let expects = tmpl.mcp_disabled.writes_off(project_scope);
                let form = match tmpl.mcp_disabled {
                    McpDisabledForm::None => "none",
                    McpDisabledForm::Member => "member",
                    McpDisabledForm::List => "list",
                    McpDisabledForm::Project => "project",
                };
                let local_here = match tmpl.local_mcp {
                    LocalMcpForm::None => false,
                    LocalMcpForm::Config => true,
                    LocalMcpForm::Project => project_scope,
                };
                let mut probes = vec![("fs", "a gateway server")];
                if local_here {
                    probes.push(("localfs", "a local server"));
                }
                for (slug, server) in probes {
                    let differs = off(slug)? != on;
                    if expects && !differs {
                        return Err(ProfileInvalid::McpDisabledUnwritten { title: tmpl.title.clone(), form, server });
                    }
                    if !expects && differs {
                        return Err(ProfileInvalid::McpDisabledUndeclared {
                            title: tmpl.title.clone(),
                            scope: if project_scope { "in a project" } else { "outside a project" },
                        });
                    }
                }
            }

            if observing {
                let seen = Delivered {
                    body: body.contains(API_KEY_PLACEHOLDER),
                    instructions: instructions.contains(API_KEY_PLACEHOLDER),
                    // A step (no path) is printed, never written: it
                    // delivers no key to the config the CLI writes.
                    companion: companions
                        .iter()
                        .filter(|c| c.path.is_some() || c.project_path.is_some())
                        .any(|c| c.body.contains(API_KEY_PLACEHOLDER)),
                };
                delivered[i] = Some(match delivered[i] {
                    None => seen,
                    Some(prev) => prev.and(seen),
                });
            }

            for (pointer, key) in &tmpl.keyed_arrays {
                if let Some(reason) = keyed_array_error(tmpl.format, &body, pointer, key) {
                    return Err(ProfileInvalid::KeyedArrayInvalid {
                        title: tmpl.title.clone(),
                        pointer: pointer.clone(),
                        reason,
                    });
                }
            }
            for c in &companions {
                for (pointer, key) in &c.keyed_arrays {
                    if let Some(reason) = keyed_array_error(c.format, &c.body, pointer, key) {
                        return Err(ProfileInvalid::KeyedArrayInvalid {
                            title: format!("{} · {}", tmpl.title, c.title),
                            pointer: pointer.clone(),
                            reason,
                        });
                    }
                }
            }

            // Path and scope are pass-independent claims, checked on every
            // pass so a sentinel that only appears in one branch cannot
            // slip past.
            for (n, declared) in tmpl.companions.iter().enumerate() {
                let path_error = declared
                    .path
                    .as_deref()
                    .and_then(|path| companion_path_error(path).map(|reason| (path, reason)))
                    .or_else(|| {
                        let project = declared.project_path.as_deref()?;
                        let reason = if tmpl.project_filename.is_none() {
                            // The CLI writes no part of this template in a project.
                            Some("the template has no project form to place it in")
                        } else {
                            companion_project_path_error(project)
                        };
                        reason.map(|reason| (project, reason))
                    });
                if let Some((path, reason)) = path_error {
                    return Err(ProfileInvalid::CompanionPathInvalid {
                        title: tmpl.title.clone(),
                        path: path.to_string(),
                        reason,
                    });
                }
                // One file written twice: the CLI refuses the whole setup
                // ("writes … twice"). Paths are compared as the CLI places
                // them — untrimmed, component by component, a `.` component
                // ignored (`~/a//b`, `~/a/./b` and `./a` under a root are one
                // file each) — in both scopes: globally beside the template's
                // own `~/` file (a bare name is placed per platform, a
                // resolution not repeated here), and in a project, where a
                // companion moves under the project root
                // (`companion_project_path`) beside `project_filename`. The
                // CLI also resolves symlinks on the user's disk; no check here
                // can. A snippet (no path at all) is written nowhere.
                let as_path = |p: &str| -> std::path::PathBuf {
                    std::path::Path::new(p)
                        .components()
                        .filter(|c| !matches!(c, std::path::Component::CurDir))
                        .collect()
                };
                let path = declared.path.as_deref().map(as_path);
                let own = tmpl.filename.as_deref().filter(|f| f.starts_with("~/")).map(as_path);
                let in_project = |c: &crate::types::CompanionTemplate| {
                    companion_project_path(c.path.as_deref(), c.project_path.as_deref()).map(as_path)
                };
                let here = in_project(declared);
                let project_own = tmpl.project_filename.as_deref().map(as_path);
                let clash = (path.is_some() && own == path)
                    || (here.is_some() && here == project_own)
                    || tmpl.companions[..n].iter().any(|prev| {
                        (path.is_some() && prev.path.as_deref().map(as_path) == path)
                            || (here.is_some() && in_project(prev) == here)
                    });
                if clash {
                    return Err(ProfileInvalid::CompanionPathInvalid {
                        title: tmpl.title.clone(),
                        path: declared.path.clone().or_else(|| declared.project_path.clone()).unwrap_or_default(),
                        reason: "names a file the template already writes",
                    });
                }
            }
            // Rule B — an MCP-only template's companions never carry the
            // gateway key: a checked property of the data, not a branch in
            // `companion_files`.
            for c in &companions {
                if !tmpl.kind.needs_llm() && c.body.contains(API_KEY_PLACEHOLDER) {
                    return Err(ProfileInvalid::CompanionOutOfScope {
                        title: tmpl.title.clone(),
                        path: c.path.clone().unwrap_or_else(|| c.title.clone()),
                    });
                }
            }
        }
    }

    // Rule A — key deliverability. A template that writes a file must deliver
    // the key itself: the CLI writes that file and nothing else, so a key
    // shown only by a sibling never reaches it. A print-only snippet may lean
    // on an LLM-bearing sibling, since the Quickstart shows them side by side.
    let delivers = |t: &crate::types::ClientProfileTemplate, d: Option<Delivered>| {
        d.is_some_and(|d| d.delivers(t.kind))
    };
    let a_sibling_delivers = profile
        .templates
        .iter()
        .zip(&delivered)
        .any(|(t, d)| t.kind.needs_llm() && delivers(t, *d));

    for (tmpl, d) in profile.templates.iter().zip(&delivered) {
        if !tmpl.kind.needs_llm() || matches!(tmpl.key_delivery, KeyDelivery::Environment) {
            continue;
        }
        if !delivers(tmpl, *d) && (tmpl.filename.is_some() || !a_sibling_delivers) {
            return Err(ProfileInvalid::KeyUnreachable {
                title: tmpl.title.clone(),
            });
        }
    }

    Ok(())
}

#[cfg(test)]
#[path = "fixture_tests.rs"]
mod tests;
