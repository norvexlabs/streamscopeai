//! The one list of every metric family the two services expose.
//!
//! A family is declared here once — its name, type, unit, help text, closed
//! label values, the subsystem it describes and the metric it is modelled on
//! in a canonical product — and the exposition takes its `# HELP` / `# TYPE`
//! lines from this entry ([`super::PromBuf::family`]), so a family that is not
//! here cannot be rendered. The catalog is published as
//! `docs/monitoring/metrics.json` (written by `the_published_catalog_is_current`
//! under `STREAMSCOPE_WRITE_METRICS_DOCS=1`) and the dashboards read
//! it; tests hold the exposition, the published file and the dashboards to it
//! (`the_exposition_matches_the_catalog`, `the_published_catalog_is_current`,
//! `every_dashboard_field_is_a_catalog_metric`,
//! `every_catalog_metric_is_on_a_dashboard`).
//!
//! Rules every entry keeps (`every_family_is_canonical`): Prometheus naming
//! (a `streamscope_<service>_` prefix, except the standard process start time;
//! counters end `_total`; base units in the name), a closed set of label
//! values, and never a label naming a tenant, workspace, user, key, model,
//! server or tool — the endpoint is unauthenticated and carries no tenant data.

mod admin;
mod proxy;

pub use admin::*;
pub use proxy::*;

/// The service that renders a family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Proxy,
    Admin,
}

impl Service {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Admin => "admin",
        }
    }
}

/// The Prometheus metric type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
    Histogram,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
            Self::Histogram => "histogram",
        }
    }
}

/// When a family is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// On every scrape.
    Always,
    /// Only where the process runs under a cgroup that reports the figure.
    Cgroup,
    /// Only in a build with this cargo feature.
    Feature(&'static str),
    /// On a normal boot only: a family that needs the database or the
    /// running service, absent from the exposition a degraded boot serves.
    NormalBoot,
}

/// What samples a rendered family carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Samples {
    /// At least one sample, and every value of each closed label at least
    /// once.
    Every,
    /// Possibly none: the figure is read at scrape and left out, never
    /// rendered as a 0 nobody read, when the read fails.
    WhenRead,
    /// Possibly none: a labelled series appears on its first use.
    OnUse,
}

impl Samples {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Every => "every",
            Self::WhenRead => "when_read",
            Self::OnUse => "on_use",
        }
    }
}

/// The boot a rendered exposition comes from. A degraded boot (start-up
/// failed with the database reachable) serves only what needs neither the
/// database nor the running service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boot {
    Normal,
    Degraded,
}

/// A label and every value it may take.
#[derive(Debug, Clone, Copy)]
pub struct Label {
    pub name: &'static str,
    pub values: &'static [&'static str],
}

/// The subsystem a family describes. Its order is the dashboards' order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    RequestLifecycle,
    DispatchGate,
    EngineReadings,
    AdaptiveConcurrency,
    UpstreamHealth,
    ResponseCache,
    SessionDetector,
    UsageCounters,
    AuditPipeline,
    ConfigSync,
    McpGateway,
    WebTools,
    Process,
    AdminHttp,
    Database,
    EdgeFleet,
    LeaderWorkers,
}

impl Category {
    pub const ALL: [Category; 17] = [
        Self::RequestLifecycle,
        Self::DispatchGate,
        Self::EngineReadings,
        Self::AdaptiveConcurrency,
        Self::UpstreamHealth,
        Self::ResponseCache,
        Self::SessionDetector,
        Self::UsageCounters,
        Self::AuditPipeline,
        Self::ConfigSync,
        Self::McpGateway,
        Self::WebTools,
        Self::Process,
        Self::AdminHttp,
        Self::Database,
        Self::EdgeFleet,
        Self::LeaderWorkers,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::RequestLifecycle => "request_lifecycle",
            Self::DispatchGate => "dispatch_gate",
            Self::EngineReadings => "engine_readings",
            Self::AdaptiveConcurrency => "adaptive_concurrency",
            Self::UpstreamHealth => "upstream_health",
            Self::ResponseCache => "response_cache",
            Self::SessionDetector => "session_detector",
            Self::UsageCounters => "usage_counters",
            Self::AuditPipeline => "audit_pipeline",
            Self::ConfigSync => "config_sync",
            Self::McpGateway => "mcp_gateway",
            Self::WebTools => "web_tools",
            Self::Process => "process",
            Self::AdminHttp => "admin_http",
            Self::Database => "database",
            Self::EdgeFleet => "edge_fleet",
            Self::LeaderWorkers => "leader_workers",
        }
    }

    /// The service whose dashboard shows the category. Process figures are
    /// rendered by both; they are shown with the gateway's.
    pub const fn service(self) -> Service {
        match self {
            Self::AdminHttp | Self::Database | Self::EdgeFleet | Self::LeaderWorkers => Service::Admin,
            _ => Service::Proxy,
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::RequestLifecycle => "Request lifecycle",
            Self::DispatchGate => "Dispatch gate",
            Self::EngineReadings => "Engine readings",
            Self::AdaptiveConcurrency => "Adaptive concurrency",
            Self::UpstreamHealth => "Upstream health",
            Self::ResponseCache => "Response cache",
            Self::SessionDetector => "Session tracking",
            Self::UsageCounters => "Budget and rate counters",
            Self::AuditPipeline => "Audit pipeline",
            Self::ConfigSync => "Configuration sync",
            Self::McpGateway => "MCP gateway",
            Self::WebTools => "Web tools",
            Self::Process => "Process resources",
            Self::AdminHttp => "Admin API traffic",
            Self::Database => "Database",
            Self::EdgeFleet => "Gateway fleet",
            Self::LeaderWorkers => "Background workers",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::RequestLifecycle => {
                "Model and media requests from arrival to the last byte: how many, how they ended, how long the gateway itself took, how long the provider took, the first token of a stream, and the tokens the providers counted."
            }
            Self::DispatchGate => {
                "Requests held while every endpoint that could serve them is busy, released by class and fairness, and how long they waited. A rising queue, longer waits or refusals mean the capacity in front of the models is the bottleneck."
            }
            Self::EngineReadings => {
                "Each gateway reads the load an inference engine (vLLM) publishes about itself, so several gateways can share one engine. A quiet engine means its waiting-queue bound is not being applied."
            }
            Self::AdaptiveConcurrency => {
                "Endpoints whose in-flight limit is learned from the engine's memory and token latency: what each learned window is doing now, and the decisions it took."
            }
            Self::UpstreamHealth => {
                "Each gateway takes an endpoint that stops answering out of rotation, then tries it again after a cooldown. Open breakers mean a provider or engine is down."
            }
            Self::ResponseCache => {
                "Answers kept in memory and served again to identical (or, in semantic mode, equivalent) requests. Evictions rising against flat occupancy mean the cache is too small for its traffic."
            }
            Self::SessionDetector => {
                "The recent turns each gateway keeps to recognise which conversation a request continues. A user evicted at the limit starts a new session on their next turn."
            }
            Self::UsageCounters => {
                "Budget and rate counters each gateway tracks and converges across the fleet through the control plane."
            }
            Self::AuditPipeline => {
                "Every request's audit record goes to an in-memory queue, then a buffer on the gateway's disk, then the control plane. Drops, evictions and a growing buffer mean audit records are at risk."
            }
            Self::ConfigSync => {
                "When the gateway last held everything the control plane had for it, the bodies it refused, and whether central settings wait for its restart. A stale value means revoked keys or removed providers may still be served."
            }
            Self::McpGateway => {
                "MCP client sessions, the upstream connections behind them and the notification streams held open (and how their connections ended), with the entries refused at each map's limit."
            }
            Self::WebTools => {
                "How each built-in web search and fetch ended, the memory the fetches may hold together, the fetches refused for want of it, and the pages waiting for text extraction."
            }
            Self::Process => {
                "CPU, memory against the container limit, and restarts of each process."
            }
            Self::AdminHttp => "Requests the admin API answered, by status class, and how long they took, and the sign-in attempts it decided, by method and result.",
            Self::Database => {
                "The admin API's PostgreSQL connection pools against their ceiling, and how long a request waits for a connection."
            }
            Self::EdgeFleet => {
                "Audit shares the gateways sent and what became of them, and how many gateways are live and hold the current configuration."
            }
            Self::LeaderWorkers => {
                "Background work one admin replica runs at a time (retention, the agent, alerts, model sync, …): who runs each now and when it last released its lock after a run, the analysis agent's backlog and model calls, and the notifications dispatched."
            }
        }
    }
}

/// One metric family.
#[derive(Debug, Clone, Copy)]
pub struct Family {
    pub service: Service,
    pub name: &'static str,
    pub kind: Kind,
    /// What one unit of the value is (`seconds`, `bytes`, `requests`, … —
    /// `1` for a ratio or a constant).
    pub unit: &'static str,
    pub help: &'static str,
    pub labels: &'static [Label],
    pub category: Category,
    /// The metric this one is modelled on in a canonical product, as
    /// `product: metric` — what a reader who knows that product should compare
    /// it with.
    pub canonical: &'static str,
    pub presence: Presence,
    /// What samples it carries when rendered.
    pub samples: Samples,
    /// Why no dashboard charts the family, when none does.
    pub dashboard_omitted: Option<&'static str>,
}

impl Family {
    /// The values a family's label may take, `None` for a label it does not
    /// declare.
    pub fn label_values(&self, label: &str) -> Option<&'static [&'static str]> {
        self.labels.iter().find(|l| l.name == label).map(|l| l.values)
    }
}

/// A family that renders on every scrape and is charted. The fields a
/// family rarely sets take these values; the entries override them.
pub(crate) const BASE: Family = Family {
    service: Service::Proxy,
    name: "",
    kind: Kind::Gauge,
    unit: "1",
    help: "",
    labels: &[],
    category: Category::RequestLifecycle,
    canonical: "",
    presence: Presence::Always,
    samples: Samples::Every,
    dashboard_omitted: None,
};

/// The HTTP status classes a response is counted under.
pub const STATUS_CLASSES: [&str; 6] = ["1xx", "2xx", "3xx", "4xx", "5xx", "other"];

/// Every family of one service, in catalog order.
pub fn of(service: Service) -> &'static [Family] {
    match service {
        Service::Proxy => PROXY_FAMILIES,
        Service::Admin => ADMIN_FAMILIES,
    }
}

/// Every family of both services.
pub fn all() -> impl Iterator<Item = &'static Family> {
    PROXY_FAMILIES.iter().chain(ADMIN_FAMILIES.iter())
}

/// The catalog as published (`docs/monitoring/metrics.json`).
pub fn to_json() -> serde_json::Value {
    let categories: Vec<serde_json::Value> = Category::ALL
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id(),
                "service": c.service().as_str(),
                "title": c.title(),
                "description": c.description(),
            })
        })
        .collect();
    let families: Vec<serde_json::Value> = all()
        .map(|f| {
            let labels: Vec<serde_json::Value> =
                f.labels.iter().map(|l| serde_json::json!({ "name": l.name, "values": l.values })).collect();
            let presence = match f.presence {
                Presence::Always => "always".to_string(),
                Presence::Cgroup => "cgroup".to_string(),
                Presence::Feature(feature) => format!("feature:{feature}"),
                Presence::NormalBoot => "normal_boot".to_string(),
            };
            serde_json::json!({
                "service": f.service.as_str(),
                "name": f.name,
                "type": f.kind.as_str(),
                "unit": f.unit,
                "help": f.help,
                "labels": labels,
                "category": f.category.id(),
                "canonical": f.canonical,
                "presence": presence,
                "samples": f.samples.as_str(),
                "dashboard_omitted": f.dashboard_omitted,
            })
        })
        .collect();
    serde_json::json!({ "categories": categories, "families": families })
}

/// The published file's text: the catalog, pretty-printed, newline-ended.
pub fn to_published_text() -> String {
    let mut text = serde_json::to_string_pretty(&to_json()).unwrap_or_default();
    text.push('\n');
    text
}

/// Every way a rendered exposition of `service` departs from the catalog:
/// a family it declares that the catalog does not (or with another type or
/// help), a family the catalog says it always renders that is missing, a
/// sample of an undeclared family, a label the family does not declare, or a
/// label value outside its closed set. `features` are the cargo features the
/// build has; a [`Presence::Cgroup`] family may or may not be there.
///
/// The services' router tests run it over the real `/metrics` answer
/// (`the_exposition_matches_the_catalog`). A normal boot's exposition; see
/// [`exposition_problems_on`] for a degraded one's.
pub fn exposition_problems(service: Service, text: &str, features: &[&str]) -> Vec<String> {
    exposition_problems_on(service, text, features, Boot::Normal)
}

/// [`exposition_problems`] for an exposition served on `boot`: on a degraded
/// boot a [`Presence::NormalBoot`] family must be absent
/// (`the_degraded_exposition_matches_the_catalog`).
pub fn exposition_problems_on(service: Service, text: &str, features: &[&str], boot: Boot) -> Vec<String> {
    let families = of(service);
    let find = |name: &str| families.iter().find(|f| f.name == name);
    let mut problems = Vec::new();
    let mut declared: Vec<&str> = Vec::new();
    // Per family: whether it had a sample, and the label values it showed.
    let mut sampled: Vec<(&str, Vec<(String, String)>)> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').unwrap_or((rest, ""));
            match find(name) {
                None => problems.push(format!("{name} is rendered but not in the catalog")),
                Some(f) if f.kind.as_str() != kind => {
                    problems.push(format!("{name} is rendered as {kind}, catalogued as {}", f.kind.as_str()))
                }
                Some(_) => {}
            }
            if declared.contains(&name) {
                problems.push(format!("{name} is declared twice"));
            }
            declared.push(name);
            continue;
        }
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let series = line.split(' ').next().unwrap_or("");
        let (name, labels) = match series.split_once('{') {
            Some((n, rest)) => (n, rest.strip_suffix('}').unwrap_or(rest)),
            None => (series, ""),
        };
        let family = find(name).or_else(|| {
            ["_bucket", "_sum", "_count"]
                .iter()
                .find_map(|s| name.strip_suffix(s))
                .and_then(find)
                .filter(|f| f.kind == Kind::Histogram)
        });
        let Some(family) = family else {
            problems.push(format!("sample {name} belongs to no catalog family"));
            continue;
        };
        if !declared.contains(&family.name) {
            problems.push(format!("sample {name} comes before its family's # TYPE"));
        }
        let at = match sampled.iter().position(|(n, _)| *n == family.name) {
            Some(at) => at,
            None => {
                sampled.push((family.name, Vec::new()));
                sampled.len() - 1
            }
        };
        let seen = &mut sampled[at].1;
        for pair in split_labels(labels) {
            if let Some((label, value)) = pair.split_once('=') {
                seen.push((label.to_string(), value.trim_matches('"').to_string()));
            }
        }
        for pair in split_labels(labels) {
            let Some((label, value)) = pair.split_once('=') else {
                problems.push(format!("{name}: unreadable label {pair}"));
                continue;
            };
            let value = value.trim_matches('"');
            if label == "le" && family.kind == Kind::Histogram {
                continue;
            }
            match family.label_values(label) {
                None => problems.push(format!("{name}: label {label} is not declared")),
                Some([]) => {}
                Some(values) if !values.contains(&value) => {
                    problems.push(format!("{name}: {label}=\"{value}\" is outside {values:?}"))
                }
                Some(_) => {}
            }
        }
    }
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, help) = rest.split_once(' ').unwrap_or((rest, ""));
            if let Some(f) = find(name) {
                let expected = f.help.replace('\\', "\\\\").replace('\n', "\\n");
                if help != expected {
                    problems.push(format!("{name}: help differs from the catalog"));
                }
            }
        }
    }
    for f in families {
        let expected = match f.presence {
            Presence::Always => Some(true),
            Presence::Cgroup => None,
            Presence::Feature(feature) => Some(features.contains(&feature)),
            Presence::NormalBoot => Some(boot == Boot::Normal),
        };
        let rendered = declared.contains(&f.name);
        if rendered && f.samples == Samples::Every {
            match sampled.iter().find(|(n, _)| *n == f.name) {
                None => problems.push(format!("{} is rendered with no sample", f.name)),
                Some((_, seen)) => {
                    for label in f.labels {
                        for value in label.values {
                            if !seen.iter().any(|(l, v)| l == label.name && v == value) {
                                problems.push(format!("{} has no sample with {}=\"{value}\"", f.name, label.name));
                            }
                        }
                    }
                }
            }
        }
        match expected {
            Some(true) if !rendered => problems.push(format!("{} is catalogued but not rendered", f.name)),
            Some(false) if rendered && f.presence == Presence::NormalBoot => {
                problems.push(format!("{} is rendered on a degraded boot", f.name))
            }
            Some(false) if rendered => problems.push(format!("{} is rendered without its feature", f.name)),
            _ => {}
        }
    }
    problems
}

/// The `a="1",b="2"` pairs of a series, split on the commas outside quotes.
fn split_labels(labels: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in labels.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                out.push(&labels[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < labels.len() {
        out.push(&labels[start..]);
    }
    out
}

#[cfg(test)]
mod tests;
