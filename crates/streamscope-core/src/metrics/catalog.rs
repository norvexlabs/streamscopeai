//! The one list of every metric family the two services expose.
//!
//! A family is declared here once — its name, type, unit, help text, closed
//! label values, the component it describes, the page that serves it and the
//! metric it is modelled on — and the exposition takes its `# HELP` / `# TYPE`
//! lines from this entry ([`super::PromBuf::family`]), so a family that is not
//! here cannot be rendered. The catalog is published as
//! `docs/monitoring/metrics.json` (written by `the_published_catalog_is_current`
//! under `STREAMSCOPE_WRITE_METRICS_DOCS=1`) and the dashboards read it.
//!
//! **A family is key or debug** ([`Page`]). A key family is one an alert or a
//! dashboard reads, and it is served at `/metrics`. Anything else is debug: at
//! `/metrics/debug` on the same port, for support and the memory bench, with no
//! chart, no alert and no promise that its name stays
//! (`every_key_metric_is_read_and_no_debug_metric_is`). So a new family never
//! adds a chart by itself: it is debug until an alert or a chart needs it.
//!
//! Rules every entry keeps (`every_family_is_canonical`): Prometheus naming
//! (a `streamscope_<service>_` prefix, except the standard process start time
//! and the OpenTelemetry `gen_ai_` / `mcp_server_` metrics; counters end
//! `_total`; base units in the name), a closed set of label values, and never a
//! label naming a tenant, workspace, user, key, model, server or tool — the
//! endpoint is unauthenticated and carries no tenant data.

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

/// The component a family describes. Its order is the dashboard's order of rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Component {
    Gateway,
    Providers,
    Capacity,
    Audit,
    Tools,
    ControlPlane,
    Database,
    Resources,
}

impl Component {
    pub const ALL: [Component; 8] = [
        Self::Gateway,
        Self::Providers,
        Self::Capacity,
        Self::Audit,
        Self::Tools,
        Self::ControlPlane,
        Self::Database,
        Self::Resources,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::Providers => "providers",
            Self::Capacity => "capacity",
            Self::Audit => "audit",
            Self::Tools => "tools",
            Self::ControlPlane => "control_plane",
            Self::Database => "database",
            Self::Resources => "resources",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::Gateway => "Gateway",
            Self::Providers => "Providers",
            Self::Capacity => "Capacity",
            Self::Audit => "Audit and configuration",
            Self::Tools => "Tools and guardrail",
            Self::ControlPlane => "Control plane",
            Self::Database => "Database and background jobs",
            Self::Resources => "Resources",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Gateway => {
                "Requests the gateway served, how they ended, and the time the gateway itself took."
            }
            Self::Providers => {
                "The calls the gateway made to each provider: failures, response time, how fast answers start and are written, and the endpoints held out of rotation."
            }
            Self::Capacity => {
                "Requests that wait for a free slot at a model, those refused for want of one, and the limits that protect the gateway's memory."
            }
            Self::Audit => {
                "Audit records on their way from the gateway to the control plane, and the configuration on its way back."
            }
            Self::Tools => {
                "MCP requests by method and how they failed, and the guardrail checks that got no answer."
            }
            Self::ControlPlane => {
                "The admin API behind the console, and the sign-in attempts it decided."
            }
            Self::Database => {
                "The admin API's PostgreSQL connections, and the work it does in the background."
            }
            Self::Resources => {
                "CPU, memory against its limit, and restarts, of every process."
            }
        }
    }
}

/// The page of the metrics listener that serves a family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// `/metrics`: read by an alert or a dashboard.
    Key,
    /// `/metrics/debug`: for a person looking into one replica.
    Debug,
}

impl Page {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Debug => "debug",
        }
    }

    /// The path the metrics listener serves the page at.
    pub const fn path(self) -> &'static str {
        match self {
            Self::Key => "/metrics",
            Self::Debug => "/metrics/debug",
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
    pub component: Component,
    pub page: Page,
    /// The metric this one is modelled on in a canonical product, as
    /// `product: metric` — what a reader who knows that product should compare
    /// it with.
    pub canonical: &'static str,
    pub presence: Presence,
    /// What samples it carries when rendered.
    pub samples: Samples,
}

impl Family {
    /// The values a family's label may take, `None` for a label it does not
    /// declare.
    pub fn label_values(&self, label: &str) -> Option<&'static [&'static str]> {
        self.labels.iter().find(|l| l.name == label).map(|l| l.values)
    }
}

/// A key family that renders on every scrape. The fields a
/// family rarely sets take these values; the entries override them.
pub(crate) const BASE: Family = Family {
    service: Service::Proxy,
    name: "",
    kind: Kind::Gauge,
    unit: "1",
    help: "",
    labels: &[],
    component: Component::Gateway,
    page: Page::Key,
    canonical: "",
    presence: Presence::Always,
    samples: Samples::Every,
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
    let components: Vec<serde_json::Value> = Component::ALL
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id(),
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
                "component": f.component.id(),
                "page": f.page.as_str(),
                "canonical": f.canonical,
                "presence": presence,
                "samples": f.samples.as_str(),
            })
        })
        .collect();
    serde_json::json!({ "components": components, "families": families })
}

/// The published file's text: the catalog, pretty-printed, newline-ended.
pub fn to_published_text() -> String {
    let mut text = serde_json::to_string_pretty(&to_json()).unwrap_or_default();
    text.push('\n');
    text
}

/// Every way a rendered `page` of `service` departs from the catalog:
/// a family it declares that the catalog does not (or with another type or
/// help), a family the catalog says it always renders that is missing, a
/// sample of an undeclared family, a family of the other page, a label the family does not declare, or a
/// label value outside its closed set. `features` are the cargo features the
/// build has; a [`Presence::Cgroup`] family may or may not be there.
///
/// The services' router tests run it over the real `/metrics` answer
/// (`the_exposition_matches_the_catalog`). A normal boot's exposition; see
/// [`exposition_problems_on`] for a degraded one's.
pub fn exposition_problems(service: Service, page: Page, text: &str, features: &[&str]) -> Vec<String> {
    exposition_problems_on(service, page, text, features, Boot::Normal)
}

/// [`exposition_problems`] for an exposition served on `boot`: on a degraded
/// boot a [`Presence::NormalBoot`] family must be absent
/// (`the_degraded_exposition_matches_the_catalog`).
pub fn exposition_problems_on(service: Service, page: Page, text: &str, features: &[&str], boot: Boot) -> Vec<String> {
    let families: Vec<&Family> = of(service).iter().filter(|f| f.page == page).collect();
    let find = |name: &str| families.iter().copied().find(|f| f.name == name);
    let mut problems = Vec::new();
    let mut declared: Vec<&str> = Vec::new();
    // Per family: whether it had a sample, and the label values it showed.
    let mut sampled: Vec<(&str, Vec<(String, String)>)> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').unwrap_or((rest, ""));
            match find(name) {
                None => problems.push(format!("{name} is rendered but not in the catalog's {} page", page.as_str())),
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
            Some((n, rest)) => (n, rest.trim_suffix('}')),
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
    for f in &families {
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
