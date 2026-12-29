use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::*;

/// `docs/monitoring/` in the public tree.
fn monitoring_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/monitoring")
}

/// Labels no family may carry: each would name a tenant's data on an
/// unauthenticated endpoint, or grow without bound.
const FORBIDDEN_LABELS: [&str; 11] = [
    "tenant", "tenant_id", "workspace", "user", "user_id", "key", "model", "server", "endpoint", "tool", "url",
];

/// The units a name spells as its suffix.
fn unit_suffix(unit: &str) -> Option<&'static str> {
    match unit {
        "seconds" => Some("_seconds"),
        "bytes" => Some("_bytes"),
        _ => None,
    }
}

/// Every reason a family breaks the naming and labelling rules.
fn violations(f: &Family) -> Vec<String> {
    let mut out = Vec::new();
    let prefix = format!("streamscope_{}_", f.service.as_str());
    let standard = ["gen_ai_client_", "mcp_server_"].iter().any(|p| f.name.starts_with(p)) && f.canonical.starts_with("OTel ");
    if !(f.name.starts_with(&prefix) || standard || f.name == "process_start_time_seconds") {
        out.push(format!("{} does not start with {prefix}", f.name));
    }
    if !f.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        out.push(format!("{} is not snake_case ASCII", f.name));
    }
    let base = f.name.trim_suffix("_total");
    match f.kind {
        Kind::Counter if !f.name.ends_with("_total") => out.push(format!("counter {} does not end _total", f.name)),
        Kind::Gauge | Kind::Histogram if f.name.ends_with("_total") => {
            out.push(format!("{} {} ends _total", f.kind.as_str(), f.name))
        }
        _ => {}
    }
    if let Some(suffix) = unit_suffix(f.unit)
        && !base.ends_with(suffix)
    {
        out.push(format!("{} is in {} but does not end {suffix}", f.name, f.unit));
    }
    if base.ends_with("_seconds") && f.unit != "seconds" {
        out.push(format!("{} ends _seconds but its unit is {}", f.name, f.unit));
    }
    if base.ends_with("_bytes") && f.unit != "bytes" {
        out.push(format!("{} ends _bytes but its unit is {}", f.name, f.unit));
    }
    if f.name.ends_with("_info") && (f.kind != Kind::Gauge || f.labels.is_empty()) {
        out.push(format!("{} is an info metric: a gauge with labels", f.name));
    }
    if f.help.is_empty() || !f.help.ends_with('.') {
        out.push(format!("{}: help must be a sentence ending with '.'", f.name));
    }
    if f.canonical.is_empty() {
        out.push(format!("{}: no canonical equivalent named", f.name));
    }
    for label in f.labels {
        if FORBIDDEN_LABELS.contains(&label.name) {
            out.push(format!("{}: label {} names tenant data", f.name, label.name));
        }
        if label.name == "le" || label.name.starts_with("__") {
            out.push(format!("{}: label {} is reserved", f.name, label.name));
        }
        // The one open label: the build's own version, on an info metric.
        let open_ok = label.name == "version" && f.name.ends_with("_info");
        if label.values.is_empty() && !open_ok {
            out.push(format!("{}: label {} has no closed set of values", f.name, label.name));
        }
        let mut seen = BTreeSet::new();
        for v in label.values {
            if !seen.insert(v) {
                out.push(format!("{}: label {} repeats {v}", f.name, label.name));
            }
        }
    }
    out
}

#[test]
fn every_family_is_canonical() {
    let mut problems: Vec<String> = all().flat_map(violations).collect();
    let mut seen = BTreeSet::new();
    for f in all() {
        if !seen.insert((f.service.as_str(), f.name)) {
            problems.push(format!("{} is declared twice for {}", f.name, f.service.as_str()));
        }
    }
    assert!(problems.is_empty(), "catalog breaks the metric rules:\n{}", problems.join("\n"));
}

/// A rule that sees nothing proves nothing: each rule must reject the
/// family built to break it.
#[test]
fn the_canonical_rules_reject_what_they_name() {
    let good = super::PROXY_REQUESTS_TOTAL;
    assert!(violations(&good).is_empty(), "{:?}", violations(&good));
    let broken: [(Family, &str); 9] = [
        (Family { name: "gen_ai_client_calls_total", ..good }, "does not start with"),
        (Family { name: "proxy_requests_total", ..good }, "does not start with"),
        (Family { name: "streamscope_proxy_requests", ..good }, "does not end _total"),
        (Family { kind: Kind::Gauge, ..good }, "ends _total"),
        (Family { name: "streamscope_proxy_wait_total", unit: "seconds", ..good }, "does not end _seconds"),
        (Family { help: "no full stop", ..good }, "help must be"),
        (Family { canonical: "", ..good }, "no canonical"),
        (Family { labels: &[Label { name: "tenant", values: &["a"] }], ..good }, "names tenant data"),
        (Family { labels: &[Label { name: "class", values: &[] }], ..good }, "no closed set"),
    ];
    for (f, expected) in broken {
        let found = violations(&f);
        assert!(found.iter().any(|v| v.contains(expected)), "{expected:?} not reported for {}: {found:?}", f.name);
    }
}

/// The published catalog is exactly what this build declares. To refresh it,
/// run this test with `STREAMSCOPE_WRITE_METRICS_DOCS=1`.
#[test]
fn the_published_catalog_is_current() {
    let path = monitoring_dir().join("metrics.json");
    let expected = to_published_text();
    if std::env::var_os("STREAMSCOPE_WRITE_METRICS_DOCS").is_some() {
        std::fs::create_dir_all(monitoring_dir()).expect("create docs/monitoring");
        std::fs::write(&path, &expected).expect("write metrics.json");
        return;
    }
    let published = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} unreadable ({e}); run with STREAMSCOPE_WRITE_METRICS_DOCS=1", path.display()));
    assert!(
        published == expected,
        "docs/monitoring/metrics.json is stale: run this test with STREAMSCOPE_WRITE_METRICS_DOCS=1, then regenerate the dashboards"
    );
}

/// Every published file of `docs/monitoring/<dir>` with one of `extensions`,
/// by file name.
fn published(dir: &str, extensions: &[&str]) -> BTreeMap<String, String> {
    let dir = monitoring_dir().join(dir);
    let mut files = BTreeMap::new();
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{} unreadable: {e}", dir.display()));
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| extensions.iter().any(|x| e == *x)) {
            let text = std::fs::read_to_string(&path).expect("published file reads");
            files.insert(path.file_name().unwrap_or_default().to_string_lossy().into_owned(), text);
        }
    }
    assert!(!files.is_empty(), "no published file in {}", dir.display());
    files
}

/// What the Kibana dashboards and alerting rules read, by file.
fn dashboard_fields() -> BTreeMap<String, String> {
    published("kibana", &["ndjson", "json"])
}

/// The Elastic Prometheus collector's field for a family (`use_types` with
/// `rate_counters`): a counter as `.counter` and `.rate`, a gauge as
/// `.value`, a histogram as `.histogram`.
fn field_suffixes(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Counter => &["counter", "rate"],
        Kind::Gauge => &["value"],
        Kind::Histogram => &["histogram"],
    }
}

/// The labels a scraper adds to every series it scrapes (the scrape target),
/// which no catalog family declares.
const COLLECTOR_LABELS: [&str; 2] = ["instance", "job"];

fn field_pattern() -> regex::Regex {
    regex::Regex::new(r"prometheus\.([a-z0-9_]+)\.(counter|rate|value|histogram)\b").expect("pattern compiles")
}

fn families_by_name() -> BTreeMap<&'static str, Vec<&'static Family>> {
    all().fold(BTreeMap::new(), |mut m, f| {
        m.entry(f.name).or_default().push(f);
        m
    })
}

#[test]
fn every_dashboard_field_is_a_catalog_metric() {
    let by_name = families_by_name();
    let labels: BTreeSet<&str> = all().flat_map(|f| f.labels.iter().map(|l| l.name)).collect();
    let label_pattern = regex::Regex::new(r"prometheus\.labels\.([a-z0-9_]+)").expect("pattern compiles");
    let mut problems = Vec::new();
    for (file, text) in dashboard_fields() {
        for cap in field_pattern().captures_iter(&text) {
            let (name, suffix) = (&cap[1], &cap[2]);
            match by_name.get(name) {
                None => problems.push(format!("{file}: {name} is not in the catalog")),
                Some(families) => {
                    if !families.iter().any(|f| field_suffixes(f.kind).contains(&suffix)) {
                        problems.push(format!("{file}: {name}.{suffix} does not match its type"));
                    }
                }
            }
        }
        for cap in label_pattern.captures_iter(&text) {
            let label = &cap[1];
            if !labels.contains(label) && !COLLECTOR_LABELS.contains(&label) {
                problems.push(format!("{file}: label {label} is on no catalog family"));
            }
        }
    }
    assert!(problems.is_empty(), "dashboards read what the catalog does not declare:\n{}", problems.join("\n"));
}

/// A series name in PromQL: a family of either service, an OpenTelemetry one,
/// or the standard process start time.
fn series_pattern() -> regex::Regex {
    regex::Regex::new(r"\b(streamscope_(?:proxy|admin)_[a-z0-9_]+|(?:gen_ai_client|mcp_server)_[a-z0-9_]+|process_start_time_seconds)\b").expect("pattern compiles")
}

/// A matcher `label op "value"`; its quotes may be escaped for the file holding the query (`\"` in a
/// YAML string, which the Prometheus rules are read as).
fn matcher_pattern() -> regex::Regex {
    regex::Regex::new(r#"([a-z_]+)\s*(=~|!~|!=|=)\s*\\?"((?:[^"\\]|\\[^"])*)\\?""#).expect("pattern compiles")
}

/// The family a PromQL series name reads — itself, or a histogram through its
/// `_bucket`, `_sum` or `_count` series — and whether it is a histogram series.
fn promql_family(by_name: &BTreeMap<&str, Vec<&'static Family>>, series: &str) -> Option<(&'static Family, bool)> {
    if let Some(f) = by_name.get(series).and_then(|fs| fs.iter().find(|f| f.kind != Kind::Histogram)) {
        return Some((*f, false));
    }
    let base = ["_bucket", "_sum", "_count"].iter().find_map(|s| series.strip_suffix(s))?;
    by_name.get(base).and_then(|fs| fs.iter().find(|f| f.kind == Kind::Histogram)).map(|f| (*f, true))
}

/// The selector a series name is followed by (`{…}`, its braces cut), up to the brace that closes
/// it outside a quoted value: a value may hold braces of its own (a Zabbix discovery macro). A
/// quote escaped for the file holding the query (`\"` in a YAML string) is a quote all the same, so
/// a value holding a quote of its own is not read (none of the checked files has one).
fn selector_after(rest: &str) -> Option<&str> {
    let body = rest.strip_prefix('{')?;
    let mut quoted = false;
    for (i, c) in body.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '}' if !quoted => return Some(&body[..i]),
            _ => {}
        }
    }
    None
}

/// Whether a label value may be a Zabbix discovery macro (`{#V}`), standing for a value the
/// discovery rule reads from the exposition itself. Only the Zabbix templates hold one: in a
/// Prometheus query or rule it would select nothing.
#[derive(Clone, Copy, PartialEq)]
enum Macros {
    Refused,
    Allowed,
}

/// Every problem with the catalog series `promql` reads, each prefixed with
/// `file`: a name no family has (or a histogram read by its bare name, which
/// selects nothing), a matcher on a label the family does not carry, or a
/// value outside its closed set. Adds each family read to `shown`.
fn promql_problems(file: &str, promql: &str, shown: &mut BTreeSet<&'static str>, macros: Macros) -> Vec<String> {
    let by_name = families_by_name();
    let mut problems = Vec::new();
    for m in series_pattern().find_iter(promql) {
        let series = m.as_str();
        let Some((family, histogram_series)) = promql_family(&by_name, series) else {
            problems.push(format!("{file}: {series} is no catalog series"));
            continue;
        };
        shown.insert(family.name);
        let rest = &promql[m.end()..];
        let Some(selector) = selector_after(rest) else {
            continue;
        };
        for cap in matcher_pattern().captures_iter(selector) {
            let (label, op, value) = (&cap[1], &cap[2], &cap[3]);
            if COLLECTOR_LABELS.contains(&label) || (label == "le" && histogram_series) {
                continue;
            }
            let Some(declared) = family.labels.iter().find(|l| l.name == label) else {
                problems.push(format!("{file}: {} has no label {label}", family.name));
                continue;
            };
            let values: Vec<&str> = if op.contains('~') { value.split('|').collect() } else { vec![value] };
            for v in values {
                if macros == Macros::Allowed && v.starts_with("{#") && v.ends_with('}') {
                    continue;
                }
                // An empty value asks whether the label is there: only `error_type` may not be.
                if label == "error_type" && v.is_empty() && !op.contains('~') {
                    continue;
                }
                if !declared.values.is_empty() && !declared.values.contains(&v) {
                    problems.push(format!("{file}: {}{{{label}}} has no value {v}", family.name));
                }
            }
        }
    }
    problems
}

/// The PromQL a Grafana dashboard runs: its panels' queries and its variables'.
fn grafana_promql(node: &serde_json::Value, out: &mut Vec<String>) {
    match node {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                match value.as_str() {
                    Some(text) if key == "expr" || key == "definition" => out.push(text.to_string()),
                    _ => grafana_promql(value, out),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| grafana_promql(v, out)),
        _ => {}
    }
}

/// The families each Grafana dashboard reads, and every problem with them.
fn grafana_shown() -> (BTreeSet<&'static str>, Vec<String>) {
    let (mut shown, mut problems) = (BTreeSet::new(), Vec::new());
    for (file, text) in published("grafana", &["json"]) {
        let json: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{file}: {e}"));
        let mut queries = Vec::new();
        grafana_promql(&json, &mut queries);
        assert!(!queries.is_empty(), "{file} holds no query");
        for q in queries {
            problems.extend(promql_problems(&file, &q, &mut shown, Macros::Refused));
        }
    }
    (shown, problems)
}

#[test]
fn every_grafana_query_reads_a_catalog_metric() {
    let (_, problems) = grafana_shown();
    assert!(problems.is_empty(), "Grafana dashboards read what the catalog does not declare:\n{}", problems.join("\n"));
}

/// The Prometheus patterns the Zabbix templates cut from a replica's scrape:
/// the first parameter of every `PROMETHEUS_PATTERN` and `PROMETHEUS_TO_JSON`
/// preprocessing step (item names and descriptions are not read).
fn zabbix_patterns(file: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let step = line.trim();
        if step != r#"- type: "PROMETHEUS_PATTERN""# && step != r#"- type: "PROMETHEUS_TO_JSON""# {
            continue;
        }
        let parameters = lines.next().map(str::trim);
        let first = lines.next().map(str::trim).and_then(|l| l.strip_prefix("- "));
        let (Some("parameters:"), Some(quoted)) = (parameters, first) else {
            panic!("{file}: a Prometheus step without its pattern after {step}");
        };
        out.push(serde_json::from_str(quoted).unwrap_or_else(|e| panic!("{file}: pattern {quoted}: {e}")));
    }
    out
}

/// The families the Zabbix templates read, and every problem with them. That each one read is
/// also charted on a template dashboard is held by the generator's own `--check`.
fn zabbix_shown() -> (BTreeSet<&'static str>, Vec<String>) {
    let (mut shown, mut problems) = (BTreeSet::new(), Vec::new());
    for (file, text) in published("zabbix", &["yaml"]) {
        let patterns = zabbix_patterns(&file, &text);
        assert!(!patterns.is_empty(), "{file} holds no Prometheus pattern");
        for p in patterns {
            problems.extend(promql_problems(&file, &p, &mut shown, Macros::Allowed));
        }
    }
    (shown, problems)
}

#[test]
fn every_zabbix_pattern_reads_a_catalog_metric() {
    let (_, problems) = zabbix_shown();
    assert!(problems.is_empty(), "Zabbix templates read what the catalog does not declare:\n{}", problems.join("\n"));
}

/// The pattern reader finds a step's pattern and nothing else.
#[test]
fn the_zabbix_pattern_reader_reads_only_the_steps_patterns() {
    let text = r#"
        - name: "streamscope_proxy_named_only_in_a_name"
          preprocessing:
            - type: "PROMETHEUS_PATTERN"
              parameters:
                - "streamscope_proxy_request_outcomes_total{class=\"5xx\"}"
                - "function"
            - type: "CHANGE_PER_SECOND"
            - type: "PROMETHEUS_TO_JSON"
              parameters:
                - "streamscope_proxy_overhead_seconds_bucket"
    "#;
    assert_eq!(
        zabbix_patterns("f", text),
        [r#"streamscope_proxy_request_outcomes_total{class="5xx"}"#, "streamscope_proxy_overhead_seconds_bucket"]
    );
}

/// The Prometheus rules read catalog series only (the PostgreSQL groups read
/// their exporters' own `cnpg_*` / `pg_*` names, which this does not match).
#[test]
fn every_alert_rule_reads_a_catalog_metric() {
    let mut shown = BTreeSet::new();
    let mut problems = Vec::new();
    for (file, text) in published("prometheus", &["yaml"]).into_iter().filter(|(f, _)| f == "rules.yaml") {
        problems.extend(promql_problems(&file, &text, &mut shown, Macros::Refused));
    }
    assert!(!shown.is_empty(), "rules.yaml reads no catalog family");
    assert!(problems.is_empty(), "alert rules read what the catalog does not declare:\n{}", problems.join("\n"));
}

/// The PromQL check sees what it names: a series no family has, a bare
/// histogram name, a label the family lacks and a value outside its set.
#[test]
fn the_promql_check_rejects_what_it_names() {
    let mut shown = BTreeSet::new();
    let good = r#"sum(rate(streamscope_proxy_request_outcomes_total{job=~"$job",origin="gateway",class=~"4xx|5xx"}[5m])) / histogram_quantile(0.9, rate(streamscope_proxy_overhead_seconds_bucket{le="0.1"}[5m]))"#;
    assert!(
        promql_problems("f", good, &mut shown, Macros::Refused).is_empty(),
        "{:?}",
        promql_problems("f", good, &mut shown, Macros::Refused)
    );
    assert!(shown.contains("streamscope_proxy_overhead_seconds"), "a histogram series is not counted as shown");
    let failed_only = r#"mcp_server_operation_duration_seconds_count{error_type!=""}"#;
    let found = promql_problems("f", failed_only, &mut shown, Macros::Refused);
    assert!(found.is_empty(), "asking whether the call failed is refused: {found:?}");
    // A macro after `le`: the selector runs past the brace closing `{#LE}`.
    let discovered = r#"mcp_server_operation_duration_seconds_bucket{le="{#LE}",mcp_method_name="{#V}"}"#;
    assert!(
        promql_problems("f", discovered, &mut shown, Macros::Allowed).is_empty(),
        "a Zabbix discovery macro is refused as a value"
    );
    let found = promql_problems("f", discovered, &mut shown, Macros::Refused);
    assert!(found.iter().any(|p| p.contains("has no value {#V}")), "a macro passes outside Zabbix: {found:?}");
    let undeclared = r#"mcp_server_operation_duration_seconds_bucket{le="{#LE}",tenant="{#V}"}"#;
    let found = promql_problems("f", undeclared, &mut shown, Macros::Allowed);
    assert!(found.iter().any(|p| p.contains("has no label tenant")), "a label after a macro is not read: {found:?}");
    for (bad, expected) in [
        (r#"mcp_server_operation_duration_seconds_bucket{mcp_method_name="{#V"}"#, "has no value {#V"),
        ("streamscope_proxy_no_such_total", "no catalog series"),
        ("streamscope_proxy_overhead_seconds", "no catalog series"),
        ("streamscope_proxy_active_streams_count", "no catalog series"),
        (r#"streamscope_proxy_request_outcomes_total{tenant="a"}"#, "has no label tenant"),
        (r#"streamscope_proxy_request_outcomes_total{class=~"2xx|9xx"}"#, "has no value 9xx"),
        (r#"streamscope_proxy_request_outcomes_total{class!=""}"#, "has no value "),
        (r#""sum(streamscope_proxy_upstream_breakers{state=\"opened\"}) > 0""#, "has no value opened"),
        (r#"streamscope_proxy_request_outcomes_total{tenant=~"a\\.b"}"#, "has no label tenant"),
    ] {
        let found = promql_problems("f", bad, &mut BTreeSet::new(), Macros::Allowed);
        assert!(found.iter().any(|p| p.contains(expected)), "{expected:?} not reported for {bad}: {found:?}");
    }
}

/// The families the Prometheus alert rules read.
fn alerted() -> BTreeSet<&'static str> {
    let mut read = BTreeSet::new();
    promql_problems("rules.yaml", &published("prometheus", &["yaml"])["rules.yaml"], &mut read, Macros::Refused);
    read
}

/// The families each tool's dashboards read.
fn charted() -> [(&'static str, BTreeSet<&'static str>); 3] {
    let by_name = families_by_name();
    let kibana = published("kibana", &["ndjson"])
        .values()
        .flat_map(|text| field_pattern().captures_iter(text).map(|c| c[1].to_string()).collect::<Vec<_>>())
        .filter_map(|name| by_name.get_key_value(name.as_str()).map(|(name, _)| *name))
        .collect();
    [("Kibana", kibana), ("Grafana", grafana_shown().0), ("Zabbix", zabbix_shown().0)]
}

/// The rule that keeps the metrics few: what `/metrics` serves is read — by an
/// alert, or by the dashboard of every tool — and what nothing reads is on
/// `/metrics/debug`, where no alert or dashboard reaches.
#[test]
fn every_key_metric_is_read_and_no_debug_metric_is() {
    let alerted = alerted();
    let mut problems = Vec::new();
    for (tool, charted) in charted() {
        for f in all() {
            let read = charted.contains(f.name) || alerted.contains(f.name);
            match f.page {
                Page::Key if !read => problems.push(format!("{}: key, but no alert and no {tool} chart reads it", f.name)),
                Page::Debug if read => problems.push(format!("{}: debug, but an alert or a {tool} chart reads it", f.name)),
                _ => {}
            }
        }
    }
    assert!(problems.is_empty(), "chart or alert it, or move it to the debug page:\n{}", problems.join("\n"));
}

/// The most panels the dashboard may hold, the list of firing alerts and 36 figures:
/// an addition past it takes another's place.
const MAX_PANELS: usize = 37;

/// The titles of a Grafana dashboard's panels, those of its rows and texts left out.
fn panel_titles(node: &serde_json::Value, out: &mut Vec<String>) {
    for panel in node.get("panels").and_then(|p| p.as_array()).into_iter().flatten() {
        if !matches!(panel.get("type").and_then(|t| t.as_str()), Some("row" | "text")) {
            out.push(panel.get("title").and_then(|t| t.as_str()).unwrap_or_default().to_string());
        }
        panel_titles(panel, out);
    }
}

/// Every alert on our own metrics says which panel shows what it found, and
/// that panel exists; only an alert whose metrics no panel draws names none. The
/// dashboard stays one a person can take in.
#[test]
fn every_alert_names_its_panel_on_a_dashboard_of_a_bounded_size() {
    let mut titles = Vec::new();
    for (file, text) in published("grafana", &["json"]) {
        let before = titles.len();
        panel_titles(&serde_json::from_str(&text).unwrap_or_else(|e| panic!("{file}: {e}")), &mut titles);
        let held = titles.len() - before;
        assert!((1..=MAX_PANELS).contains(&held), "{file} holds {held} panels, {MAX_PANELS} at most");
    }
    let rules = &published("prometheus", &["yaml"])["rules.yaml"];
    let (charted, _) = grafana_shown();
    let mut problems = Vec::new();
    let mut checked = 0;
    for alert in rules.split("- alert: ").skip(1).filter(|a| series_pattern().is_match(a)) {
        checked += 1;
        let name = alert.lines().next().unwrap_or_default();
        let panel = alert.lines().find_map(|l| l.trim().strip_prefix("panel: ")).map(|p| p.trim_matches('"'));
        match panel {
            None => {
                let mut read = BTreeSet::new();
                promql_problems("rules.yaml", alert, &mut read, Macros::Refused);
                if let Some(drawn) = read.intersection(&charted).next() {
                    problems.push(format!("{name} names no panel, and one draws {drawn}"));
                }
            }
            Some(p) if !titles.iter().any(|t| t == p) => problems.push(format!("{name} names no existing panel: {p}")),
            Some(_) => {}
        }
    }
    assert!(checked > 0, "rules.yaml holds no alert on our metrics");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Every key admin family `keep` admits, as an exposition: its header and a
/// sample for each combination of its label values (an open label takes one
/// value; a histogram's sample is its `_count`).
fn admin_headers(keep: impl Fn(&Family) -> bool) -> String {
    let mut text = String::new();
    for f in ADMIN_FAMILIES.iter().filter(|f| f.page == Page::Key && keep(f)) {
        text.push_str(&format!("# HELP {} {}\n# TYPE {} {}\n", f.name, f.help, f.name, f.kind.as_str()));
        let mut combos: Vec<Vec<(&str, &str)>> = vec![Vec::new()];
        for label in f.labels {
            let values: &[&str] = if label.values.is_empty() { &["v"] } else { label.values };
            combos = combos
                .into_iter()
                .flat_map(|c| values.iter().map(move |v| [c.clone(), vec![(label.name, *v)]].concat()))
                .collect();
        }
        let series = if f.kind == Kind::Histogram { format!("{}_count", f.name) } else { f.name.to_string() };
        for combo in combos {
            let labels: Vec<String> = combo.iter().map(|(l, v)| format!("{l}=\"{v}\"")).collect();
            let labels = if labels.is_empty() { String::new() } else { format!("{{{}}}", labels.join(",")) };
            text.push_str(&format!("{series}{labels} 0\n"));
        }
    }
    text
}

/// A degraded boot's exposition holds every family it can render and none
/// that needs a normal boot; a normal boot's holds both.
#[test]
fn a_normal_boot_family_is_held_to_its_boot() {
    let degraded = admin_headers(|f| f.presence == Presence::Always);
    let everything = admin_headers(|f| f.presence != Presence::Cgroup);
    assert!(ADMIN_FAMILIES.iter().any(|f| f.presence == Presence::NormalBoot), "no family to hold");

    let ok = exposition_problems_on(Service::Admin, Page::Key, &degraded, &[], Boot::Degraded);
    assert!(ok.is_empty(), "a degraded exposition with every always-family is refused: {ok:?}");
    let ok = exposition_problems_on(Service::Admin, Page::Key, &everything, &[], Boot::Normal);
    assert!(ok.is_empty(), "a normal exposition with every family is refused: {ok:?}");

    let leaked = exposition_problems_on(Service::Admin, Page::Key, &everything, &[], Boot::Degraded);
    assert!(
        leaked.iter().any(|p| p == "streamscope_admin_db_pool_connections is rendered on a degraded boot"),
        "a normal-boot family on a degraded boot is not reported: {leaked:?}"
    );
    let missing = exposition_problems(Service::Admin, Page::Key, &degraded, &[]);
    assert!(
        missing.iter().any(|p| p == "streamscope_admin_db_pool_connections is catalogued but not rendered"),
        "a normal boot without its normal-boot families is not reported: {missing:?}"
    );
    let no_gauge = admin_headers(|f| f.presence == Presence::Always && f.name != ADMIN_DEGRADED.name);
    let missing = exposition_problems_on(Service::Admin, Page::Key, &no_gauge, &[], Boot::Degraded);
    assert_eq!(missing, vec![format!("{} is catalogued but not rendered", ADMIN_DEGRADED.name)]);
}

/// A rendered family must carry what its `samples` rule says: an `Every`
/// family a sample, and each value of its closed labels; a `WhenRead` one may
/// be empty. Each case is read off the problems that name its family alone.
#[test]
fn a_family_carries_the_samples_its_rule_says() {
    fn header(f: &Family) -> String {
        format!("# HELP {} {}\n# TYPE {} {}\n", f.name, f.help, f.name, f.kind.as_str())
    }
    let streams = &super::PROXY_ACTIVE_STREAMS;
    let lookups = &super::PROXY_CACHE_LOOKUPS_TOTAL;
    let pending = &super::PROXY_PENDING_AUDIT_RECORDS;
    assert_eq!((streams.samples, lookups.samples, pending.samples), (Samples::Every, Samples::Every, Samples::WhenRead));
    let text = format!(
        "{}{}{} {{outcome=\"hit\"}} 3\n{}",
        header(streams),
        header(lookups),
        lookups.name,
        header(pending)
    )
    .replace(" {outcome", "{outcome");
    let problems = exposition_problems(Service::Proxy, Page::Debug, &text, &[]);
    let about = |f: &Family| problems.iter().filter(|p| p.starts_with(f.name)).cloned().collect::<Vec<_>>();
    assert_eq!(about(streams), vec![format!("{} is rendered with no sample", streams.name)]);
    let missing: Vec<String> = super::CACHE_OUTCOMES
        .iter()
        .filter(|o| **o != "hit")
        .map(|o| format!("{} has no sample with outcome=\"{o}\"", lookups.name))
        .collect();
    assert_eq!(about(lookups), missing);
    assert!(about(pending).is_empty(), "{:?}", about(pending));

    // With every sample present, nothing is said about them, and a family of
    // the other page is not this page's to serve.
    let mut full = format!("{}{} 1\n{}", header(streams), streams.name, header(lookups));
    for outcome in super::CACHE_OUTCOMES {
        full.push_str(&format!("{}{{outcome=\"{outcome}\"}} 1\n", lookups.name));
    }
    full.push_str(&header(&super::PROXY_OUTBOX_BYTES));
    let problems = exposition_problems(Service::Proxy, Page::Debug, &full, &[]);
    assert!(problems.iter().all(|p| !p.starts_with(streams.name) && !p.starts_with(lookups.name)), "{problems:?}");
    assert!(problems.iter().any(|p| p.starts_with("streamscope_proxy_outbox_bytes is rendered but not in")), "{problems:?}");
}
