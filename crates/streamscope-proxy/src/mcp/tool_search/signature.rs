//! A tool as the whole `call` that runs it, or as the function a program calls:
//! what `search` shows a model in place of the JSON Schema, which is several times
//! longer. Where no program runs, a tool shown as a function would be called by
//! its own name, which no client knows.
//!
//! The schema is an upstream's, so nothing in it is trusted: every walk is
//! bounded by [`MAX_DEPTH`] and [`MAX_NODES`] (a `$ref` cycle ends there too),
//! every text is one line, and the whole answer by [`MAX_BYTES`]. What the
//! bounds leave out is counted in the text, never dropped silently, and what
//! has no Python type is `Any`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use serde_json::Value;

use super::CALL;
use crate::mcp::run_code::names;

const MAX_DEPTH: usize = 4;
const MAX_NODES: usize = 400;
const MAX_BYTES: usize = 6 * 1024;
/// Room kept for the closing line and the "more" note.
const TAIL_BYTES: usize = 160;
const MAX_ENUM: usize = 12;
const MAX_NAME_BYTES: usize = 128;
/// A server's name, a route's prefix and a tool's name, with room to spare.
const MAX_TOOL_NAME_BYTES: usize = 512;
/// Parts of a root `allOf`, and arms of a root union, that are read.
const MAX_PARTS: usize = 16;
const MAX_NOTES: usize = 4;
const MAX_TEXT_CHARS: usize = 200;
/// A return type longer than this is shown as its kind alone.
const MAX_RETURN_BYTES: usize = 1536;

/// Whether a tool's full name can be shown as it is, for `call` to be given
/// back: on one line, and short enough to leave room for the parameters.
pub(super) fn can_show(name: &str) -> bool {
    name.len() <= MAX_TOOL_NAME_BYTES && !name.chars().any(char::is_control)
}

/// `call(name="…", arguments={"a": <str>, "b": <int (optional)>})`, one parameter
/// a line, required ones first, each with the first words of its description as a
/// comment.
///
/// `tool` is one [`can_show`] accepts. Every required
/// parameter is named: one whose type is long gets a short one (`dict`), and
/// only a name that does not fit itself in [`MAX_BYTES`] or [`MAX_NAME_BYTES`]
/// is left out, counted in the closing note. Names are JSON strings: `call` takes
/// the upstream's exact spelling.
pub fn call_form(tool: &str, schema: Option<&Value>) -> String {
    form(format!("call(name={}, arguments={{", quoted(tool)), schema, false, "})")
}

/// The tool as the function a program calls, with the type of what it returns:
///
/// ```text
/// async def git__list(*,
///     repo: str,  # owner/name
///     page: int = ...,
/// ) -> list
/// ```
///
/// `function` is its Python name. Bounded as [`call_form`] is.
pub fn function_form(function: &str, schema: Option<&Value>, output: Option<&Value>) -> String {
    let end = format!(") -> {}", output.filter(|s| s.is_object()).map_or_else(|| "Any".into(), return_type));
    let shown = form(format!("async def {function}(*,"), schema, true, &end);
    // Python allows no bare `*`.
    shown.replacen("(*,)", "()", 1)
}

fn return_type(output: &Value) -> String {
    let mut walk = Walk { root: output, nodes: 0 };
    let full = walk.python_type(output, 0);
    if full.len() <= MAX_RETURN_BYTES { full } else { short_type(walk.resolve(output)).into() }
}

/// The parameters a program names otherwise than the tool does: the program's name, the tool's.
pub fn renamed_parameters(schema: Option<&Value>) -> HashMap<String, String> {
    let Some(root) = schema.filter(|s| s.is_object()) else { return HashMap::new() };
    let parameters = Walk { root, nodes: 0 }.root().parameters;
    let python = names::parameters(parameters.iter().map(|p| p.name));
    python.into_iter().filter(|(name, python)| name != python).map(|(name, python)| (python, name.to_owned())).collect()
}

/// `open`, one line a parameter, `close`. `python`: as a function's own parameters.
fn form(open: String, schema: Option<&Value>, python: bool, close: &str) -> String {
    let mut out = open;
    let Some(root) = schema.filter(|s| s.is_object()) else {
        out.push_str(close);
        return out;
    };
    let mut walk = Walk { root, nodes: 0 };
    let Root { mut parameters, notes } = walk.root();
    if python {
        let mut names = names::parameters(parameters.iter().map(|p| p.name));
        for p in &mut parameters {
            p.python = names.remove(p.name);
        }
    }
    let short_len = |p: &Parameter<'_>| p.line(walk.short(p), None).len();
    // Room kept for the required names still to come, so a long one before them
    // takes none of it.
    let mut kept: usize = parameters.iter().filter(|p| p.required && p.can_name()).map(short_len).sum();
    let notes: String = notes.iter().map(|n| format!("    # {n}\n")).collect();
    let used = out.len() + notes.len() + TAIL_BYTES;
    let mut left_out = 0usize;
    let mut left_out_required = 0usize;
    let mut lines = String::new();
    for p in &parameters {
        if !p.can_name() {
            left_out += 1;
            left_out_required += usize::from(p.required);
            continue;
        }
        let kind = walk.short(p);
        let short = p.line(kind, None);
        if p.required {
            kept = kept.saturating_sub(short.len());
        }
        let text = p.specs.iter().find_map(|s| std::iter::once(*s).chain(walk.parts(s)).find_map(|s| s.get("description")?.as_str()));
        let text = text.map(|t| one_line(t, MAX_TEXT_CHARS)).filter(|t| !t.is_empty());
        // An earlier parameter may have used up the walk: the kind is still known.
        let full = if walk.nodes >= MAX_NODES {
            kind.to_string()
        } else {
            either(p.specs.iter().map(|s| walk.python_type(s, 0)).collect())
        };
        let room = MAX_BYTES.saturating_sub(used + lines.len() + kept);
        let line = [p.line(&full, text.as_deref()), p.line(kind, text.as_deref()), short]
            .into_iter()
            .find(|line| line.len() <= room);
        match line {
            Some(line) => lines.push_str(&line),
            None => {
                left_out += 1;
                left_out_required += usize::from(p.required);
            }
        }
    }
    if lines.is_empty() && notes.is_empty() && left_out == 0 {
        out.push_str(close);
        return out;
    }
    out.push('\n');
    out.push_str(&lines);
    out.push_str(&notes);
    if left_out > 0 {
        let _ = writeln!(out, "    # {left_out} more parameters not shown, {left_out_required} of them required");
    }
    out.push_str(close);
    out
}

struct Parameter<'a> {
    name: &'a str,
    /// One, or one per arm that describes it: any of them may be the value's.
    specs: Vec<&'a Value>,
    required: bool,
    /// Its name in a program; `None` where the tool's own is shown.
    python: Option<String>,
}

impl Parameter<'_> {
    fn can_name(&self) -> bool {
        self.name.len() <= MAX_NAME_BYTES
    }

    fn line(&self, python_type: &str, text: Option<&str>) -> String {
        if let Some(python) = &self.python {
            let default = if self.required { "" } else { " = ..." };
            let own = (python != self.name).then(|| format!("{CALL}: {}", quoted(self.name)));
            let text: Vec<&str> = own.as_deref().into_iter().chain(text).collect();
            let text = if text.is_empty() { String::new() } else { format!("  # {}", text.join("; ")) };
            return format!("    {python}: {python_type}{default},{text}\n");
        }
        let optional = if self.required { "" } else { " (optional)" };
        let text = text.map(|t| format!("  # {t}")).unwrap_or_default();
        format!("    {}: <{python_type}{optional}>,{text}\n", quoted(self.name))
    }
}

/// The parameters of the whole root schema, the required ones first, and what a
/// signature cannot say about them.
struct Root<'a> {
    parameters: Vec<Parameter<'a>>,
    notes: Vec<String>,
}

/// The kind of a value alone, for a type too long to show.
fn short_type(spec: &Value) -> &'static str {
    match spec.get("type").and_then(Value::as_str) {
        Some("string") => "str",
        Some("integer") => "int",
        Some("number") => "float",
        Some("boolean") => "bool",
        Some("array") => "list",
        Some("object") => "dict",
        _ if spec.get("properties").is_some() => "dict",
        _ => "Any",
    }
}

struct Walk<'a> {
    root: &'a Value,
    nodes: usize,
}

impl<'a> Walk<'a> {
    /// The root's own `properties`, those of its `allOf` parts, and those of the
    /// arms of its `anyOf` and `oneOf`, which are optional: a note says which
    /// of them go together.
    fn root(&mut self) -> Root<'a> {
        let (parts, mut unread) = self.parts_and_rest(self.root);
        let mut arms: Vec<&'a Value> = Vec::new();
        let mut notes = Vec::new();
        for part in &parts {
            for (union, says) in [("anyOf", "at least one of"), ("oneOf", "exactly one of")] {
                let these = part.get(union).and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
                unread += these.len().saturating_sub(MAX_PARTS);
                let mut asked: Vec<String> = Vec::new();
                for arm in these.iter().take(MAX_PARTS) {
                    let (of_arm, rest) = self.parts_and_rest(arm);
                    unread += rest;
                    asked.push(of_arm.iter().flat_map(|p| required_names(p)).collect::<Vec<_>>().join(" and "));
                    arms.extend(of_arm);
                }
                // An arm that asks for nothing is met by giving nothing.
                if !asked.is_empty() && asked.iter().all(|names| !names.is_empty()) {
                    if notes.len() < MAX_NOTES {
                        notes.push(one_line(&format!("give {says}: {}", asked.join("; or ")), MAX_TEXT_CHARS));
                    } else {
                        unread += 1;
                    }
                }
            }
        }
        if unread > 0 {
            notes.push(format!("{unread} more forms of these parameters not shown"));
        }
        // Said by the schema, not left unsaid: a schema that says nothing accepts
        // more too, and then nobody meant it.
        let more = |part: &&&Value| part.get("additionalProperties").is_some_and(|a| a.is_object() || a == &Value::Bool(true));
        if parts.iter().any(|p| more(&p)) {
            notes.push("other parameters are accepted".into());
        }

        let required: HashSet<&str> = parts.iter().flat_map(|p| required_names(p)).collect();
        let mut parameters: Vec<Parameter<'a>> = Vec::new();
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for (i, part) in parts.iter().chain(&arms).enumerate() {
            for (name, spec) in part.get("properties").and_then(Value::as_object).into_iter().flatten() {
                match seen.get(name.as_str()) {
                    None => {
                        // The root's own word on a parameter stands for every arm.
                        seen.insert(name, if i < parts.len() { usize::MAX } else { parameters.len() });
                        parameters.push(Parameter { name, specs: vec![spec], required: required.contains(name.as_str()), python: None });
                    }
                    Some(&at) => {
                        if let Some(p) = parameters.get_mut(at) {
                            p.specs.push(spec);
                        }
                    }
                }
            }
        }
        // A required name the schema does not describe is still one the upstream asks for.
        let bare = parts.iter().chain(&arms).flat_map(|p| required_names(p)).filter(|n| seen.insert(n, usize::MAX).is_none());
        parameters.extend(bare.map(|name| Parameter { name, specs: vec![&Value::Null], required: required.contains(name), python: None }));
        // Stable: the schema's own order within each half.
        parameters.sort_by_key(|p| !p.required);
        Root { parameters, notes }
    }

    /// `spec` and the parts of its `allOf`, theirs included: all of them hold.
    fn parts(&self, spec: &'a Value) -> Vec<&'a Value> {
        self.parts_and_rest(spec).0
    }

    /// [`Self::parts`], and how many were seen past [`MAX_PARTS`].
    fn parts_and_rest(&self, spec: &'a Value) -> (Vec<&'a Value>, usize) {
        let mut parts = vec![self.resolve(spec)];
        let mut rest = 0;
        let mut next = 0;
        while next < parts.len() {
            let all = parts[next].get("allOf").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
            let room = MAX_PARTS - parts.len();
            rest += all.len().saturating_sub(room);
            parts.extend(all.iter().take(room).map(|p| self.resolve(p)));
            next += 1;
        }
        (parts, rest)
    }

    /// The kind of `p`'s value alone, when its arms agree on it.
    fn short(&self, p: &Parameter<'a>) -> &'static str {
        let mut kinds = p.specs.iter().map(|s| self.parts(s).into_iter().map(short_type).find(|k| *k != "Any").unwrap_or("Any"));
        let first = kinds.next().unwrap_or("Any");
        if kinds.all(|k| k == first) { first } else { "Any" }
    }

    /// Follow local `$ref`s, a few at most: a longer chain, a cycle or a
    /// remote one is left as it is and reads as `Any`.
    fn resolve(&self, mut spec: &'a Value) -> &'a Value {
        for _ in 0..MAX_DEPTH {
            let target = spec
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.strip_prefix('#'))
                .and_then(|p| self.root.pointer(p));
            match target {
                Some(t) => spec = t,
                None => break,
            }
        }
        spec
    }

    fn python_type(&mut self, spec: &'a Value, depth: usize) -> String {
        self.nodes += 1;
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return "Any".into();
        }
        let spec = self.resolve(spec);
        if let Some(only) = spec.get("const") {
            return literal(std::slice::from_ref(only));
        }
        if let Some(values) = spec.get("enum").and_then(Value::as_array) {
            return literal(values);
        }
        for union in ["anyOf", "oneOf"] {
            // An object with keys of its own is shown with its arms' keys beside them.
            if let Some(arms) = spec.get(union).and_then(Value::as_array).filter(|a| !a.is_empty() && spec.get("properties").is_none()) {
                let types = either(arms.iter().map(|a| self.python_type(a, depth + 1)).collect());
                // Arms that only restrict the value say no type: the spec's own holds.
                if types != "Any" {
                    return types;
                }
            }
        }
        match spec.get("type") {
            Some(Value::String(t)) => self.named_type(t, spec, depth),
            Some(Value::Array(names)) if !names.is_empty() => {
                let types = names
                    .iter()
                    .map(|n| n.as_str().map_or_else(|| "Any".into(), |n| self.named_type(n, spec, depth)))
                    .collect();
                either(types)
            }
            _ if spec.get("allOf").is_some() => self.all_of(spec, depth),
            _ if spec.get("properties").is_some() => self.named_type("object", spec, depth),
            _ => "Any".into(),
        }
    }

    /// The object its parts describe together, else the first type one of them states.
    fn all_of(&mut self, spec: &'a Value, depth: usize) -> String {
        let parts = self.parts(spec);
        if parts.iter().any(|p| p.get("properties").is_some()) {
            return self.object_type(&parts, depth);
        }
        let stated = parts[1..].iter().map(|p| self.python_type(p, depth + 1)).find(|t| t != "Any");
        stated.unwrap_or_else(|| "Any".into())
    }

    fn named_type(&mut self, name: &str, spec: &'a Value, depth: usize) -> String {
        match name {
            "string" => "str".into(),
            "integer" => "int".into(),
            "number" => "float".into(),
            "boolean" => "bool".into(),
            "null" => "None".into(),
            "array" => match spec.get("items") {
                Some(items) => format!("list[{}]", self.python_type(items, depth + 1)),
                None => "list".into(),
            },
            "object" => self.object_type(&self.parts(spec), depth),
            _ => "Any".into(),
        }
    }

    /// `{"a": str, "b": NotRequired[int]}`; an object that names no key is `dict`.
    fn object_type(&mut self, parts: &[&'a Value], depth: usize) -> String {
        let mut seen = HashSet::new();
        let arms = parts.iter().flat_map(|p| ["anyOf", "oneOf"].map(|union| p.get(union))).flatten();
        let arms: Vec<&'a Value> = arms.filter_map(Value::as_array).flatten().collect();
        let unread = arms.len() > MAX_PARTS;
        let arms: Vec<&'a Value> = arms.into_iter().take(MAX_PARTS).flat_map(|a| self.parts(a)).collect();
        let properties: Vec<(&String, &'a Value)> = parts
            .iter()
            .chain(&arms)
            .filter_map(|p| p.get("properties")?.as_object())
            .flatten()
            .filter(|(name, _)| seen.insert(name.as_str()))
            .collect();
        if properties.is_empty() || depth >= MAX_DEPTH {
            return "dict".into();
        }
        let required: HashSet<&str> = parts.iter().flat_map(|p| required_names(p)).collect();
        let mut out = String::from("{");
        let mut cut = false;
        for (i, (name, value)) in properties.into_iter().enumerate() {
            if self.nodes >= MAX_NODES || out.len() > MAX_BYTES || name.len() > MAX_NAME_BYTES {
                let _ = write!(out, "{}...", if i == 0 { "" } else { ", " });
                cut = true;
                break;
            }
            if i > 0 {
                out.push_str(", ");
            }
            let value = self.python_type(value, depth + 1);
            let key = quoted(name);
            if required.contains(name.as_str()) {
                let _ = write!(out, "{key}: {value}");
            } else {
                let _ = write!(out, "{key}: NotRequired[{value}]");
            }
        }
        if unread && !cut {
            out.push_str(", ...");
        }
        out.push('}');
        out
    }
}

fn required_names(object: &Value) -> Vec<&str> {
    object
        .get("required")
        .and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// `Literal["low", "high"]`; values Python cannot write in a `Literal`, or more
/// than [`MAX_ENUM`], end in `...`.
fn literal(values: &[Value]) -> String {
    let mut shown: Vec<String> = Vec::new();
    let mut cut = values.len() > MAX_ENUM;
    for value in values.iter().take(MAX_ENUM) {
        match value {
            Value::String(s) if s.len() <= MAX_NAME_BYTES => shown.push(quoted(s)),
            Value::Bool(b) => shown.push(if *b { "True" } else { "False" }.into()),
            Value::Number(n) => shown.push(n.to_string()),
            Value::Null => shown.push("None".into()),
            _ => cut = true,
        }
    }
    if shown.is_empty() {
        return "Any".into();
    }
    if cut {
        shown.push("...".into());
    }
    format!("Literal[{}]", shown.join(", "))
}

fn either(types: Vec<String>) -> String {
    let mut distinct: Vec<String> = Vec::new();
    for t in types {
        if t == "Any" {
            return t;
        }
        if !distinct.contains(&t) {
            distinct.push(t);
        }
    }
    distinct.join(" | ")
}

/// A JSON string is a Python string too, and holds no line break.
pub(super) fn quoted(s: &str) -> String {
    Value::String(s.to_string()).to_string()
}

/// `text` on one line, control characters and runs of blanks as one space.
pub(in crate::mcp) fn one_line(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut chars = 0usize;
    for word in text.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()) {
        if chars > 0 {
            out.push(' ');
            chars += 1;
        }
        for c in word.chars() {
            if chars >= max_chars {
                out.push('…');
                return out;
            }
            out.push(c);
            chars += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::{Map, json};

    #[test]
    fn a_call_lists_required_parameters_first_with_their_types() {
        let schema = json!({
            "type": "object",
            "properties": {
                "assignee": {"type": ["string", "null"]},
                "labels": {"type": "array", "items": {"type": "string"}},
                "priority": {"enum": ["low", "high"]},
                "project": {"type": "string", "description": "Project key,\n for example  ENG"},
                "weight": {"anyOf": [{"type": "integer"}, {"type": "number"}]},
            },
            "required": ["project", "priority"],
        });
        assert_eq!(
            call_form("jira__create_issue", Some(&schema)),
            r#"call(name="jira__create_issue", arguments={
    "priority": <Literal["low", "high"]>,
    "project": <str>,  # Project key, for example ENG
    "assignee": <str | None (optional)>,
    "labels": <list[str] (optional)>,
    "weight": <int | float (optional)>,
})"#
        );
    }

    #[test]
    fn a_function_names_its_parameters_as_python_can_and_says_what_it_returns() {
        let schema = json!({
            "properties": {
                "from": {"type": "string", "description": "First day"},
                "page-size": {"type": "integer"},
                "repo": {"type": "string", "description": "owner/name"},
            },
            "required": ["repo", "from"],
        });
        let output = json!({"type": "object", "required": ["items"], "properties": {
            "items": {"type": "array", "items": {"type": "string"}}, "next": {"type": "integer"}}});
        assert_eq!(
            function_form("git__list", Some(&schema), Some(&output)),
            r#"async def git__list(*,
    from_: str,  # call: "from"; First day
    repo: str,  # owner/name
    page_size: int = ...,  # call: "page-size"
) -> {"items": list[str], "next": NotRequired[int]}"#
        );
        let renamed = renamed_parameters(Some(&schema));
        assert_eq!(renamed, HashMap::from([("from_".into(), "from".into()), ("page_size".into(), "page-size".into())]));
    }

    #[test]
    fn a_function_without_parameters_or_output_schema_is_still_a_function() {
        for schema in [None, Some(json!({})), Some(json!(true))] {
            assert_eq!(function_form("ping", schema.as_ref(), None), "async def ping() -> Any");
        }
        assert_eq!(function_form("ping", None, Some(&json!({"type": "array"}))), "async def ping() -> list");
    }

    #[test]
    fn a_long_return_type_is_shown_as_its_kind() {
        let keys = |n: usize| -> Value {
            let properties: Map<String, Value> = (0..n).map(|i| (format!("key_{i:04}"), json!({"type": "string"}))).collect();
            json!({"type": "object", "properties": properties})
        };
        assert!(function_form("t", None, Some(&keys(3))).contains("key_0002"));
        assert_eq!(function_form("t", None, Some(&keys(300))), "async def t() -> dict");
    }

    #[test]
    fn a_tool_without_parameters_takes_no_arguments() {
        for schema in [None, Some(json!({})), Some(json!({"type": "object", "properties": {}})), Some(json!(true))] {
            assert_eq!(call_form("ping", schema.as_ref()), r#"call(name="ping", arguments={})"#);
        }
    }

    #[test]
    fn a_nested_object_marks_its_optional_keys() {
        let schema = json!({
            "properties": {"at": {"type": "object", "required": ["day"],
                "properties": {"day": {"type": "string"}, "hour": {"type": "integer"}}}},
            "required": ["at"],
        });
        let text = call_form("t", Some(&schema));
        assert!(text.contains(r#""at": <{"day": str, "hour": NotRequired[int]}>,"#), "{text}");
    }

    #[test]
    fn a_name_is_quoted_as_the_upstream_spells_it() {
        let schema = json!({"properties": {"issue-id": {"type": "string"}}, "required": ["issue-id"]});
        assert!(call_form("t", Some(&schema)).contains(r#""issue-id": <str>,"#));
    }

    #[test]
    fn a_local_reference_is_followed_and_a_cycle_ends() {
        let schema = json!({
            "$defs": {"Node": {"type": "object", "properties": {"next": {"$ref": "#/$defs/Node"}}},
                      "Loop": {"$ref": "#/$defs/Loop"},
                      "Id": {"type": "integer", "description": "The id"}},
            "properties": {"id": {"$ref": "#/$defs/Id"}, "loop": {"$ref": "#/$defs/Loop"},
                           "node": {"$ref": "#/$defs/Node"}, "far": {"$ref": "https://example.com/x"}},
        });
        let text = call_form("t", Some(&schema));
        assert!(text.contains(r#""id": <int (optional)>,  # The id"#), "{text}");
        assert!(text.contains(r#""loop": <Any"#), "{text}");
        assert!(text.contains(r#""far": <Any"#), "{text}");
        assert!(text.contains(r#""node": <{"next""#), "{text}");
    }

    #[test]
    fn a_required_name_without_a_description_is_still_listed() {
        let text = call_form("t", Some(&json!({"required": ["ghost"]})));
        assert!(text.contains(r#""ghost": <Any>,"#), "{text}");
    }

    #[test]
    fn what_does_not_fit_is_counted() {
        let names: Vec<String> = (0..2000).map(|i| format!("parameter_{i}")).collect();
        let properties: Map<String, Value> = names.iter().map(|n| (n.clone(), json!({"type": "string"}))).collect();
        let text = call_form("t", Some(&json!({"properties": properties, "required": names})));
        let shown = text.matches("parameter_").count();
        assert!(shown > 0 && text.len() <= MAX_BYTES, "{} bytes", text.len());
        assert!(text.contains(&format!("{} more parameters not shown, {} of them required", 2000 - shown, 2000 - shown)));
    }

    #[test]
    fn a_type_too_long_to_show_keeps_the_parameters_name() {
        // Its rendered type is over the limit whole; the ones after it are still named.
        let block = |i: usize| json!({"type": "object", "properties": {format!("kind_{i}"): {"enum": [format!("{i:0>90}")]}}});
        let blocks: Vec<Value> = (0..80).map(block).collect();
        let schema = json!({
            "properties": {
                "children": {"type": "array", "items": {"anyOf": blocks}, "description": "The page's blocks"},
                "title": {"type": "string"},
            },
            "required": ["children", "title"],
        });
        let text = call_form("t", Some(&schema));
        assert_eq!(text, r#"call(name="t", arguments={
    "children": <list>,  # The page's blocks
    "title": <str>,
})"#);
    }

    #[test]
    fn a_large_parameter_leaves_the_next_ones_their_kind() {
        let arms: Vec<Value> = (0..MAX_NODES).map(|_| json!({"type": "string"})).collect();
        let schema = json!({
            "properties": {"children": {"anyOf": arms}, "limit": {"type": "integer"}, "title": {"type": "string"}},
            "required": ["children", "title"],
        });
        let text = call_form("t", Some(&schema));
        assert!(text.contains(r#""title": <str>"#) && text.contains(r#""limit": <int (optional)>"#), "{text}");
    }

    #[test]
    fn a_parameters_own_description_comes_before_its_types() {
        let schema = json!({
            "$defs": {"Id": {"type": "string", "description": "An issue id"}},
            "properties": {"from": {"$ref": "#/$defs/Id", "description": "Issue to copy from"}, "to": {"$ref": "#/$defs/Id"}},
        });
        let text = call_form("t", Some(&schema));
        assert!(text.contains("# Issue to copy from\n") && text.contains("# An issue id\n"), "{text}");
    }

    #[test]
    fn arms_that_only_restrict_a_value_keep_its_type() {
        let schema = json!({"properties": {
            "target": {"type": "object", "properties": {"id": {"type": "string"}},
                       "oneOf": [{"required": ["id"]}, {"properties": {"url": {"type": "string"}}, "required": ["url"]}]},
            "to": {"type": "string", "anyOf": [{"format": "uri"}, {"format": "email"}]},
            "any": {"anyOf": [{"format": "uri"}]},
        }});
        assert_eq!(
            call_form("t", Some(&schema)),
            r#"call(name="t", arguments={
    "any": <Any (optional)>,
    "target": <{"id": NotRequired[str], "url": NotRequired[str]} (optional)>,
    "to": <str (optional)>,
})"#
        );
    }

    #[test]
    fn a_root_arm_made_of_parts_shows_its_parameters() {
        let arm = |name: &str| json!({"allOf": [{"$ref": "#/$defs/Base"}, {"properties": {name: {"type": "integer"}}, "required": [name]}]});
        let schema = json!({
            "$defs": {"Base": {"properties": {"who": {"type": "string"}}, "required": ["who"]}},
            "oneOf": [arm("id"), arm("row")],
        });
        assert_eq!(
            call_form("t", Some(&schema)),
            r#"call(name="t", arguments={
    "who": <str (optional)>,
    "id": <int (optional)>,
    "row": <int (optional)>,
    # give exactly one of: who and id; or who and row
})"#
        );
    }

    #[test]
    fn forms_past_the_bound_are_counted() {
        let shown = |arms: usize| {
            let arms: Vec<Value> = (0..arms).map(|i| json!({"properties": {format!("p{i}"): {}}})).collect();
            call_form("t", Some(&json!({"anyOf": arms})))
        };
        assert!(!shown(MAX_PARTS).contains("not shown"));
        assert!(shown(MAX_PARTS + 4).contains("# 4 more forms of these parameters not shown"));
        let nested = |arms: usize| {
            let arms: Vec<Value> = (0..arms).map(|_| json!({"required": ["a"]})).collect();
            call_form("t", Some(&json!({"properties": {"o": {"properties": {"a": {"type": "string"}}, "anyOf": arms}}})))
        };
        assert!(nested(MAX_PARTS).contains(r#"{"a": NotRequired[str]}"#));
        assert!(nested(MAX_PARTS + 1).contains(r#"{"a": NotRequired[str], ...}"#));
    }

    #[test]
    fn a_parameter_made_of_parts_shows_what_they_say() {
        let schema = json!({
            "$defs": {
                "Filter": {"type": "object", "description": "What to keep", "required": ["state"],
                           "properties": {"state": {"enum": ["open", "closed"]}}},
                "Page": {"properties": {"size": {"type": "integer"}}},
                "Kind": {"enum": ["bug", "task"]},
            },
            "properties": {
                "filter": {"allOf": [{"$ref": "#/$defs/Filter"}, {"$ref": "#/$defs/Page"}]},
                "kind": {"allOf": [{"$ref": "#/$defs/Kind"}], "description": "Which ones"},
                "loop": {"allOf": [{"$ref": "#/properties/loop"}]},
            },
        });
        assert_eq!(
            call_form("t", Some(&schema)),
            r#"call(name="t", arguments={
    "filter": <{"state": Literal["open", "closed"], "size": NotRequired[int]} (optional)>,  # What to keep
    "kind": <Literal["bug", "task"] (optional)>,  # Which ones
    "loop": <Any (optional)>,
})"#
        );
    }

    #[test]
    fn a_root_made_of_parts_shows_every_parameter() {
        let schema = json!({
            "type": "object",
            "allOf": [{"$ref": "#/$defs/Base"}, {"properties": {"team": {"type": "string"}}}],
            "$defs": {"Base": {"properties": {"org": {"type": "string"}}, "required": ["org"]}},
            "oneOf": [{"properties": {"id": {"type": "integer"}}, "required": ["id"]},
                      {"properties": {"url": {"type": "string"}, "ref": {"type": "string"}}, "required": ["url", "ref"]}],
            "additionalProperties": {"type": "string"},
        });
        assert_eq!(
            call_form("fetch", Some(&schema)),
            r#"call(name="fetch", arguments={
    "org": <str>,
    "team": <str (optional)>,
    "id": <int (optional)>,
    "ref": <str (optional)>,
    "url": <str (optional)>,
    # give exactly one of: id; or url and ref
    # other parameters are accepted
})"#
        );
        // Arms that only choose among the root's own parameters.
        let schema = json!({"properties": {"a": {"type": "string"}, "b": {"type": "string"}},
                            "anyOf": [{"required": ["a"]}, {"required": ["b"]}]});
        let text = call_form("t", Some(&schema));
        assert!(text.contains(r#""a": <str (optional)>"#) && text.contains("# give at least one of: a; or b"), "{text}");
        // A tag each arm fixes takes any of their values.
        let schema = json!({"oneOf": [
            {"properties": {"kind": {"const": "file"}, "path": {"type": "string"}}, "required": ["kind", "path"]},
            {"properties": {"kind": {"const": "url"}, "url": {"type": "string"}}, "required": ["kind", "url"]}]});
        let text = call_form("t", Some(&schema));
        assert!(text.contains(r#""kind": <Literal["file"] | Literal["url"] (optional)>"#), "{text}");
        // One arm asks for nothing: nothing has to be given.
        let schema = json!({"oneOf": [{"properties": {"id": {"type": "string"}}, "required": ["id"]},
                                      {"properties": {"query": {"type": "string"}}}]});
        assert_eq!(call_form("t", Some(&schema)), r#"call(name="t", arguments={
    "id": <str (optional)>,
    "query": <str (optional)>,
})"#);
    }

    #[test]
    fn a_name_is_shown_whole_or_not_at_all() {
        let long = "n".repeat(MAX_TOOL_NAME_BYTES);
        assert!(can_show(&long) && call_form(&long, None) == format!(r#"call(name="{long}", arguments={{}})"#));
        assert!(!can_show(&format!("{long}n")) && !can_show("a\nb"));
        assert_eq!(call_form("two  blanks", None), r#"call(name="two  blanks", arguments={})"#);
    }

    #[test]
    fn an_enum_is_shown_whole_up_to_its_limit() {
        let values = |n: usize| (0..n).map(|i| json!(i)).collect::<Vec<_>>();
        assert!(!literal(&values(MAX_ENUM)).contains("..."));
        assert!(literal(&values(MAX_ENUM + 1)).ends_with(", ...]"));
    }

    fn any_schema() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            ".{0,40}".prop_map(Value::from),
            prop_oneof![Just("string"), Just("object"), Just("array"), Just("null"), Just("#"), Just("#/properties")]
                .prop_map(Value::from),
        ];
        let word = prop_oneof![
            Just("type"), Just("properties"), Just("required"), Just("items"), Just("anyOf"), Just("oneOf"),
            Just("allOf"), Just("additionalProperties"),
            Just("enum"), Just("const"), Just("$ref"), Just("description"), Just("$defs"), Just("a"), Just("é \n\"")
        ];
        leaf.prop_recursive(6, 128, 8, move |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..8).prop_map(Value::from),
                prop::collection::vec((word.clone(), inner), 0..8)
                    .prop_map(|kv| Value::Object(kv.into_iter().map(|(k, v)| (k.to_string(), v)).collect())),
            ]
        })
    }

    proptest! {
        /// Any JSON gives a bounded text. It does not claim valid Python.
        #[test]
        fn any_schema_gives_a_bounded_text(schema in any_schema(), name in "[ -~é]{0,300}") {
            prop_assume!(can_show(&name));
            let text = call_form(&name, Some(&schema));
            prop_assert!(text.len() <= MAX_BYTES, "{} bytes", text.len());
        }

        #[test]
        fn every_required_parameter_is_named(
            names in prop::collection::btree_set("[^\\x00-\\x1f]{1,24}", 1..20), described in any::<bool>()
        ) {
            let properties: Map<String, Value> =
                names.iter().filter(|_| described).map(|n| (n.clone(), json!({"type": "string"}))).collect();
            let text = call_form("t", Some(&json!({"properties": properties, "required": names})));
            for name in &names {
                prop_assert!(text.contains(&format!("    {}: ", quoted(name))), "{name:?} missing from {text}");
            }
        }
    }
}
