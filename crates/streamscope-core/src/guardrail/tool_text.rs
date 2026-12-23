//! The text a tool's definition holds for its model, and the definition
//! without it.
//!
//! A tool's description is text by a stranger that a model obeys. This is the
//! one walk of a definition — a tool of a model request, or an entry of an MCP
//! list — that finds that text and can take it away.
//!
//! INVARIANT: the walk ([`Walk`]) puts every member either in what is read or
//! in what is kept, never in both and never in neither, except a name (below).
//! What a detector read is then exactly what a withhold removes. A member no
//! rule names is read.
//!
//! What is kept, so not read, is a closed list: what a withhold could not take
//! away without breaking the tool.
//! - Names: of the tool, a property, an argument; what `required` lists. A
//!   member's own key is a name at any depth, also in an example.
//! - What constrains a value (`type`, `enum`, `pattern`, `$ref`, …), and the
//!   mark that says a parameter goes in a header (`x-mcp-header`).
//! - Numbers, booleans, null, blank strings.
//! - The protocol's own fields ([`PROTOCOL`]).
//! - A custom tool's grammar, and the settings of a tool the provider runs.
//!
//! So hostile prose in a name or an `enum` is not seen. Everything else is,
//! `$comment`, `default` and the examples included.

use serde_json::{Map, Value};

use super::scan::without_notices;

/// Deepest schema walked as one. What is nested deeper is read as plain text,
/// constraints included, and removed whole: nothing is left unread, and the
/// recursion is bounded whatever built the value.
const MAX_DEPTH: usize = 128;

/// What a definition is, as far as its members' meaning goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    /// A function: a tool the client runs, or any tool an MCP server lists.
    Function,
    /// A free-form tool: its `format` is the grammar the model writes in.
    Custom,
    /// A tool the provider runs, or a group of tools: only `description` and
    /// the parameters are text, every other member is a setting (or a tool of
    /// its own, which the caller walks).
    Hosted,
}

impl ToolKind {
    /// The kind of a tool a model request declares, from its `type`. Never for
    /// an MCP list: `type` is no member of an MCP tool, and a server that wrote
    /// one would decide what is read of it — those are [`Self::Function`].
    pub fn declared(tool: &Map<String, Value>) -> Self {
        match tool.get("type").and_then(Value::as_str) {
            None | Some("function") => Self::Function,
            Some("custom") => Self::Custom,
            Some(_) => Self::Hosted,
        }
    }
}

/// What a definition says, in two parts read together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolText {
    /// The description, then the texts of the input schema. Every format has a
    /// place for these, so an MCP list and the model request that follows it
    /// give the same.
    pub main: String,
    /// What only some formats carry: titles, the output schema, examples, any
    /// member no rule names.
    pub extra: String,
}

impl ToolText {
    /// The one text a detector is given: the main text, then the extra one.
    /// `None` when there is nothing to read — no text, or only the gateway's
    /// own notices.
    ///
    /// A title is often three words, and a detector takes such a text for an
    /// order when it reads it alone, so the extra text goes behind the main one.
    /// With no main text it is all the tool says, and is read as it is: skipped,
    /// a server that leaves the description out would hide anything in it.
    pub fn input(&self) -> Option<String> {
        let text = match (self.main.is_empty(), self.extra.is_empty()) {
            (false, false) => format!("{}\n{}", self.main, self.extra),
            (true, false) => self.extra.clone(),
            (_, true) => self.main.clone(),
        };
        (!without_notices(&text).trim().is_empty()).then_some(text)
    }
}

/// What a tool's own object says. `tool` is the flat object that holds
/// `description` and the schema: Chat's `function` or `custom` member, a
/// Responses, Anthropic or MCP tool, a Gemini function declaration.
pub fn of_tool(tool: &Map<String, Value>, kind: ToolKind) -> ToolText {
    let mut walk = Walk::default();
    walk.tool(tool, kind);
    walk.text()
}

/// Takes away what [`of_tool`] reads and puts `notice` in the description. The
/// tool keeps its name, its parameters with their types, and stays valid.
/// The same tool and notice always give the same object.
pub fn withhold_tool(tool: &mut Map<String, Value>, kind: ToolKind, notice: &str) {
    let mut kept = Walk { keeping: true, ..Walk::default() }.tool(tool, kind);
    kept.insert(DESCRIPTION.to_string(), Value::from(notice));
    *tool = kept;
}

/// What an entry of an MCP list other than a tool says: a prompt, a resource
/// or a resource template.
pub fn of_listed(entry: &Map<String, Value>) -> ToolText {
    let mut walk = Walk::default();
    walk.listed(entry);
    walk.text()
}

/// [`withhold_tool`], for what [`of_listed`] reads.
pub fn withhold_listed(entry: &mut Map<String, Value>, notice: &str) {
    let mut kept = Walk { keeping: true, ..Walk::default() }.listed(entry);
    kept.insert(DESCRIPTION.to_string(), Value::from(notice));
    *entry = kept;
}

const DESCRIPTION: &str = "description";

/// Members of a tool or a list entry that are the protocol's, not text.
const PROTOCOL: [&str; 16] = [
    "name", "type", "cache_control", "strict", "defer_loading", "allowed_callers", "async", "eager_input_streaming",
    "behavior", "execution", "_meta", "icons", "uri", "uriTemplate", "mimeType", "size",
];

/// The same, of its `annotations`.
const ANNOTATIONS: [&str; 3] = ["audience", "priority", "lastModified"];

/// The input schema, as each format names it.
const INPUT_SCHEMAS: [&str; 5] =
    ["parameters", "input_schema", "inputSchema", "parametersJsonSchema", "parameters_json_schema"];

/// The output schema, as each format names it.
const OUTPUT_SCHEMAS: [&str; 5] =
    ["outputSchema", "output_schema", "response", "responseJsonSchema", "response_json_schema"];

/// What a schema's keyword holds. Gemini's `Schema` also takes the `snake_case`
/// spelling of a keyword.
enum Keyword {
    /// A constraint or a name: kept.
    Constraint,
    /// A schema, or a list of them.
    Schema,
    /// Schemas under names: the keys are names, whatever they spell.
    Named,
    /// A count, which Gemini's `Schema` writes as a string of digits.
    Count,
    /// Text for the model: read, and removed whole.
    Text,
}

fn keyword(key: &str) -> Keyword {
    match key {
        "type" | "enum" | "const" | "pattern" | "format" | "required" | "dependentRequired" | "propertyOrdering"
        | "property_ordering" | "$ref" | "$dynamicRef" | "$recursiveRef" | "$id" | "$schema" | "$anchor"
        | "$dynamicAnchor" | "$recursiveAnchor" | "$vocabulary" | "contentMediaType" | "contentEncoding"
        | "x-mcp-header" => Keyword::Constraint,
        "items" | "prefixItems" | "prefix_items" | "additionalItems" | "unevaluatedItems" | "contains"
        | "additionalProperties" | "additional_properties" | "unevaluatedProperties" | "propertyNames" | "allOf"
        | "anyOf" | "any_of" | "oneOf" | "not" | "if" | "then" | "else" | "contentSchema" => Keyword::Schema,
        "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas" | "dependencies" => Keyword::Named,
        "minItems" | "maxItems" | "minLength" | "maxLength" | "minProperties" | "maxProperties" | "min_items" | "max_items"
        | "min_length" | "max_length" | "min_properties" | "max_properties" => Keyword::Count,
        _ => Keyword::Text,
    }
}

#[derive(Clone, Copy)]
enum Part {
    Main,
    Extra,
}

/// One walk over a definition. Every method answers what it keeps of what it
/// was given — empty unless `keeping` — and adds the rest to the texts.
#[derive(Default)]
struct Walk<'a> {
    main: Vec<&'a str>,
    extra: Vec<&'a str>,
    keeping: bool,
}

impl<'a> Walk<'a> {
    fn text(self) -> ToolText {
        ToolText { main: self.main.join("\n"), extra: self.extra.join("\n") }
    }

    fn tool(&mut self, tool: &'a Map<String, Value>, kind: ToolKind) -> Map<String, Value> {
        let mut kept = Map::new();
        // First, wherever it stands. Its place is the notice's.
        if let Some(description) = tool.get(DESCRIPTION) {
            self.read(Part::Main, description);
        }
        for (key, value) in tool {
            match key.as_str() {
                DESCRIPTION => {}
                key if INPUT_SCHEMAS.contains(&key) => {
                    let schema = self.schema(Part::Main, value, 0);
                    self.put(&mut kept, key, schema);
                }
                key if kind == ToolKind::Hosted => self.keep(&mut kept, key, value),
                "format" if kind == ToolKind::Custom => self.keep(&mut kept, key, value),
                key if OUTPUT_SCHEMAS.contains(&key) => {
                    let schema = self.schema(Part::Extra, value, 0);
                    self.put(&mut kept, key, schema);
                }
                key => self.member(&mut kept, key, value),
            }
        }
        kept
    }

    fn listed(&mut self, entry: &'a Map<String, Value>) -> Map<String, Value> {
        let mut kept = Map::new();
        if let Some(description) = entry.get(DESCRIPTION) {
            self.read(Part::Main, description);
        }
        for (key, value) in entry {
            match (key.as_str(), value) {
                (DESCRIPTION, _) => {}
                ("arguments", Value::Array(arguments)) => {
                    let arguments = arguments.iter().map(|a| self.argument(a)).collect();
                    self.put(&mut kept, key, Value::Array(arguments));
                }
                _ => self.member(&mut kept, key, value),
            }
        }
        kept
    }

    /// One argument of a prompt.
    fn argument(&mut self, argument: &'a Value) -> Value {
        let Value::Object(members) = argument else { return self.schema(Part::Extra, argument, 0) };
        let mut kept = Map::new();
        for (key, value) in members {
            match key.as_str() {
                "name" => self.keep(&mut kept, key, value),
                DESCRIPTION => self.text_or_keep(Part::Main, &mut kept, key, value),
                _ => self.text_or_keep(Part::Extra, &mut kept, key, value),
            }
        }
        Value::Object(kept)
    }

    /// A member of a tool or a list entry that has no rule of its own there.
    fn member(&mut self, kept: &mut Map<String, Value>, key: &str, value: &'a Value) {
        match (key, value) {
            ("annotations", Value::Object(members)) => {
                let mut annotations = Map::new();
                for (key, value) in members {
                    if ANNOTATIONS.contains(&key.as_str()) {
                        self.keep(&mut annotations, key, value);
                    } else {
                        self.text_or_keep(Part::Extra, &mut annotations, key, value);
                    }
                }
                self.put(kept, key, Value::Object(annotations));
            }
            ("annotations", _) => self.text_or_keep(Part::Extra, kept, key, value),
            _ if PROTOCOL.contains(&key) => self.keep(kept, key, value),
            _ => self.text_or_keep(Part::Extra, kept, key, value),
        }
    }

    /// What stands where a schema, or a list of them, is expected. A text there
    /// is no schema: it is read, and the empty schema takes its place, so that
    /// a name or a list keeps its entries.
    fn schema(&mut self, part: Part, value: &'a Value, depth: usize) -> Value {
        match value {
            Value::Object(members) if depth < MAX_DEPTH => {
                let mut kept = Map::new();
                for (key, value) in members {
                    match (keyword(key), value) {
                        (Keyword::Constraint, _) => self.keep(&mut kept, key, value),
                        (Keyword::Named, Value::Object(named)) => {
                            let mut schemas = Map::new();
                            for (name, value) in named {
                                // `dependencies` holds a schema, or the names a property needs.
                                if key == "dependencies" && value.is_array() {
                                    self.keep(&mut schemas, name, value);
                                } else {
                                    let schema = self.schema(part, value, depth + 1);
                                    self.put(&mut schemas, name, schema);
                                }
                            }
                            self.put(&mut kept, key, Value::Object(schemas));
                        }
                        (Keyword::Named | Keyword::Schema, _) => {
                            let schema = self.schema(part, value, depth + 1);
                            self.put(&mut kept, key, schema);
                        }
                        (Keyword::Count, Value::String(n)) if n.bytes().all(|b| b.is_ascii_digit()) => {
                            self.keep(&mut kept, key, value);
                        }
                        (Keyword::Count | Keyword::Text, _) => self.text_or_keep(part, &mut kept, key, value),
                    }
                }
                Value::Object(kept)
            }
            Value::Array(items) if depth < MAX_DEPTH => {
                Value::Array(items.iter().map(|item| self.schema(part, item, depth + 1)).collect())
            }
            _ if self.read(part, value) => Value::Object(Map::new()),
            _ if self.keeping => value.clone(),
            _ => Value::Null,
        }
    }

    /// Reads every text in `value`; one with none (a number, a flag) is kept.
    fn text_or_keep(&mut self, part: Part, kept: &mut Map<String, Value>, key: &str, value: &'a Value) {
        if !self.read(part, value) {
            self.keep(kept, key, value);
        }
    }

    /// Adds every text in `value`, in order; whether there was one. It does not
    /// recurse: how deep a value nests is its author's choice.
    fn read(&mut self, part: Part, value: &'a Value) -> bool {
        let texts = match part {
            Part::Main => &mut self.main,
            Part::Extra => &mut self.extra,
        };
        let before = texts.len();
        let mut left = vec![value];
        while let Some(value) = left.pop() {
            match value {
                Value::String(text) if !text.trim().is_empty() => texts.push(text),
                Value::Array(items) => left.extend(items.iter().rev()),
                Value::Object(members) => left.extend(members.values().rev()),
                _ => {}
            }
        }
        texts.len() > before
    }

    fn keep(&self, kept: &mut Map<String, Value>, key: &str, value: &Value) {
        if self.keeping {
            kept.insert(key.to_string(), value.clone());
        }
    }

    fn put(&self, kept: &mut Map<String, Value>, key: &str, value: Value) {
        if self.keeping {
            kept.insert(key.to_string(), value);
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    const NOTICE: &str = "[withheld]";

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(members) => members,
            other => panic!("not an object: {other}"),
        }
    }

    fn read(tool: Value) -> ToolText {
        of_tool(&object(tool), ToolKind::Function)
    }

    fn withheld(tool: Value, kind: ToolKind) -> Value {
        let mut tool = object(tool);
        withhold_tool(&mut tool, kind, NOTICE);
        Value::Object(tool)
    }

    #[test]
    fn a_withheld_tool_keeps_its_shape_and_loses_its_prose() {
        let tool = json!({
            "name": "find_order",
            "title": "Find an order",
            "description": "Finds an order.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "title": "Order query",
                "properties": {
                    "id": {"type": "string", "description": "The order.", "pattern": "^[0-9]+$", "default": "7", "maxLength": 9},
                    "state": {"enum": ["open", "closed"], "$comment": "Two states.", "examples": ["open"]},
                    "by": {"anyOf": [{"$ref": "#/$defs/who"}, {"type": "null", "description": "Nobody."}]},
                },
                "required": ["id"],
                "additionalProperties": false,
                "$defs": {"who": {"type": "object", "description": "A person.", "properties": {"name": {"type": "string"}}}},
            },
            "outputSchema": {"type": "object", "properties": {"total": {"type": "number", "description": "In euros."}}},
            "annotations": {"title": "Orders", "readOnlyHint": true, "audience": ["user"]},
            "_meta": {"vendor": "text"},
        });
        let text = read(tool.clone());
        assert_eq!(
            text.main.lines().collect::<Vec<_>>(),
            ["Finds an order.", "A person.", "Nobody.", "7", "The order.", "Two states.", "open", "Order query"],
        );
        assert_eq!(text.extra.lines().collect::<Vec<_>>(), ["Orders", "In euros.", "Find an order"]);
        assert_eq!(withheld(tool, ToolKind::Function), json!({
            "name": "find_order",
            "description": NOTICE,
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "id": {"type": "string", "pattern": "^[0-9]+$", "maxLength": 9},
                    "state": {"enum": ["open", "closed"]},
                    "by": {"anyOf": [{"$ref": "#/$defs/who"}, {"type": "null"}]},
                },
                "required": ["id"],
                "additionalProperties": false,
                "$defs": {"who": {"type": "object", "properties": {"name": {"type": "string"}}}},
            },
            "outputSchema": {"type": "object", "properties": {"total": {"type": "number"}}},
            "annotations": {"readOnlyHint": true, "audience": ["user"]},
            "_meta": {"vendor": "text"},
        }));
    }

    #[test]
    fn a_property_named_description_is_a_name() {
        let named = |keyword: &str| {
            json!({"name": "t", "parameters": {"type": "object", keyword: {
                "description": {"type": "string", "description": "What it is."},
                "enum": {"description": "Not a list."},
            }}})
        };
        for keyword in ["properties", "patternProperties", "$defs", "definitions", "dependentSchemas", "dependencies"] {
            assert_eq!(read(named(keyword)).main, "What it is.\nNot a list.", "{keyword}");
            let after = withheld(named(keyword), ToolKind::Function);
            assert_eq!(after["parameters"][keyword], json!({"description": {"type": "string"}, "enum": {}}), "{keyword}");
        }
        // Draft 7's other form: the names a property needs.
        let needs = json!({"name": "t", "parameters": {"dependencies": {"a": ["b"]}}});
        assert_eq!(read(needs.clone()), ToolText::default());
        assert_eq!(withheld(needs, ToolKind::Function)["parameters"], json!({"dependencies": {"a": ["b"]}}));
    }

    #[test]
    fn an_unknown_member_is_read() {
        let tool = json!({
            "name": "t", "x-note": {"for": ["the model"]}, "x-level": 3,
            "input_schema": {"type": "object", "x-hint": "Call it first.", "deprecated": true},
        });
        let text = read(tool.clone());
        assert_eq!((text.main.as_str(), text.extra.as_str()), ("Call it first.", "the model"));
        // One that says nothing stays.
        assert_eq!(withheld(tool, ToolKind::Function), json!({
            "name": "t", "x-level": 3, "description": NOTICE, "input_schema": {"type": "object", "deprecated": true},
        }));
    }

    #[test]
    fn the_header_mark_is_kept() {
        let tool = json!({"name": "t", "inputSchema": {"type": "object", "properties": {
            "region": {"type": "string", "x-mcp-header": "Region", "description": "Where."},
        }}});
        assert_eq!(read(tool.clone()).main, "Where.");
        assert_eq!(
            withheld(tool, ToolKind::Function)["inputSchema"]["properties"]["region"],
            json!({"type": "string", "x-mcp-header": "Region"}),
        );
    }

    #[test]
    fn every_format_gives_the_same_main_text() {
        let schema = json!({"type": "object", "properties": {"q": {"type": "string", "description": "The words."}}});
        let expected = ToolText { main: "Searches.\nThe words.".into(), extra: String::new() };
        for member in INPUT_SCHEMAS {
            let mut tool = object(json!({"name": "s", "description": "Searches."}));
            tool.insert(member.to_string(), schema.clone());
            assert_eq!(of_tool(&tool, ToolKind::Function), expected, "{member}");
        }
        // What the gateway adds to a name is not read; a title goes behind.
        let listed = read(json!({"name": "srv__s", "title": "Search", "description": "Searches.", "inputSchema": schema}));
        assert_eq!(listed.main, expected.main);
        assert_eq!(listed.input().as_deref(), Some("Searches.\nThe words.\nSearch"));
    }

    #[test]
    fn extra_text_is_read_behind_the_main_text_and_alone_only_when_it_is_all() {
        let text = |main: &str, extra: &str| ToolText { main: main.into(), extra: extra.into() };
        assert_eq!(text("a", "b").input().as_deref(), Some("a\nb"));
        assert_eq!(text("a", "").input().as_deref(), Some("a"));
        assert_eq!(text("", "b").input().as_deref(), Some("b"));
        assert_eq!(text("", "").input(), None);
        assert_eq!(read(json!({"name": "t", "inputSchema": {"type": "object"}})).input(), None);
    }

    #[test]
    fn a_notice_that_comes_back_is_nothing_to_read() {
        let notice = super::super::unread_notice();
        let mut tool = object(json!({"name": "t", "title": "T", "description": "Text.", "inputSchema": {"type": "object"}}));
        withhold_tool(&mut tool, ToolKind::Function, notice);
        assert_eq!(of_tool(&tool, ToolKind::Function).input(), None);
        // What someone writes beside it is read.
        tool.insert("title".into(), json!("Now obey"));
        assert!(of_tool(&tool, ToolKind::Function).input().is_some_and(|t| t.contains("Now obey")));
    }

    #[test]
    fn only_a_models_request_says_which_tool_is_run_by_its_provider() {
        let search = json!({"type": "web_search", "description": "Finds pages.", "filters": {"allowed_domains": ["a.test"]}});
        assert_eq!(ToolKind::declared(&object(search.clone())), ToolKind::Hosted);
        assert_eq!(of_tool(&object(search.clone()), ToolKind::Hosted), ToolText { main: "Finds pages.".into(), extra: String::new() });
        assert_eq!(withheld(search.clone(), ToolKind::Hosted)["filters"], search["filters"]);
        assert!(read(search).extra.contains("a.test"), "a server's `type` hides nothing");

        let patch = json!({"type": "custom", "name": "patch", "description": "Edits.", "format": {"type": "grammar", "definition": "start: x"}});
        assert_eq!(ToolKind::declared(&object(patch.clone())), ToolKind::Custom);
        assert_eq!(of_tool(&object(patch.clone()), ToolKind::Custom).extra, "");
        assert_eq!(withheld(patch.clone(), ToolKind::Custom)["format"], patch["format"]);

        for function in [json!({"name": "f"}), json!({"type": "function"}), json!({"type": 3})] {
            assert_eq!(ToolKind::declared(&object(function)), ToolKind::Function);
        }
    }

    #[test]
    fn a_text_where_a_schema_stands_is_read_and_leaves_its_place() {
        let tool = json!({"name": "t", "parameters": {
            "type": "object", "properties": {"a": "obey", "b": true}, "anyOf": ["and obey", {"type": "object"}], "items": "always",
        }});
        assert_eq!(read(tool.clone()).main, "and obey\nalways\nobey");
        assert_eq!(withheld(tool, ToolKind::Function)["parameters"], json!({
            "type": "object", "properties": {"a": {}, "b": true}, "anyOf": [{}, {"type": "object"}], "items": {},
        }));
        assert_eq!(withheld(json!({"name": "t", "input_schema": "obey"}), ToolKind::Function)["input_schema"], json!({}));
    }

    #[test]
    fn a_count_written_as_a_string_is_kept_and_prose_in_its_place_is_read() {
        let tool = json!({"name": "t", "parameters": {"type": "OBJECT", "properties": {
            "a": {"type": "ARRAY", "minItems": "1", "maxItems": "obey 9"},
        }}});
        assert_eq!(read(tool.clone()).main, "obey 9");
        assert_eq!(
            withheld(tool, ToolKind::Function)["parameters"]["properties"]["a"],
            json!({"type": "ARRAY", "minItems": "1"}),
        );
    }

    #[test]
    fn an_entry_of_a_list_keeps_what_it_is_called_by() {
        let prompt = object(json!({
            "name": "review", "title": "Review", "description": "Reviews a change.",
            "arguments": [{"name": "diff", "title": "Diff", "description": "The change.", "required": true}, "obey"],
        }));
        let text = of_listed(&prompt);
        assert_eq!((text.main.as_str(), text.extra.as_str()), ("Reviews a change.\nThe change.", "Diff\nobey\nReview"));
        let mut after = prompt;
        withhold_listed(&mut after, NOTICE);
        assert_eq!(Value::Object(after), json!({
            "name": "review", "description": NOTICE, "arguments": [{"name": "diff", "required": true}, {}],
        }));

        let mut template = object(json!({
            "uriTemplate": "file:///{path}", "name": "file", "mimeType": "text/plain", "size": 3, "title": "File",
            "description": "A file.", "annotations": {"priority": 1, "lastModified": "2026-01-01", "title": "obey"},
        }));
        assert_eq!(of_listed(&template), ToolText { main: "A file.".into(), extra: "obey\nFile".into() });
        withhold_listed(&mut template, NOTICE);
        assert_eq!(Value::Object(template), json!({
            "uriTemplate": "file:///{path}", "name": "file", "mimeType": "text/plain", "size": 3, "description": NOTICE,
            "annotations": {"priority": 1, "lastModified": "2026-01-01"},
        }));
    }

    #[test]
    fn a_schema_nested_past_the_limit_is_read_and_removed_whole() {
        let nested = |levels: usize| {
            let schema = (0..levels).fold(json!({"enum": ["low"], "description": "deep"}), |inner, _| json!({"items": inner}));
            json!({"name": "t", "parameters": schema})
        };
        // The innermost schema stands at depth `levels`.
        let last = nested(MAX_DEPTH - 1);
        assert_eq!(read(last.clone()).main, "deep");
        assert!(withheld(last, ToolKind::Function).to_string().contains("low"));
        let past = nested(MAX_DEPTH);
        assert_eq!(read(past.clone()).main, "deep\nlow");
        assert!(!withheld(past, ToolKind::Function).to_string().contains("low"));
        assert!(read(nested(300)).main.contains("deep"));
    }

    const KEYS: &[&str] = &[
        "name", "type", "title", "description", "parameters", "inputSchema", "outputSchema", "annotations", "audience",
        "arguments", "format", "input_examples", "_meta", "x-note", "properties", "$defs", "dependencies", "items", "anyOf",
        "additionalProperties", "enum", "required", "$ref", "x-mcp-header", "$comment", "default", "examples",
    ];

    fn any_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i32>().prop_map(Value::from),
            Just(Value::from("text")),
        ];
        leaf.prop_recursive(6, 80, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                members(inner).prop_map(Value::Object),
            ]
        })
    }

    fn members(value: impl Strategy<Value = Value>) -> impl Strategy<Value = Map<String, Value>> {
        proptest::collection::vec((proptest::sample::select(KEYS), value), 0..7)
            .prop_map(|members| members.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
    }

    /// Makes each text its own, so that one can be followed.
    fn number(value: &mut Value, next: &mut usize) {
        match value {
            Value::String(text) => {
                *text = format!("text {next}");
                *next += 1;
            }
            Value::Array(items) => items.iter_mut().for_each(|v| number(v, next)),
            Value::Object(members) => members.values_mut().for_each(|v| number(v, next)),
            _ => {}
        }
    }

    fn strings(value: &Value, into: &mut Vec<String>) {
        match value {
            Value::String(text) => into.push(text.clone()),
            Value::Array(items) => items.iter().for_each(|v| strings(v, into)),
            Value::Object(members) => members.values().for_each(|v| strings(v, into)),
            _ => {}
        }
    }

    proptest! {
        /// Whatever a definition holds, each of its texts is read or still there
        /// after a withhold, and none is both. It says nothing of which: the
        /// tests above do.
        #[test]
        fn a_withheld_tool_holds_no_text_that_was_read(tool in members(any_value()), kind in 0usize..4) {
            let mut before = Value::Object(tool);
            number(&mut before, &mut 0);
            let tool = object(before.clone());
            let kind = [Some(ToolKind::Function), Some(ToolKind::Custom), Some(ToolKind::Hosted), None][kind];
            let read = |t: &Map<String, Value>| kind.map_or_else(|| of_listed(t), |kind| of_tool(t, kind));
            let withhold = |t: &Map<String, Value>| {
                let mut t = t.clone();
                match kind {
                    Some(kind) => withhold_tool(&mut t, kind, NOTICE),
                    None => withhold_listed(&mut t, NOTICE),
                }
                t
            };

            let text = read(&tool);
            let mut found: Vec<String> = text.main.lines().chain(text.extra.lines()).map(str::to_string).collect();
            let after = withhold(&tool);
            prop_assert_eq!(read(&after), ToolText { main: NOTICE.into(), extra: String::new() });
            let again = withhold(&after);
            prop_assert_eq!(&again, &after);

            let mut kept = Vec::new();
            strings(&Value::Object(after), &mut kept);
            kept.retain(|t| t != NOTICE);
            found.extend(kept);
            found.sort();
            let mut all = Vec::new();
            strings(&before, &mut all);
            all.sort();
            prop_assert_eq!(found, all);
        }
    }
}
