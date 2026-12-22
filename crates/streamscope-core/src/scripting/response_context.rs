//! ResponseBlockContext — the script-visible data model for response-phase scripts.
//!
//! Operates on individual content blocks (text, tool_use, thinking) from the
//! response stream. Mirrors the `RequestContext` pattern with scope projection
//! and merge for enforced isolation.

use std::collections::HashMap;

use streamscope_sandbox::{Input, Value};

use super::context::write_notes;
use super::returned::Returned;

/// The script-visible response block context.
#[derive(Debug, Clone)]
pub struct ResponseBlockContext {
    /// Block type: "text", "tool_use", "thinking" (read-only)
    pub block_type: String,
    /// Text or thinking content
    pub content: String,
    /// Tool name (tool_use blocks only)
    pub tool_name: Option<String>,
    /// Tool call ID (read-only)
    pub tool_id: Option<String>,
    /// Tool arguments JSON (tool_use blocks only)
    pub arguments: Option<String>,
    /// Model name (read-only)
    pub model: String,
    /// User ID (read-only)
    pub user_id: String,
    /// App ID (read-only)
    pub app_id: Option<String>,
    /// API version (read-only)
    pub api_version: String,
    /// Script-writable metadata
    pub metadata: HashMap<String, String>,
    /// Script-writable labels for audit
    pub labels: Vec<String>,
}

impl ResponseBlockContext {
    /// The text a `trigger_regex` fast-find is tested against for a given scope.
    /// `tool`-scope scripts read `arguments`; every other scope reads `content`.
    /// `global` sees both so a global trigger can match either.
    pub fn scope_searchable_text(&self, scope: &str) -> String {
        match scope {
            "tool" => self.arguments.clone().unwrap_or_default(),
            "global" => {
                let mut out = self.content.clone();
                if let Some(args) = &self.arguments {
                    out.push('\n');
                    out.push_str(args);
                }
                out
            }
            _ => self.content.clone(),
        }
    }

    /// Apply a text transform to each writable text field of the given scope, in
    /// place, for span-mode transforms. `tool` scope rewrites `arguments`;
    /// `global` rewrites both `content` and `arguments`; every other scope
    /// rewrites `content`. Mirrors the read scopes of
    /// [`scope_searchable_text`](Self::scope_searchable_text). Returns whether any
    /// field changed; the first `Err` short-circuits for the caller's fail-mode.
    pub fn apply_text_transform<F>(&mut self, scope: &str, mut f: F) -> Result<bool, String>
    where
        F: FnMut(&str) -> Result<Option<String>, String>,
    {
        let mut changed = false;
        let want_content = scope != "tool";
        let want_arguments = scope == "tool" || scope == "global";
        if want_content
            && let Some(new) = f(&self.content)?
        {
            self.content = new;
            changed = true;
        }
        if want_arguments
            && let Some(args) = self.arguments.clone()
            && let Some(new) = f(&args)?
        {
            self.arguments = Some(new);
            changed = true;
        }
        Ok(changed)
    }

    /// The `ctx` a script of this scope is given. What the scope does not cover is `None`:
    /// a `tool` script sees no content, a `text` or `thinking` one no tool.
    pub fn project_for_scope(&self, scope: &str) -> Input<'_> {
        let (content, tool) = (scope != "tool", matches!(scope, "tool" | "global"));
        let mut input = Input::default();
        input.object(11);
        input.key("block_type").text(&self.block_type);
        input.key("model").text(&self.model);
        input.key("user_id").text(&self.user_id);
        input.key("app_id").optional_text(self.app_id.as_deref());
        input.key("api_version").text(&self.api_version);
        input.key("tool_id").optional_text(self.tool_id.as_deref());
        write_notes(&mut input, &self.metadata, &self.labels);
        input.key("content").optional_text(content.then_some(self.content.as_str()));
        input.key("tool_name").optional_text(self.tool_name.as_deref().filter(|_| tool));
        input.key("arguments").optional_text(self.arguments.as_deref().filter(|_| tool));
        input
    }

    /// Takes over what a script of this scope returned, for the fields this kind of block has: all
    /// of it, or nothing when any of it is refused.
    pub fn merge_from_scope(&mut self, scope: &str, returned: Value) -> Result<(), String> {
        let tool = scope == "tool" || (scope == "global" && self.block_type == "tool_use");
        let mut ctx = Returned::new("ctx", returned)?;
        let metadata = ctx.text_map("metadata")?;
        let labels = ctx.texts("labels")?;
        if tool {
            let (name, arguments) = (ctx.nullable_text("tool_name")?, ctx.nullable_text("arguments")?);
            self.tool_name = name;
            self.arguments = arguments;
        } else {
            self.content = ctx.text("content")?;
        }
        self.metadata = metadata.unwrap_or_else(|| std::mem::take(&mut self.metadata));
        self.labels = labels.unwrap_or_else(|| std::mem::take(&mut self.labels));
        Ok(())
    }

    /// Returns true if the block was modified compared to original values.
    pub fn was_modified(&self, original: &ResponseBlockContext) -> bool {
        self.content != original.content
            || self.tool_name != original.tool_name
            || self.arguments != original.arguments
    }
}

/// Does the given scope match the block type?
/// - `"global"` matches all block types
/// - `"text"` matches only `"text"` blocks
/// - `"tool"` matches only `"tool_use"` blocks
/// - `"thinking"` matches only `"thinking"` blocks
pub fn scope_matches_block_type(scope: &str, block_type: &str) -> bool {
    match scope {
        "global" => true,
        "text" => block_type == "text",
        "tool" => block_type == "tool_use",
        "thinking" => block_type == "thinking",
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripting::{Mode, run};
    use serde_json::json;

    fn sample_text_ctx() -> ResponseBlockContext {
        ResponseBlockContext {
            block_type: "text".to_string(),
            content: "Hello world".to_string(),
            tool_name: None,
            tool_id: None,
            arguments: None,
            model: "gpt-4o".to_string(),
            user_id: "user-123".to_string(),
            app_id: Some("test-app".to_string()),
            api_version: "chat_completions".to_string(),
            metadata: HashMap::new(),
            labels: vec![],
        }
    }

    fn sample_tool_ctx() -> ResponseBlockContext {
        ResponseBlockContext {
            block_type: "tool_use".to_string(),
            content: String::new(),
            tool_name: Some("Bash".to_string()),
            tool_id: Some("call_123".to_string()),
            arguments: Some(r#"{"command":"ls"}"#.to_string()),
            model: "gpt-4o".to_string(),
            user_id: "user-123".to_string(),
            app_id: Some("test-app".to_string()),
            api_version: "chat_completions".to_string(),
            metadata: HashMap::new(),
            labels: vec![],
        }
    }

    fn sample_thinking_ctx() -> ResponseBlockContext {
        ResponseBlockContext {
            block_type: "thinking".to_string(),
            content: "Let me think about this...".to_string(),
            tool_name: None,
            tool_id: None,
            arguments: None,
            model: "gpt-4o".to_string(),
            user_id: "user-123".to_string(),
            app_id: None,
            api_version: "chat_completions".to_string(),
            metadata: HashMap::new(),
            labels: vec![],
        }
    }

    /// A script of `scope` run over `ctx`, and what it returned taken over.
    fn run_script(ctx: &mut ResponseBlockContext, scope: &str, source: &str) {
        let returned = run(source, Mode::Once, &ctx.project_for_scope(scope), &mut streamscope_sandbox::Budget::new()).unwrap();
        ctx.merge_from_scope(scope, returned).unwrap();
    }

    /// The `ctx` a script of `scope` reads.
    fn seen(ctx: &ResponseBlockContext, scope: &str) -> serde_json::Value {
        let source = "import json\ndef transform(ctx): return json.dumps(ctx)";
        match run(source, Mode::Once, &ctx.project_for_scope(scope), &mut streamscope_sandbox::Budget::new()).unwrap() {
            Value::Text(text) => serde_json::from_str(&text).unwrap(),
            other => panic!("expected a text, got {other:?}"),
        }
    }

    #[test]
    fn roundtrip_text_block() {
        let ctx = sample_text_ctx();
        assert_eq!(seen(&ctx, "global"), json!({
            "block_type": "text", "content": "Hello world", "tool_name": null, "tool_id": null, "arguments": null,
            "model": "gpt-4o", "user_id": "user-123", "app_id": "test-app", "api_version": "chat_completions",
            "metadata": {}, "labels": [],
        }));
        let mut restored = ctx.clone();
        run_script(&mut restored, "global", "def transform(ctx): return ctx");
        assert_eq!(format!("{restored:?}"), format!("{ctx:?}"));
    }

    #[test]
    fn roundtrip_tool_block() {
        let ctx = sample_tool_ctx();
        let seen = seen(&ctx, "global");
        assert_eq!(seen["block_type"], "tool_use");
        assert_eq!(seen["tool_name"], "Bash");
        assert_eq!(seen["tool_id"], "call_123");
        assert_eq!(seen["arguments"], r#"{"command":"ls"}"#);
        let mut restored = ctx.clone();
        run_script(&mut restored, "global", "def transform(ctx): return ctx");
        assert_eq!(format!("{restored:?}"), format!("{ctx:?}"));
    }

    #[test]
    fn text_scope_hides_tool_fields() {
        let mut ctx = sample_tool_ctx();
        ctx.content = "beside".to_string();
        let seen = seen(&ctx, "text");
        assert!(seen["tool_name"].is_null());
        assert!(seen["arguments"].is_null());
        assert_eq!(seen["content"], "beside");
    }

    #[test]
    fn tool_scope_hides_content() {
        let mut ctx = sample_tool_ctx();
        ctx.content = "beside".to_string();
        let seen = seen(&ctx, "tool");
        assert_eq!(seen.get("content"), Some(&serde_json::Value::Null));
        assert_eq!(seen["tool_name"], "Bash");
        // A text block has no tool: the key is there, and empty.
        assert_eq!(self::seen(&sample_text_ctx(), "tool").get("tool_name"), Some(&serde_json::Value::Null));
    }

    #[test]
    fn global_scope_shows_all_fields() {
        let mut ctx = sample_tool_ctx();
        ctx.content = "beside".to_string();
        let seen = seen(&ctx, "global");
        assert_eq!(seen["tool_name"], "Bash");
        assert_eq!(seen["arguments"], r#"{"command":"ls"}"#);
        assert_eq!(seen["content"], "beside");
        assert_eq!(seen["block_type"], "tool_use");
    }

    #[test]
    fn merge_text_scope_updates_content() {
        let mut ctx = sample_text_ctx();
        run_script(&mut ctx, "text", "def transform(ctx): ctx['content'] = 'Modified text'; return ctx");
        assert_eq!(ctx.content, "Modified text");
    }

    #[test]
    fn merge_tool_scope_updates_tool_fields() {
        let mut ctx = sample_tool_ctx();
        run_script(&mut ctx, "tool", r#"
def transform(ctx):
    ctx['tool_name'] = 'Write'
    ctx['arguments'] = '{"path":"/tmp/x"}'
    ctx['tool_id'] = 'other'
    return ctx
"#);
        assert_eq!(ctx.tool_name.as_deref(), Some("Write"));
        assert_eq!(ctx.arguments.as_deref(), Some(r#"{"path":"/tmp/x"}"#));
        // Read only: the script's write is not taken over.
        assert_eq!(ctx.tool_id.as_deref(), Some("call_123"));
    }

    #[test]
    fn merge_text_scope_does_not_affect_tool_fields() {
        let mut ctx = sample_tool_ctx();
        run_script(&mut ctx, "text", "def transform(ctx): ctx['tool_name'] = 'x'; ctx['arguments'] = '{}'; return ctx");
        assert_eq!(ctx.tool_name, sample_tool_ctx().tool_name);
        assert_eq!(ctx.arguments, sample_tool_ctx().arguments);
    }

    #[test]
    fn merge_global_scope_text_block() {
        let mut ctx = sample_text_ctx();
        run_script(&mut ctx, "global", "def transform(ctx): ctx['content'] = 'New content'; return ctx");
        assert_eq!(ctx.content, "New content");
    }

    #[test]
    fn merge_global_scope_tool_block() {
        let mut ctx = sample_tool_ctx();
        run_script(&mut ctx, "global", "def transform(ctx): ctx['tool_name'] = 'Read'; return ctx");
        assert_eq!(ctx.tool_name.as_deref(), Some("Read"));
    }

    #[test]
    fn labels_are_always_merged() {
        let mut ctx = sample_text_ctx();
        run_script(&mut ctx, "text", "def transform(ctx): ctx['labels'].append('pii_redacted'); return ctx");
        assert_eq!(ctx.labels, vec!["pii_redacted"]);
    }

    #[test]
    fn metadata_is_always_merged() {
        let mut ctx = sample_text_ctx();
        run_script(&mut ctx, "tool", "def transform(ctx): ctx['metadata']['key'] = 'value'; return ctx");
        assert_eq!(ctx.metadata["key"], "value");
    }

    #[test]
    fn was_modified_detects_content_change() {
        let original = sample_text_ctx();
        let mut modified = original.clone();
        modified.content = "Changed".to_string();
        assert!(modified.was_modified(&original));
    }

    #[test]
    fn was_modified_false_when_unchanged() {
        let original = sample_text_ctx();
        let same = original.clone();
        assert!(!same.was_modified(&original));
    }

    #[test]
    fn scope_matches_block_type_works() {
        assert!(scope_matches_block_type("global", "text"));
        assert!(scope_matches_block_type("global", "tool_use"));
        assert!(scope_matches_block_type("global", "thinking"));
        assert!(scope_matches_block_type("text", "text"));
        assert!(!scope_matches_block_type("text", "tool_use"));
        assert!(!scope_matches_block_type("text", "thinking"));
        assert!(scope_matches_block_type("tool", "tool_use"));
        assert!(!scope_matches_block_type("tool", "text"));
        assert!(scope_matches_block_type("thinking", "thinking"));
        assert!(!scope_matches_block_type("thinking", "text"));
    }

    #[test]
    fn thinking_scope_projection_roundtrip() {
        let mut ctx = sample_thinking_ctx();
        run_script(&mut ctx, "thinking", "def transform(ctx): ctx['content'] = 'Redacted thinking'; return ctx");
        assert_eq!(ctx.content, "Redacted thinking");
    }
}
