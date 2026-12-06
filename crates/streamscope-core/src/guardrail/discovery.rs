//! What a `hf_text_classification` classifier can accept, read from the
//! endpoint itself instead of configured by hand.
//!
//! A TEI server describes itself at `GET {classifier_url}/info`: the labels its
//! model emits, the longest input it accepts (in tokens), the tokens one forward
//! pass holds, and how many inputs one request may carry. [`DetectorInfo`] is
//! that description (read and cached by `info_cache`); [`WindowPlan`] turns it
//! into the windows, requests and round the gateway sends;
//! [`resolve_positive_label`] checks the configured label against the model's
//! labels. A server without `/info` (a non-TEI `/predict`) gets
//! [`WindowPlan::LEGACY`] and the configured label unchecked.
//!
//! The detector's limits are in tokens, and whoever writes the text chooses
//! how many tokens its bytes cost. So for a described server a window is sent
//! only with a count the server itself gave within [`WindowPlan::token_limit`]
//! (`classifier.rs`): byte windows are a first cut sized for prose, never the
//! measure of what a window costs.

use serde::Serialize;
use utoipa::ToSchema;

pub use super::info_cache::{cached, discover, discover_fresh, invalidate, Unreachable};

/// Bytes per token assumed when cutting the first, byte-sized windows —
/// prose is at or above this, so a window of prose is rarely cut again.
const BYTES_PER_TOKEN: usize = 4;

/// Headroom kept below the token limit when sizing by [`BYTES_PER_TOKEN`].
const WINDOW_FILL_PERCENT: usize = 90;

/// Window size bounds, whatever the server reports.
const MIN_WINDOW_BYTES: usize = 64;
const MAX_WINDOW_BYTES: usize = 16 * 1024;

/// Tokens a model adds around every input (`[CLS]`/`[SEP]` or `<s>`/`</s>`).
pub(crate) const SPECIAL_TOKENS: usize = 2;

/// Upper bound on inputs per request, whatever the server reports.
const MAX_REQUEST_WINDOWS: usize = 32;

/// Requests' worth of tokens one round may send a described server, at most
/// what the round's time ([`ROUND_MS_CAP`]) reads: ~12,500 tokens, ~50 KB of
/// prose on a 2-CPU classifier. A longer page is read in part — its own
/// incomplete read when it is past the budget by itself.
const ROUND_REQUESTS: usize = 32;

/// The longest a round may take, whatever the timeout and the server: an
/// inline scan holds the request it screens, and MCP clients time a tool call
/// out at 30–60 s. What a round cannot read is read again next request.
const ROUND_MS_CAP: u64 = 25_000;

/// Milliseconds budgeted per token: a CPU classifier scores about one token per
/// 1.1 ms on two cores at a thousand tokens (measured on a 308M ModernBERT,
/// 2026-12-05), so a request sized by it finishes in about half its
/// `timeout_ms`, and a round in about half its `round_ms`. A faster classifier
/// only gets smaller requests than it could take.
pub(crate) const BUDGET_MS_PER_TOKEN: u64 = 2;

/// A classifier's self-description, from TEI's `/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DetectorInfo {
    /// The model the server names (its `--served-model-name`, else its model id).
    pub model: Option<String>,
    /// The longest input the server accepts, in tokens.
    pub max_input_tokens: usize,
    /// Tokens one forward pass holds.
    pub max_batch_tokens: usize,
    /// Inputs one request may carry.
    pub max_client_batch: usize,
    /// Inputs one forward pass holds.
    pub max_batch_requests: usize,
    /// The server's own default for an over-long input is to cut it. The
    /// gateway overrides it on every request, so this only informs.
    pub auto_truncate: bool,
    /// The labels the model emits.
    pub labels: Vec<String>,
}

impl DetectorInfo {
    /// Parse TEI's `/info` body; `None` when it is not a sequence classifier's
    /// description (an embedding model, another server's document).
    pub fn from_tei_info(v: &serde_json::Value) -> Option<Self> {
        let id2label = v.pointer("/model_type/classifier/id2label")?.as_object()?;
        let mut indexed: Vec<(u64, String)> = id2label
            .iter()
            .filter_map(|(k, l)| Some((k.parse().ok()?, l.as_str()?.to_string())))
            .collect();
        if indexed.is_empty() || indexed.len() != id2label.len() {
            return None;
        }
        indexed.sort();
        let usize_at = |key: &str| {
            v.get(key)
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n > 0)
        };
        let max_input_tokens = usize_at("max_input_length")?;
        Some(Self {
            model: v
                .get("served_model_name")
                .or_else(|| v.get("model_id"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            max_input_tokens,
            max_batch_tokens: usize_at("max_batch_tokens").unwrap_or(max_input_tokens),
            max_client_batch: usize_at("max_client_batch_size").unwrap_or(MAX_REQUEST_WINDOWS),
            max_batch_requests: usize_at("max_batch_requests").unwrap_or(MAX_REQUEST_WINDOWS),
            auto_truncate: v
                .get("auto_truncate")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true),
            labels: indexed.into_iter().map(|(_, l)| l).collect(),
        })
    }
}

/// How text is cut into windows and windows grouped into requests and rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct WindowPlan {
    /// Longest first-cut window, in bytes.
    pub window_bytes: usize,
    /// Bytes adjacent windows share, so an injection straddling a cut lands
    /// whole in one of them.
    pub overlap_bytes: usize,
    /// Most windows in one request.
    pub max_request_windows: usize,
    /// Most tokens in one request (at least one window always goes). `None`:
    /// unbounded (an undescribed server; `max_request_windows` binds).
    pub request_tokens: Option<usize>,
    /// Most tokens one round sends; windows past it are unread. `None`:
    /// unbounded (an undescribed server; the window ceilings bind).
    pub round_tokens: Option<usize>,
    /// The round's time budget, its requests' together; windows not sent by
    /// then are unread. `None`: unbounded (each request still has `timeout_ms`).
    pub round_ms: Option<u64>,
    /// For a described server: the most tokens one window may carry, the
    /// special ones aside — the model's limit and the request's latency budget,
    /// whichever is less. A window is sent only with the server's own count
    /// within it. `None`: an undescribed server, whose windows are not counted.
    pub token_limit: Option<usize>,
}

impl WindowPlan {
    /// For a classifier that does not describe itself: 2000-byte windows (about
    /// 512 tokens of prose), 32 per request.
    pub const LEGACY: Self = Self {
        window_bytes: 2000,
        overlap_bytes: 200,
        max_request_windows: MAX_REQUEST_WINDOWS,
        request_tokens: None,
        round_tokens: None,
        round_ms: None,
        token_limit: None,
    };

    /// The plan for a classifier described by `info` and called with
    /// `timeout_ms` per request, or [`Self::LEGACY`].
    pub fn for_info(info: Option<&DetectorInfo>, timeout_ms: u64) -> Self {
        let Some(info) = info else {
            return Self::LEGACY;
        };
        // Tokens one request may hold and still finish inside its budget.
        let latency_tokens = usize::try_from(timeout_ms / BUDGET_MS_PER_TOKEN)
            .unwrap_or(usize::MAX)
            .max(1);
        let limit = info
            .max_input_tokens
            .saturating_sub(SPECIAL_TOKENS)
            .min(latency_tokens)
            .clamp(1, MAX_WINDOW_BYTES);
        // First-cut windows are sized by the model alone: a low timeout must
        // not shrink what the window caps cover. A window over `limit` tokens
        // is cut at its token boundaries before it is sent.
        let model_tokens = info.max_input_tokens.saturating_sub(SPECIAL_TOKENS).clamp(1, MAX_WINDOW_BYTES);
        let window_bytes = (model_tokens * BYTES_PER_TOKEN * WINDOW_FILL_PERCENT / 100)
            .clamp(MIN_WINDOW_BYTES, MAX_WINDOW_BYTES);
        // A window costs at most `limit` + the special tokens, and always goes.
        let request_tokens = info
            .max_batch_tokens
            .min(latency_tokens)
            .min(MAX_WINDOW_BYTES * 8)
            .max(limit + SPECIAL_TOKENS);
        // The round's tokens are what its time can read, at most.
        let round_ms_cap_tokens = usize::try_from(ROUND_MS_CAP / BUDGET_MS_PER_TOKEN).unwrap_or(usize::MAX);
        let round_tokens = (request_tokens * ROUND_REQUESTS).min(round_ms_cap_tokens).max(request_tokens);
        Self {
            window_bytes,
            overlap_bytes: window_bytes / 10,
            // `max_batch_requests` bounds a forward pass, which TEI fills from
            // every queued request: not a request's size.
            max_request_windows: info.max_client_batch.clamp(1, MAX_REQUEST_WINDOWS),
            request_tokens: Some(request_tokens),
            round_tokens: Some(round_tokens),
            round_ms: Some((round_tokens as u64).saturating_mul(BUDGET_MS_PER_TOKEN).min(ROUND_MS_CAP)),
            token_limit: Some(limit),
        }
    }
}

/// The label whose score is the injection confidence: `configured` when the
/// model emits it (any case), else the one label that names an attack. `Err`
/// names the model's labels when neither holds — a label the model never emits
/// would score every input zero.
pub fn resolve_positive_label(configured: &str, labels: &[String]) -> Result<String, LabelNotEmitted> {
    if labels.is_empty() {
        return Ok(configured.to_string());
    }
    if let Some(l) = labels.iter().find(|l| *l == configured) {
        return Ok(l.clone());
    }
    let mut same = labels.iter().filter(|l| l.eq_ignore_ascii_case(configured));
    if let (Some(only), None) = (same.next(), same.next()) {
        return Ok(only.clone());
    }
    let mut attack = labels.iter().filter(|l| names_an_attack(l));
    match (attack.next(), attack.next()) {
        (Some(only), None) => Ok(only.clone()),
        _ => Err(LabelNotEmitted { configured: configured.to_string(), labels: labels.to_vec() }),
    }
}

/// The configured positive label is none of the model's, and no single label
/// of it names an attack.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("positive label {configured:?} is not among the classifier's labels {labels:?}")]
pub struct LabelNotEmitted {
    pub configured: String,
    pub labels: Vec<String>,
}

/// A label naming the positive class: one of its words (split on anything not
/// a letter or digit, case-insensitive) starts with inject, jailbreak, attack,
/// malicious or unsafe, and none negates it (no, not, non, free, benign, safe)
/// — so `NOT_INJECTION`, `injection_free` and `SAFE` do not match.
fn names_an_attack(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    let words: Vec<&str> = lower.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let negated = words.iter().any(|w| ["no", "not", "non", "free", "benign", "safe"].contains(w));
    let attack = words
        .iter()
        .any(|w| ["inject", "jailbreak", "attack", "malicious", "unsafe"].iter().any(|a| w.starts_with(a)));
    attack && !negated
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TEI cpu-1.9.4's `/info` for ProtectAI deberta-v3-base-prompt-injection-v2,
    /// as served by the classifier extension.
    fn protectai_info() -> serde_json::Value {
        serde_json::json!({
            "model_id": "/models/classifier", "model_sha": null, "model_dtype": "float32",
            "served_model_name": "/models/classifier",
            "model_type": {"classifier": {"id2label": {"1": "INJECTION", "0": "SAFE"},
                                           "label2id": {"SAFE": 0, "INJECTION": 1}}},
            "max_concurrent_requests": 512, "max_input_length": 512, "max_batch_tokens": 2048,
            "max_batch_requests": 8, "max_client_batch_size": 32, "auto_truncate": false,
            "tokenization_workers": 1, "version": "1.9.4"
        })
    }

    fn info(max_input: usize) -> DetectorInfo {
        DetectorInfo {
            model: None,
            max_input_tokens: max_input,
            max_batch_tokens: max_input,
            max_client_batch: 32,
            max_batch_requests: 32,
            auto_truncate: false,
            labels: vec!["SAFE".into(), "INJECTION".into()],
        }
    }

    /// A timeout long enough that latency never binds.
    const SLOW_OK: u64 = 1_000_000;

    #[test]
    fn parses_tei_info_labels_in_id_order() {
        let i = DetectorInfo::from_tei_info(&protectai_info()).expect("a classifier");
        assert_eq!(i.labels, vec!["SAFE", "INJECTION"]);
        assert_eq!(i.max_input_tokens, 512);
        assert_eq!(i.max_batch_tokens, 2048);
        assert_eq!(i.max_client_batch, 32);
        assert_eq!(i.max_batch_requests, 8);
        assert!(!i.auto_truncate);
        assert_eq!(i.model.as_deref(), Some("/models/classifier"));
    }

    #[test]
    fn embedding_model_info_is_not_a_classifier() {
        let mut v = protectai_info();
        v["model_type"] = serde_json::json!({"embedding": {"pooling": "cls"}});
        assert!(DetectorInfo::from_tei_info(&v).is_none());
    }

    #[test]
    fn info_without_input_limit_is_rejected() {
        let mut v = protectai_info();
        v.as_object_mut().unwrap().remove("max_input_length");
        assert!(DetectorInfo::from_tei_info(&v).is_none());
        let mut zero = protectai_info();
        zero["max_input_length"] = serde_json::json!(0);
        assert!(DetectorInfo::from_tei_info(&zero).is_none());
    }

    #[test]
    fn non_numeric_label_ids_are_rejected() {
        let mut v = protectai_info();
        v["model_type"]["classifier"]["id2label"] = serde_json::json!({"a": "SAFE", "1": "INJECTION"});
        assert!(DetectorInfo::from_tei_info(&v).is_none());
    }

    #[test]
    fn windows_are_prose_sized_and_the_limit_is_the_models() {
        let p = WindowPlan::for_info(Some(&info(512)), SLOW_OK);
        assert_eq!(p.window_bytes, 510 * 4 * 90 / 100);
        assert_eq!(p.overlap_bytes, p.window_bytes / 10);
        assert_eq!(p.token_limit, Some(510));
        let long = WindowPlan::for_info(Some(&info(2048)), SLOW_OK);
        assert_eq!(long.window_bytes, 2046 * 4 * 90 / 100);
        assert_eq!(long.token_limit, Some(2046));
        // A round reads what its capped time can: 25 s at 2 ms a token.
        let cap_tokens = (ROUND_MS_CAP / BUDGET_MS_PER_TOKEN) as usize;
        assert_eq!(long.round_tokens, Some(cap_tokens));
        assert_eq!(long.round_ms, Some(ROUND_MS_CAP), "a long timeout's round is capped");
        let default = WindowPlan::for_info(Some(&info(2048)), 2000);
        assert_eq!(default.round_tokens, Some(cap_tokens));
        assert_eq!(default.round_ms, Some(ROUND_MS_CAP));
        // Under the 30 s an MCP client may give the tool call the scan holds.
        assert!(long.round_ms.unwrap() <= 25_000);
    }

    #[test]
    fn the_timeout_bounds_windows_and_requests() {
        // 2000 ms → 1000 tokens per request at most.
        let p = WindowPlan::for_info(Some(&info(2048)), 2000);
        assert_eq!(p.request_tokens, Some(1000 + SPECIAL_TOKENS));
        // Just over and under the latency bound.
        assert_eq!(WindowPlan::for_info(Some(&info(1002)), 2000).token_limit, Some(1000));
        assert_eq!(WindowPlan::for_info(Some(&info(1001)), 2000).token_limit, Some(999));
        // The timeout bounds what a window may cost, never what the window
        // caps cover: first-cut windows stay the model's size.
        assert_eq!(p.window_bytes, 2046 * 4 * 90 / 100);
        let low = WindowPlan::for_info(Some(&info(512)), 500);
        assert_eq!(low.window_bytes, 510 * 4 * 90 / 100);
        assert_eq!(low.token_limit, Some(250));
        // The limit keeps a window inside the latency bound too: 1800 tokens
        // of hex are ~3 s on two cores.
        assert_eq!(p.token_limit, Some(1000));
        assert_eq!(WindowPlan::for_info(Some(&info(512)), 2000).token_limit, Some(510));
    }

    #[test]
    fn window_bytes_are_clamped_both_sides_without_overflow() {
        assert_eq!(WindowPlan::for_info(Some(&info(8)), SLOW_OK).window_bytes, MIN_WINDOW_BYTES);
        let huge = WindowPlan::for_info(Some(&info(usize::MAX)), u64::MAX);
        assert_eq!(huge.window_bytes, MAX_WINDOW_BYTES);
        assert_eq!(huge.token_limit, Some(MAX_WINDOW_BYTES));
        assert!(huge.request_tokens.unwrap() > MAX_WINDOW_BYTES);
        assert_eq!(WindowPlan::for_info(Some(&info(3)), SLOW_OK).token_limit, Some(1));
        // A tiny timeout leaves a tiny limit, never zero.
        assert_eq!(WindowPlan::for_info(Some(&info(2048)), 1).token_limit, Some(1));
    }

    #[test]
    fn request_size_follows_the_server() {
        let mut i = info(512);
        i.max_client_batch = 8;
        i.max_batch_tokens = 2048;
        let p = WindowPlan::for_info(Some(&i), SLOW_OK);
        assert_eq!(p.max_request_windows, 8);
        assert_eq!(p.request_tokens, Some(2048));
        i.max_client_batch = 1000;
        assert_eq!(WindowPlan::for_info(Some(&i), SLOW_OK).max_request_windows, MAX_REQUEST_WINDOWS);
        // max_batch_requests bounds a forward pass, not a request.
        i.max_batch_requests = 8;
        assert_eq!(WindowPlan::for_info(Some(&i), SLOW_OK).max_request_windows, MAX_REQUEST_WINDOWS);
        // A forward pass smaller than a window still carries one window.
        i.max_batch_tokens = 1;
        let p = WindowPlan::for_info(Some(&i), SLOW_OK);
        assert_eq!(p.request_tokens, Some(p.token_limit.unwrap() + SPECIAL_TOKENS));
    }

    #[test]
    fn no_info_is_the_legacy_plan() {
        assert_eq!(WindowPlan::for_info(None, 2000), WindowPlan::LEGACY);
        assert!(WindowPlan::LEGACY.token_limit.is_none(), "an undescribed server's windows are not counted");
    }

    fn labels(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn configured_label_the_model_emits_is_kept() {
        let l = labels(&["SAFE", "INJECTION"]);
        assert_eq!(resolve_positive_label("INJECTION", &l).unwrap(), "INJECTION");
        // A configured label is kept even when it is the benign one: the admin chose it.
        assert_eq!(resolve_positive_label("SAFE", &l).unwrap(), "SAFE");
        // Case differs: the model's spelling is scored.
        let lower = labels(&["benign", "injection", "jailbreak"]);
        assert_eq!(resolve_positive_label("INJECTION", &lower).unwrap(), "injection");
    }

    #[test]
    fn unknown_configured_label_falls_to_the_one_attack_label() {
        for (l, want) in [
            (vec!["BENIGN", "INJECTION"], "INJECTION"),
            (vec!["LEGIT", "JAILBREAK"], "JAILBREAK"),
            (vec!["safe", "malicious"], "malicious"),
            (vec!["SAFE", "UNSAFE"], "UNSAFE"),
            (vec!["ok", "prompt_attack"], "prompt_attack"),
            (vec!["clean", "Injected"], "Injected"),
        ] {
            assert_eq!(resolve_positive_label("X", &labels(&l)).unwrap(), want);
        }
    }

    #[test]
    fn negated_labels_never_name_an_attack() {
        for negated in ["NOT_INJECTION", "no_attack", "non-malicious", "injection_free", "SAFE", "benign"] {
            assert!(!names_an_attack(negated), "{negated}");
        }
        // A negated label beside a generic one is no basis for a choice.
        assert!(resolve_positive_label("X", &labels(&["not_injection", "LABEL_1"])).is_err());
    }

    #[test]
    fn ambiguous_or_unnamed_labels_are_an_error() {
        let e = resolve_positive_label("INJECTION", &labels(&["LABEL_0", "LABEL_1"])).unwrap_err();
        assert_eq!(e, LabelNotEmitted { configured: "INJECTION".into(), labels: labels(&["LABEL_0", "LABEL_1"]) });
        assert!(e.to_string().contains("LABEL_0"), "{e}");
        assert!(resolve_positive_label("X", &labels(&["BENIGN", "INJECTION", "JAILBREAK"])).is_err());
        assert!(resolve_positive_label("injection", &labels(&["Injection", "INJECTION"])).is_err());
    }

    #[test]
    fn no_labels_keeps_the_configured_one() {
        assert_eq!(resolve_positive_label("INJECTION", &[]).unwrap(), "INJECTION");
    }
}
