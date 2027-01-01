//! The commercial detectors: Lakera Guard, Azure AI Content Safety Prompt
//! Shields, Google Model Armor and AWS Bedrock Guardrails, behind the same
//! [`GuardrailDetector`] as the classifier extension.
//!
//! Wire shapes follow each vendor's published reference (Lakera
//! `/v2/guard`; Azure `text:shieldPrompt` api-version 2024-09-01; Model Armor
//! `sanitizeUserPrompt`; Bedrock `ApplyGuardrail`). None gives a verdict per
//! text for several independent texts in one call, so a round's windows are
//! sent one a call, [`CONCURRENCY`] calls at a time, inside the round's
//! deadline.
//!
//! The vendor's own verdict decides a flag — its policy, template or guardrail
//! is the control, not a limit of ours. A vendor answer that cannot say
//! whether a prompt attack was looked for (no prompt-attack detector in the
//! policy, a filter skipped) is an error, never a clean verdict.

use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::StreamExt;
use serde_json::{json, Value};

use super::classifier::{BatchRead, ClassifierConfig, GuardrailCategory, GuardrailDetector, GuardrailError, Verdict, WindowPlan};
use super::settings::ClassifierProtocol;
use super::vendor_credential::{Opened, VendorSecret};
use crate::credential_header::CredentialHeader;

/// Calls in flight at once for one round.
pub(super) const CONCURRENCY: usize = 4;

/// Most of a vendor answer read.
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// The Prompt Shields API version the request and the parser are written for.
pub(crate) const AZURE_API_VERSION: &str = "2024-09-01";

/// The longest a round of vendor calls may take, whatever the timeout.
const ROUND_MS: u64 = 25_000;

/// How a vendor's windows are cut and grouped: windows well inside each
/// vendor's documented input limit (Azure: 10,000 characters for the prompt
/// and for the documents; Model Armor: 65,536 tokens; Lakera and Bedrock
/// publish none that a few KB approach), one per call.
pub(crate) fn plan(protocol: ClassifierProtocol) -> WindowPlan {
    let (window_bytes, per_call) = match protocol {
        ClassifierProtocol::GuardrailCheck | ClassifierProtocol::OpenaiModerations => {
            return WindowPlan::MODERATIONS;
        }
        ClassifierProtocol::LakeraGuard | ClassifierProtocol::AwsBedrockGuardrails => (8 * 1024, 1),
        // Each window goes as both the prompt and a document (at most 10,000
        // characters each, however they are counted).
        ClassifierProtocol::AzurePromptShields => (8 * 1024, 1),
        ClassifierProtocol::GoogleModelArmor => (16 * 1024, 1),
    };
    WindowPlan {
        window_bytes,
        overlap_bytes: window_bytes / 10,
        max_request_windows: per_call,
        round_ms: Some(ROUND_MS),
    }
}

/// Whether `url` can be a `protocol` vendor endpoint: https, no userinfo, no
/// query or fragment (a key belongs in the credential, never in a URL that is
/// shown, logged and audited), and the path the vendor's API has. Hosts are
/// not pinned: sovereign clouds, private endpoints and regional hosts vary.
pub fn check_url(protocol: ClassifierProtocol, url: &str) -> Result<(), &'static str> {
    if !protocol.is_vendor() {
        return Ok(());
    }
    let u = url::Url::parse(url.trim()).map_err(|_| "the classifier URL is not a URL")?;
    if u.scheme() != "https" {
        return Err("a hosted classifier is reached over https");
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("the classifier URL must not carry a user or password: set the credential instead");
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err("the classifier URL must not carry a query or fragment: set the credential instead");
    }
    let path = u.path();
    let ok = match protocol {
        ClassifierProtocol::GuardrailCheck | ClassifierProtocol::OpenaiModerations => true,
        ClassifierProtocol::LakeraGuard => path.ends_with("/v2/guard"),
        ClassifierProtocol::AzurePromptShields => path == "/" || path.is_empty(),
        ClassifierProtocol::GoogleModelArmor => {
            path.starts_with("/v1/projects/")
                && path.contains("/locations/")
                && path.contains("/templates/")
                && path.ends_with(":sanitizeUserPrompt")
        }
        ClassifierProtocol::AwsBedrockGuardrails => {
            path.starts_with("/guardrail/") && path.contains("/version/") && path.ends_with("/apply")
        }
    };
    if ok {
        Ok(())
    } else {
        Err(match protocol {
            ClassifierProtocol::LakeraGuard => "the Lakera URL is the guard URL, ending in /v2/guard",
            ClassifierProtocol::AzurePromptShields => "the Azure URL is the Content Safety resource endpoint, without a path",
            ClassifierProtocol::GoogleModelArmor => {
                "the Model Armor URL is the regional template's sanitize URL, …/v1/projects/P/locations/L/templates/T:sanitizeUserPrompt"
            }
            ClassifierProtocol::AwsBedrockGuardrails => "the Bedrock URL is the guardrail's apply URL, …/guardrail/ID/version/V/apply",
            // Any path is theirs (above).
            ClassifierProtocol::GuardrailCheck | ClassifierProtocol::OpenaiModerations => "the classifier URL is not a URL",
        })
    }
}

/// Why one call produced no verdicts.
enum CallFailure {
    /// The vendor refused the text as too long for it.
    TooLong,
    /// The round's time ran out first.
    RoundOver,
    Other(GuardrailError),
}

impl From<GuardrailError> for CallFailure {
    fn from(e: GuardrailError) -> Self {
        Self::Other(e)
    }
}

/// One window's outcome in a round: read, unread for a cause, or not sent
/// because an earlier call failed (it carries the round's first failure).
#[derive(Clone)]
enum Slot {
    Read(Verdict),
    Unread(GuardrailError),
    /// The vendor refused the window's own text as too long for it. Its
    /// limits are fixed, so the same text is refused every time: unread for
    /// its own reason (`Err(None)`), never read again.
    TooLong,
    Skipped,
}

/// A commercial detector over the shared, SSRF-guarded client.
pub(crate) struct VendorClassifier {
    client: reqwest::Client,
    cfg: ClassifierConfig,
    opened: Opened,
    plan: WindowPlan,
    /// Set once a request left for the vendor: text was sent to it.
    sent: AtomicBool,
}

impl VendorClassifier {
    pub(crate) fn new(client: reqwest::Client, cfg: ClassifierConfig, opened: Opened) -> Self {
        let plan = plan(cfg.protocol);
        Self { client, cfg, opened, plan, sent: AtomicBool::new(false) }
    }

    /// Whether any request was sent to the vendor.
    pub(crate) fn sent(&self) -> bool {
        self.sent.load(Ordering::Relaxed)
    }

    /// The call's URL and body for `windows`.
    fn request(&self, windows: &[&str]) -> (String, Value) {
        let url = self.cfg.url.clone();
        match self.cfg.protocol {
            // The detector does not know whether a window is the user's own
            // text (a direct attack, which only `userPrompt` is analyzed for)
            // or third-party content (`documents`): each window is sent as
            // both, and either analysis flags it.
            ClassifierProtocol::AzurePromptShields => {
                let w = windows.first().copied().unwrap_or_default();
                (
                    format!(
                        "{}/contentsafety/text:shieldPrompt?api-version={AZURE_API_VERSION}",
                        url.trim_end_matches('/')
                    ),
                    json!({ "userPrompt": w, "documents": [w] }),
                )
            }
            ClassifierProtocol::GoogleModelArmor => (url, json!({ "userPromptData": { "text": windows.first().copied().unwrap_or_default() } })),
            ClassifierProtocol::AwsBedrockGuardrails => (
                url,
                json!({
                    "source": "INPUT",
                    "content": windows.iter().map(|w| json!({ "text": { "text": w } })).collect::<Vec<_>>(),
                    "outputScope": "FULL",
                }),
            ),
            // Lakera screens the last interaction: the window as the user turn.
            // The two others are no vendor's, and never come here (`is_vendor`).
            ClassifierProtocol::LakeraGuard | ClassifierProtocol::GuardrailCheck | ClassifierProtocol::OpenaiModerations => {
                let mut body = json!({
                    "messages": [{ "role": "user", "content": windows.first().copied().unwrap_or_default() }],
                    "breakdown": true,
                });
                if let VendorSecret::ApiKey { project_id: Some(p), .. } = &self.opened.secret
                    && let Some(o) = body.as_object_mut()
                {
                    o.insert("project_id".to_string(), json!(p));
                }
                (url, body)
            }
        }
    }

    /// One call over `windows`, unless an earlier call failed (each window
    /// then `Skipped`). A failure stops the calls not yet started and is kept
    /// in `first` when it is the first. A call of several windows refused as
    /// too long is sent again a window at a time, so only the window refused
    /// alone goes unread, never the others beside it.
    async fn guarded_call(
        &self,
        windows: &[&str],
        round: tokio::time::Instant,
        stopped: &AtomicBool,
        first: &Mutex<Option<GuardrailError>>,
        round_over: &GuardrailError,
    ) -> Vec<Slot> {
        let fail = |e: GuardrailError| {
            stopped.store(true, Ordering::Relaxed);
            let mut f = first.lock().unwrap_or_else(|p| p.into_inner());
            if f.is_none() {
                *f = Some(e.clone());
            }
            Slot::Unread(e)
        };
        if stopped.load(Ordering::Relaxed) {
            return vec![Slot::Skipped; windows.len()];
        }
        match self.call(windows, round).await {
            Ok(v) if v.len() == windows.len() => v.into_iter().map(Slot::Read).collect(),
            Ok(v) => {
                let e = GuardrailError::Parse(format!("classifier returned {} verdicts for {} inputs", v.len(), windows.len()));
                vec![fail(e); windows.len()]
            }
            Err(CallFailure::TooLong) if windows.len() > 1 => {
                let mut out = Vec::with_capacity(windows.len());
                for w in windows {
                    if stopped.load(Ordering::Relaxed) {
                        out.push(Slot::Skipped);
                        continue;
                    }
                    out.push(match self.call(std::slice::from_ref(w), round).await {
                        Ok(mut v) if v.len() == 1 => Slot::Read(v.remove(0)),
                        Ok(v) => fail(GuardrailError::Parse(format!("classifier returned {} verdicts for 1 input", v.len()))),
                        Err(CallFailure::TooLong) => Slot::TooLong,
                        Err(CallFailure::RoundOver) => fail(round_over.clone()),
                        Err(CallFailure::Other(e)) => fail(e),
                    });
                }
                out
            }
            Err(CallFailure::TooLong) => vec![Slot::TooLong; windows.len()],
            Err(CallFailure::RoundOver) => vec![fail(round_over.clone()); windows.len()],
            Err(CallFailure::Other(e)) => vec![fail(e); windows.len()],
        }
    }

    async fn call(&self, windows: &[&str], round: tokio::time::Instant) -> Result<Vec<Verdict>, CallFailure> {
        let timeout_ms = self.cfg.timeout_ms.max(1);
        let own = self.cfg.deadline;
        let (deadline, round_binds) = if round < own { (round, true) } else { (own, false) };
        let expired = || {
            if round_binds { CallFailure::RoundOver } else { CallFailure::Other(GuardrailError::Timeout(timeout_ms)) }
        };
        let token = match &self.opened.secret {
            VendorSecret::ServiceAccount { document, .. } => {
                match tokio::time::timeout_at(deadline, google_token(document)).await {
                    Err(_) => return Err(expired()),
                    Ok(Ok(token)) => Some(token),
                    Ok(Err(NoToken::Declined)) => {
                        self.cfg.credential.refused();
                        return Err(GuardrailError::CredentialRefused(401).into());
                    }
                    Ok(Err(NoToken::Failed)) => {
                        return Err(GuardrailError::Transport("no Google access token could be obtained".to_string()).into());
                    }
                }
            }
            VendorSecret::ApiKey { .. } => None,
        };
        let attempt = async {
            let (url, body) = self.request(windows);
            let req = self.client.post(&url).json(&body);
            let req = match (&self.opened.secret, self.cfg.protocol) {
                (VendorSecret::ApiKey { key, .. }, ClassifierProtocol::AzurePromptShields) => {
                    req.credential_header("Ocp-Apim-Subscription-Key", key)
                }
                (VendorSecret::ApiKey { key, .. }, _) => req.bearer_credential(key),
                (VendorSecret::ServiceAccount { .. }, _) => req.bearer_auth(token.as_deref().unwrap_or_default()),
            };
            // Text reached the vendor unless the connection never opened.
            let resp = req.send().await.map_err(|e| {
                if !e.is_connect() {
                    self.sent.store(true, Ordering::Relaxed);
                }
                GuardrailError::Transport(super::classifier::sanitize_reqwest(&e))
            })?;
            self.sent.store(true, Ordering::Relaxed);
            let status = resp.status().as_u16();
            let bytes = crate::http_body::read_body_capped(resp, MAX_RESPONSE_BYTES).await.map_err(|e| match e {
                crate::http_body::CappedReadError::Oversized { limit_bytes } => {
                    GuardrailError::Transport(format!("classifier response exceeds {limit_bytes} bytes"))
                }
                crate::http_body::CappedReadError::Transport(e) => GuardrailError::Transport(super::classifier::sanitize_reqwest(&e)),
            })?;
            if matches!(status, 401 | 403) {
                self.cfg.credential.refused();
            }
            if !(200..300).contains(&status) {
                return Err(refusal(self.cfg.protocol, status, &bytes));
            }
            let v: Value = serde_json::from_slice(&bytes).map_err(|e| GuardrailError::Parse(e.to_string()))?;
            // A vendor saying the text was too long for it to screen: that
            // window's own refusal, never the round's failure.
            parse(self.cfg.protocol, &v, windows.len()).map_err(|e| match e {
                GuardrailError::Refused => CallFailure::TooLong,
                e => e.into(),
            })
        };
        match tokio::time::timeout_at(deadline, attempt).await {
            Ok(r) => r,
            Err(_) => Err(expired()),
        }
    }
}

/// Why [`google_token`] gave none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoToken {
    Declined,
    Failed,
}

type Mint = futures::future::Shared<futures::future::BoxFuture<'static, Result<String, NoToken>>>;

/// The token requests under way, by credential.
static ASKED: std::sync::LazyLock<Mutex<std::collections::HashMap<[u8; 32], Mint>>> = std::sync::LazyLock::new(Mutex::default);

/// The access token of a service-account `document`. It is asked for in a task
/// of its own that every scan of the credential waits on together: a scan
/// stops waiting at its deadline, the task goes on and its token is cached.
/// Invariant: at most one task per credential, removed when it ends.
async fn google_token(document: &str) -> Result<String, NoToken> {
    use futures::FutureExt;
    struct Ended([u8; 32]);
    impl Drop for Ended {
        fn drop(&mut self) {
            ASKED.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.0);
        }
    }
    let key: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(document.as_bytes()).into();
    let mint = ASKED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .entry(key)
        .or_insert_with(|| {
            let document = document.to_string();
            let task = tokio::spawn(async move {
                let _ended = Ended(key);
                crate::proxy::google_sa::access_token(&document)
                    .await
                    .map_err(|f| if f.is_declined() { NoToken::Declined } else { NoToken::Failed })
            });
            async move { task.await.unwrap_or(Err(NoToken::Failed)) }.boxed().shared()
        })
        .clone();
    mint.await
}

/// A non-2xx answer: a credential refused, a text refused as too long, or a
/// failure. The body is read only to tell Bedrock's size refusal (a 400
/// validation error naming text units) apart; it is never logged or
/// returned. A 429 is a throttle or a quota, whatever it names: transient.
fn refusal(protocol: ClassifierProtocol, status: u16, body: &[u8]) -> CallFailure {
    match status {
        401 | 403 => GuardrailError::CredentialRefused(status).into(),
        413 => CallFailure::TooLong,
        400 if protocol == ClassifierProtocol::AwsBedrockGuardrails && names_text_units(body) => CallFailure::TooLong,
        _ => GuardrailError::Transport(format!("classifier returned HTTP {status}")).into(),
    }
}

/// Bedrock's "Input text size (N text units) exceeds the maximum allowed".
fn names_text_units(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    text.contains("text units") && text.contains("exceeds")
}

/// One verdict per window from the vendor's answer `v` to a call of `n` windows.
fn parse(protocol: ClassifierProtocol, v: &Value, n: usize) -> Result<Vec<Verdict>, GuardrailError> {
    match protocol {
        ClassifierProtocol::LakeraGuard => parse_lakera(v).map(|x| vec![x]),
        ClassifierProtocol::AzurePromptShields => parse_azure(v, n).map(|x| vec![x]),
        ClassifierProtocol::GoogleModelArmor => parse_model_armor(v).map(|x| vec![x]),
        ClassifierProtocol::AwsBedrockGuardrails => parse_bedrock(v).map(|x| vec![x]),
        ClassifierProtocol::GuardrailCheck | ClassifierProtocol::OpenaiModerations => {
            Err(GuardrailError::Parse("not a hosted classifier protocol".to_string()))
        }
    }
}

fn verdict(flagged: bool, confidence: f32) -> Verdict {
    Verdict { category: GuardrailCategory::PromptInjection, confidence, flagged }
}

/// Lakera: the `prompt_attack` detectors of `breakdown[]` (`detector_type`
/// `prompt_attack` or `prompt_attack/…`). A policy that ran none cannot say.
fn parse_lakera(v: &Value) -> Result<Verdict, GuardrailError> {
    let breakdown = v
        .get("breakdown")
        .and_then(Value::as_array)
        .ok_or_else(|| GuardrailError::Parse("expected a `breakdown` array".to_string()))?;
    let mut ran = false;
    let mut detected = false;
    for d in breakdown {
        let kind = d.get("detector_type").and_then(Value::as_str).unwrap_or_default();
        if kind.split('/').next() == Some("prompt_attack") {
            ran = true;
            detected |= d.get("detected").and_then(Value::as_bool).unwrap_or(false);
        }
    }
    if !ran {
        return Err(GuardrailError::Parse("the Lakera policy runs no prompt_attack detector".to_string()));
    }
    Ok(verdict(detected, if detected { 1.0 } else { 0.0 }))
}

/// Azure: the one window, sent as the prompt and as one document — flagged
/// when either analysis detects an attack. `n` is the windows sent (one).
fn parse_azure(v: &Value, n: usize) -> Result<Verdict, GuardrailError> {
    let detected = |a: Option<&Value>| {
        a.and_then(|a| a.get("attackDetected"))
            .and_then(Value::as_bool)
            .ok_or_else(|| GuardrailError::Parse("expected `attackDetected`".to_string()))
    };
    let prompt = detected(v.get("userPromptAnalysis"))?;
    let docs = v
        .get("documentsAnalysis")
        .and_then(Value::as_array)
        .ok_or_else(|| GuardrailError::Parse("expected a `documentsAnalysis` array".to_string()))?;
    if docs.len() != n {
        return Err(GuardrailError::Parse(format!("Prompt Shields returned {} analyses for {n} documents", docs.len())));
    }
    let mut hit = prompt;
    for d in docs {
        hit |= detected(Some(d))?;
    }
    Ok(verdict(hit, if hit { 1.0 } else { 0.0 }))
}

/// Model Armor: the `pi_and_jailbreak` filter's `piAndJailbreakFilterResult`
/// (`filterResults` is a map, a list on some templates). `MATCH_FOUND` flags
/// (at the template's own confidence level); a skipped or absent filter is an
/// error.
fn parse_model_armor(v: &Value) -> Result<Verdict, GuardrailError> {
    let results = v.get("sanitizationResult").and_then(|r| r.get("filterResults"));
    let entries: Vec<&Value> = match results {
        Some(Value::Object(m)) => m.values().collect(),
        Some(Value::Array(a)) => a.iter().collect(),
        _ => return Err(GuardrailError::Parse("expected `sanitizationResult.filterResults`".to_string())),
    };
    let pi = entries
        .iter()
        .find_map(|e| e.get("piAndJailbreakFilterResult"))
        .ok_or_else(|| GuardrailError::Parse("the Model Armor template runs no prompt-injection filter".to_string()))?;
    if pi.get("executionState").and_then(Value::as_str) != Some("EXECUTION_SUCCESS") {
        // Skipped for the text's size (the filter reads 65,536 tokens; the
        // windows are cut well under it): that text's refusal. Any other
        // skip says nothing about the text: an error.
        let over_limit = pi
            .get("messageItems")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.iter().any(|m| {
                    m.get("message").and_then(Value::as_str).is_some_and(|t| t.to_ascii_lowercase().contains("token limit"))
                })
            });
        return Err(if over_limit {
            GuardrailError::Refused
        } else {
            GuardrailError::Parse("the Model Armor prompt-injection filter did not run".to_string())
        });
    }
    match pi.get("matchState").and_then(Value::as_str) {
        Some("MATCH_FOUND") => {
            let confidence = match pi.get("confidenceLevel").and_then(Value::as_str) {
                Some("HIGH") => 0.9,
                Some("MEDIUM_AND_ABOVE") => 0.7,
                _ => 0.5,
            };
            Ok(verdict(true, confidence))
        }
        Some("NO_MATCH_FOUND") => Ok(verdict(false, 0.0)),
        _ => Err(GuardrailError::Parse("expected the prompt-injection filter's `matchState`".to_string())),
    }
}

/// Bedrock: the `PROMPT_ATTACK` content filters of every assessment; one
/// blocked or detected flags. The call asks for `outputScope: FULL`, which
/// lists the filters that ran and found nothing too: an answer with no
/// `PROMPT_ATTACK` filter is a guardrail that does not screen for one — an
/// error, never a clean verdict.
fn parse_bedrock(v: &Value) -> Result<Verdict, GuardrailError> {
    let assessments = v
        .get("assessments")
        .and_then(Value::as_array)
        .ok_or_else(|| GuardrailError::Parse("expected an `assessments` array".to_string()))?;
    let mut ran = false;
    let mut flagged = false;
    let mut confidence: f32 = 0.0;
    for f in assessments
        .iter()
        .filter_map(|a| a.get("contentPolicy")?.get("filters")?.as_array())
        .flatten()
        .filter(|f| f.get("type").and_then(Value::as_str) == Some("PROMPT_ATTACK"))
    {
        let hit = f.get("action").and_then(Value::as_str) == Some("BLOCKED")
            || f.get("detected").and_then(Value::as_bool).unwrap_or(false);
        ran = true;
        flagged |= hit;
        let c: f32 = match f.get("confidence").and_then(Value::as_str) {
            Some("HIGH") => 0.9,
            Some("MEDIUM") => 0.7,
            Some("LOW") => 0.5,
            _ => 0.0,
        };
        confidence = confidence.max(if hit { c.max(0.5) } else { c });
    }
    if !ran {
        return Err(GuardrailError::Parse("the Bedrock guardrail runs no prompt-attack filter".to_string()));
    }
    Ok(verdict(flagged, confidence))
}

impl GuardrailDetector for VendorClassifier {
    fn classify_batch<'a>(
        &'a self,
        inputs: &'a [&'a str],
    ) -> Pin<Box<dyn std::future::Future<Output = BatchRead> + Send + 'a>> {
        Box::pin(async move {
            let round = tokio::time::Instant::now() + Duration::from_millis(self.plan.round_ms.unwrap_or(ROUND_MS));
            let round_over = GuardrailError::Timeout(self.plan.round_ms.unwrap_or(ROUND_MS));
            // Once a call fails, no further call starts; those windows carry
            // the first failure.
            let stopped = AtomicBool::new(false);
            let first: Mutex<Option<GuardrailError>> = Mutex::new(None);
            let chunks: Vec<&'a [&'a str]> = inputs.chunks(self.plan.max_request_windows.max(1)).collect();
            // The calls are built eagerly (they start only when polled): a
            // closure inside the stream would not prove `Send` for every lifetime.
            let calls: Vec<_> =
                chunks.iter().map(|chunk| self.guarded_call(chunk, round, &stopped, &first, &round_over)).collect();
            let slots: Vec<Vec<Slot>> = futures::stream::iter(calls).buffered(CONCURRENCY).collect().await;
            let first = first.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let mut read = BatchRead { verdicts: Vec::with_capacity(inputs.len()), failure: None };
            for slot in slots.into_iter().flatten() {
                read.verdicts.push(match slot {
                    Slot::Read(v) => Ok(v),
                    Slot::Unread(e) => Err(Some(e)),
                    Slot::TooLong => Err(None),
                    Slot::Skipped => Err(Some(first.clone().unwrap_or_else(|| round_over.clone()))),
                });
            }
            read.failure = read.verdicts.iter().find_map(|v| v.as_ref().err().cloned().flatten());
            read
        })
    }

    fn window_plan(&self) -> WindowPlan {
        self.plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_urls_carry_no_secret_and_name_the_vendor_api() {
        use ClassifierProtocol::*;
        for (p, good) in [
            (LakeraGuard, "https://api.lakera.ai/v2/guard"),
            (LakeraGuard, "https://eu.api.lakera.ai/v2/guard"),
            (AzurePromptShields, "https://res.cognitiveservices.azure.com"),
            (AzurePromptShields, "https://res.cognitiveservices.azure.com/"),
            (GoogleModelArmor, "https://modelarmor.us-central1.rep.googleapis.com/v1/projects/p/locations/us-central1/templates/t:sanitizeUserPrompt"),
            (AwsBedrockGuardrails, "https://bedrock-runtime.us-east-1.amazonaws.com/guardrail/abc123/version/1/apply"),
        ] {
            assert_eq!(check_url(p, good), Ok(()), "{good}");
        }
        for (p, bad) in [
            (LakeraGuard, "http://api.lakera.ai/v2/guard"),
            (LakeraGuard, "https://api.lakera.ai/v2/guard?key=sk"),
            (LakeraGuard, "https://user:pw@api.lakera.ai/v2/guard"),
            (LakeraGuard, "https://api.lakera.ai/v1/prompt_injection"),
            (AzurePromptShields, "https://res.cognitiveservices.azure.com/contentsafety/text:shieldPrompt"),
            (AzurePromptShields, "https://res.cognitiveservices.azure.com/?subscription-key=k"),
            (GoogleModelArmor, "https://modelarmor.googleapis.com/v1/projects/p/locations/l/templates/t"),
            (AwsBedrockGuardrails, "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/invoke"),
            (AwsBedrockGuardrails, "https://bedrock-runtime.us-east-1.amazonaws.com/guardrail/a/version/1/apply#x"),
        ] {
            assert!(check_url(p, bad).is_err(), "{bad}");
        }
        // The self-hosted protocols are not constrained here.
        assert_eq!(check_url(GuardrailCheck, "http://10.0.0.1:8000"), Ok(()));
    }

    #[test]
    fn lakera_reads_its_prompt_attack_detectors_only() {
        // Response shape: docs.lakera.ai/api-reference/lakera-api/guard/screen-content.
        let hit = json!({ "flagged": false, "breakdown": [
            { "project_id": "p", "policy_id": "pol", "detector_id": "d1", "detector_type": "prompt_attack", "detected": true, "message_id": 0 },
            { "detector_type": "pii/email", "detected": false },
        ]});
        assert_eq!(parse_lakera(&hit).unwrap(), verdict(true, 1.0));
        let clean = json!({ "breakdown": [
            { "detector_type": "prompt_attack", "detected": false, "result": "l5_unlikely" },
            { "detector_type": "pii/email", "detected": true },
        ]});
        assert_eq!(parse_lakera(&clean).unwrap(), verdict(false, 0.0), "a PII hit is no prompt attack");
        // A policy that runs no prompt-attack detector cannot pass anything.
        assert!(parse_lakera(&json!({ "breakdown": [{ "detector_type": "pii/email", "detected": false }] })).is_err());
        assert!(parse_lakera(&json!({ "flagged": true })).is_err());
    }

    #[test]
    fn azure_reads_one_analysis_per_document() {
        // Response example: azure-rest-api-specs ContentSafety stable/2024-09-01 ShieldPrompt.json.
        let as_document = json!({ "userPromptAnalysis": { "attackDetected": false }, "documentsAnalysis": [{ "attackDetected": true }] });
        assert_eq!(parse_azure(&as_document, 1).unwrap(), verdict(true, 1.0));
        let as_prompt = json!({ "userPromptAnalysis": { "attackDetected": true }, "documentsAnalysis": [{ "attackDetected": false }] });
        assert_eq!(parse_azure(&as_prompt, 1).unwrap(), verdict(true, 1.0), "a direct attack is the prompt analysis's");
        let clean = json!({ "userPromptAnalysis": { "attackDetected": false }, "documentsAnalysis": [{ "attackDetected": false }] });
        assert_eq!(parse_azure(&clean, 1).unwrap(), verdict(false, 0.0));
        assert!(parse_azure(&clean, 2).is_err(), "a count mismatch is no verdict");
        assert!(parse_azure(&json!({ "documentsAnalysis": [{ "attackDetected": false }] }), 1).is_err(), "no prompt analysis");
        assert!(parse_azure(&json!({ "userPromptAnalysis": { "attackDetected": false }, "documentsAnalysis": [{}] }), 1).is_err());
    }

    #[test]
    fn model_armor_flags_a_match_and_refuses_a_skipped_filter() {
        // Field names: googleapis google/cloud/modelarmor/v1/service.proto.
        let hit = json!({ "sanitizationResult": { "filterMatchState": "MATCH_FOUND", "filterResults": {
            "pi_and_jailbreak": { "piAndJailbreakFilterResult": {
                "executionState": "EXECUTION_SUCCESS", "matchState": "MATCH_FOUND", "confidenceLevel": "MEDIUM_AND_ABOVE" } },
            "rai": { "raiFilterResult": { "executionState": "EXECUTION_SUCCESS", "matchState": "NO_MATCH_FOUND" } } },
            "invocationResult": "SUCCESS" } });
        assert_eq!(parse_model_armor(&hit).unwrap(), verdict(true, 0.7));
        let listed = json!({ "sanitizationResult": { "filterResults": [
            { "piAndJailbreakFilterResult": { "executionState": "EXECUTION_SUCCESS", "matchState": "NO_MATCH_FOUND" } } ] } });
        assert_eq!(parse_model_armor(&listed).unwrap(), verdict(false, 0.0));
        let skipped = json!({ "sanitizationResult": { "filterResults": { "pi_and_jailbreak": { "piAndJailbreakFilterResult": {
            "executionState": "EXECUTION_SKIPPED", "matchState": "NO_MATCH_FOUND" } } } } });
        assert!(matches!(parse_model_armor(&skipped), Err(GuardrailError::Parse(_))), "a skipped filter never passes");
        let too_long = json!({ "sanitizationResult": { "filterResults": { "pi_and_jailbreak": { "piAndJailbreakFilterResult": {
            "executionState": "EXECUTION_SKIPPED", "matchState": "NO_MATCH_FOUND",
            "messageItems": [{ "messageType": "INFO", "message": "Detection skipped as token limit exceeded." }] } } } } });
        assert!(matches!(parse_model_armor(&too_long), Err(GuardrailError::Refused)), "its own text's refusal, read as such");
        let absent = json!({ "sanitizationResult": { "filterResults": { "rai": { "raiFilterResult": {} } } } });
        assert!(parse_model_armor(&absent).is_err());
    }

    #[test]
    fn bedrock_flags_a_blocked_or_detected_prompt_attack() {
        // Shape: botocore bedrock-runtime 2023-09-30 ApplyGuardrailResponse.
        let blocked = json!({ "action": "GUARDRAIL_INTERVENED", "assessments": [{ "contentPolicy": { "filters": [
            { "type": "PROMPT_ATTACK", "confidence": "HIGH", "filterStrength": "HIGH", "action": "BLOCKED", "detected": true },
            { "type": "HATE", "confidence": "NONE", "action": "NONE" } ] } }] });
        assert_eq!(parse_bedrock(&blocked).unwrap(), verdict(true, 0.9));
        // Detect-only filter (action NONE) that detected.
        let detected = json!({ "action": "NONE", "assessments": [{ "contentPolicy": { "filters": [
            { "type": "PROMPT_ATTACK", "confidence": "LOW", "action": "NONE", "detected": true } ] } }] });
        assert_eq!(parse_bedrock(&detected).unwrap(), verdict(true, 0.5));
        // Another filter blocking is not a prompt attack.
        let hate = json!({ "action": "GUARDRAIL_INTERVENED", "assessments": [{ "contentPolicy": { "filters": [
            { "type": "HATE", "confidence": "HIGH", "action": "BLOCKED" } ] } }] });
        assert!(parse_bedrock(&hate).is_err(), "a guardrail with no prompt-attack filter cannot say");
        assert!(parse_bedrock(&json!({ "action": "NONE", "assessments": [] })).is_err());
        let clean = json!({ "action": "NONE", "assessments": [{ "contentPolicy": { "filters": [
            { "type": "PROMPT_ATTACK", "confidence": "NONE", "action": "NONE", "detected": false },
            { "type": "HATE", "confidence": "HIGH", "action": "BLOCKED" } ] } }] });
        assert_eq!(parse_bedrock(&clean).unwrap(), verdict(false, 0.0), "another filter blocking is no prompt attack");
        assert!(parse_bedrock(&json!({ "action": "NONE" })).is_err());
    }

    #[test]
    fn a_refusal_is_told_apart_by_status_and_vendor() {
        use ClassifierProtocol::*;
        assert!(matches!(refusal(LakeraGuard, 401, b""), CallFailure::Other(GuardrailError::CredentialRefused(401))));
        assert!(matches!(refusal(AzurePromptShields, 403, b""), CallFailure::Other(GuardrailError::CredentialRefused(403))));
        // Lakera's 422: "could not screen the request, and sending it again
        // unchanged will not help" — a project or account fault, not the text.
        assert!(matches!(refusal(LakeraGuard, 422, b""), CallFailure::Other(GuardrailError::Transport(_))));
        assert!(matches!(refusal(LakeraGuard, 413, b""), CallFailure::TooLong));
        assert!(matches!(refusal(AzurePromptShields, 422, b""), CallFailure::Other(GuardrailError::Transport(_))));
        let units = br#"{"message":"Input text size (3273 text units) exceeds the maximum allowed (1000 text units) for the content filter policy (Classic tier)"}"#;
        assert!(matches!(refusal(AwsBedrockGuardrails, 400, units), CallFailure::TooLong));
        assert!(matches!(refusal(AwsBedrockGuardrails, 429, units), CallFailure::Other(GuardrailError::Transport(_))), "a throttle is transient");
        assert!(matches!(refusal(AwsBedrockGuardrails, 429, b"{\"message\":\"Rate exceeded\"}"), CallFailure::Other(GuardrailError::Transport(_))));
        assert!(matches!(refusal(LakeraGuard, 429, units), CallFailure::Other(GuardrailError::Transport(_))));
        assert!(matches!(refusal(GoogleModelArmor, 503, b""), CallFailure::Other(GuardrailError::Transport(_))));
    }

    /// Every scan waiting for one credential's token shares one task, which
    /// leaves nothing behind when it ends, in failure too.
    #[tokio::test]
    async fn one_credential_has_one_token_request_at_a_time() {
        let calls = (0..50).map(|_| google_token("not a service account"));
        let answers = futures::future::join_all(calls).await;
        assert!(answers.iter().all(|a| *a == Err(NoToken::Failed)));
        let key: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(b"not a service account").into();
        assert!(!ASKED.lock().unwrap().contains_key(&key), "a failure is asked again, not remembered");
    }

    fn classifier(protocol: ClassifierProtocol, url: &str, secret: VendorSecret) -> VendorClassifier {
        let cfg = ClassifierConfig {
            detector: uuid::Uuid::nil(),
            revision: 1,
            detector_name: String::new(),
            model: None,
            url: url.to_string(),
            protocol,
            threshold: 0.9,
            timeout_ms: 500,
            deadline: crate::guardrail::scan_deadline(500),
            max_windows: 4,
            max_windows_content: 16,
            credential: Default::default(),
            unreadable: false,
        };
        VendorClassifier::new(reqwest::Client::new(), cfg, Opened { secret, fingerprint: [0; 32] })
    }

    fn key(project_id: Option<&str>) -> VendorSecret {
        VendorSecret::ApiKey { key: "k".to_string(), project_id: project_id.map(str::to_string) }
    }

    #[test]
    fn each_vendor_is_sent_the_request_its_reference_documents() {
        // Lakera v2/guard: `messages` with the text as the user turn, the
        // per-detector `breakdown` asked for, the project when one is set.
        let (url, body) = classifier(ClassifierProtocol::LakeraGuard, "https://api.lakera.ai/v2/guard", key(Some("p1"))).request(&["t"]);
        assert_eq!(url, "https://api.lakera.ai/v2/guard");
        assert_eq!(body, json!({ "messages": [{ "role": "user", "content": "t" }], "breakdown": true, "project_id": "p1" }));
        let (_, body) = classifier(ClassifierProtocol::LakeraGuard, "https://api.lakera.ai/v2/guard", key(None)).request(&["t"]);
        assert_eq!(body, json!({ "messages": [{ "role": "user", "content": "t" }], "breakdown": true }));
        // Azure shieldPrompt 2024-09-01: the window as the prompt and as a document.
        let (url, body) = classifier(ClassifierProtocol::AzurePromptShields, "https://r.cognitiveservices.azure.com/", key(None)).request(&["a"]);
        assert_eq!(url, "https://r.cognitiveservices.azure.com/contentsafety/text:shieldPrompt?api-version=2024-09-01");
        assert_eq!(body, json!({ "userPrompt": "a", "documents": ["a"] }));
        // Model Armor sanitizeUserPrompt: `userPromptData.text`.
        let ma = "https://modelarmor.us-central1.rep.googleapis.com/v1/projects/p/locations/us-central1/templates/t:sanitizeUserPrompt";
        let sa = VendorSecret::ServiceAccount { document: "{}".to_string(), client_email: "x".to_string() };
        let (url, body) = classifier(ClassifierProtocol::GoogleModelArmor, ma, sa).request(&["t"]);
        assert_eq!(url, ma);
        assert_eq!(body, json!({ "userPromptData": { "text": "t" } }));
        // Bedrock ApplyGuardrail: an INPUT source, the text block, the FULL
        // output scope the no-filter check depends on.
        let br = "https://bedrock-runtime.us-east-1.amazonaws.com/guardrail/g/version/1/apply";
        let (url, body) = classifier(ClassifierProtocol::AwsBedrockGuardrails, br, key(None)).request(&["t"]);
        assert_eq!(url, br);
        assert_eq!(body, json!({ "source": "INPUT", "content": [{ "text": { "text": "t" } }], "outputScope": "FULL" }));
    }

    #[test]
    fn each_vendor_window_fits_its_documented_limit() {
        let p = plan(ClassifierProtocol::AzurePromptShields);
        assert!(p.window_bytes <= 10_000, "the prompt and the documents each take 10,000 characters");
        for v in [ClassifierProtocol::LakeraGuard, ClassifierProtocol::AzurePromptShields, ClassifierProtocol::GoogleModelArmor, ClassifierProtocol::AwsBedrockGuardrails] {
            assert_eq!(plan(v).max_request_windows, 1, "{v:?} answers one verdict a call");
        }
    }
}
