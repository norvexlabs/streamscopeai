//! Media proxy handlers for non-chat endpoints (embeddings, audio, images,
//! video, decision models).
//!
//! These handlers follow the same auth + route + forward + audit pattern as the
//! chat proxy handlers, but simplified: no streaming, no transforms, no session
//! detection. The request body is forwarded as-is to the upstream provider.
//!
//! Multipart endpoints (audio transcription/translation, image edits/variations)
//! forward the original Content-Type header so the upstream receives the correct
//! boundary string.

use crate::audit::ErrorCategory;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use sha2::{Digest, Sha256};

use crate::api::media::{MediaType, MAX_MEDIA_BODY_SIZE, MAX_MEDIA_RESPONSE_SIZE};
use crate::audit::{AuditRecord, BlobType};
use crate::auth;
use crate::config::TenantId;
use crate::config::model_map::ModelKind;
use crate::error::AppError;
use crate::middleware::attribution;

use super::{AppState, ForwardAuthContext, TenantRequestCtx, send_audit};

// Blob size limit is configured via TenantConfig.media_blob_max_size_mb.

// ---------------------------------------------------------------------------
// MediaEndpoint — maps request paths to endpoint metadata
// ---------------------------------------------------------------------------

/// Known media endpoint, identified from the request path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaEndpoint {
    Embeddings,
    AudioSpeech,
    AudioTranscriptions,
    AudioTranslations,
    ImagesGenerations,
    ImagesEdits,
    ImagesVariations,
    VideosGenerations,
    /// Questions about one text, asked of a decision model ([`super::decide`]).
    Decisions,
}

impl MediaEndpoint {
    /// What a call to it is counted as in the provider metrics.
    fn operation(self) -> super::provider_call::Operation {
        match self {
            Self::Embeddings => super::provider_call::Operation::Embeddings,
            _ => super::provider_call::Operation::GenerateContent,
        }
    }

    /// Parse endpoint from the request path suffix.
    ///
    /// Accepts paths like `/v1/embeddings` or `/fwd/{key}/v1/embeddings`.
    pub fn from_path(path: &str) -> Option<Self> {
        // Strip optional `/fwd/{key}` prefix to get the canonical path.
        let canonical = if path.starts_with("/fwd/") {
            // /fwd/{key}/v1/... -> find "/v1/" and take from there
            if let Some(idx) = path.find("/v1/") {
                &path[idx..]
            } else {
                path
            }
        } else {
            path
        };

        match canonical {
            "/v1/embeddings" => Some(Self::Embeddings),
            "/v1/audio/speech" => Some(Self::AudioSpeech),
            "/v1/audio/transcriptions" => Some(Self::AudioTranscriptions),
            "/v1/audio/translations" => Some(Self::AudioTranslations),
            "/v1/images/generations" => Some(Self::ImagesGenerations),
            "/v1/images/edits" => Some(Self::ImagesEdits),
            "/v1/images/variations" => Some(Self::ImagesVariations),
            "/v1/videos/generations" => Some(Self::VideosGenerations),
            "/v1/systemone" => Some(Self::Decisions),
            _ => None,
        }
    }

    /// The upstream path to forward to (always the canonical path).
    pub fn upstream_path(&self) -> &'static str {
        match self {
            Self::Embeddings => "/v1/embeddings",
            Self::AudioSpeech => "/v1/audio/speech",
            Self::AudioTranscriptions => "/v1/audio/transcriptions",
            Self::AudioTranslations => "/v1/audio/translations",
            Self::ImagesGenerations => "/v1/images/generations",
            Self::ImagesEdits => "/v1/images/edits",
            Self::ImagesVariations => "/v1/images/variations",
            Self::VideosGenerations => "/v1/videos/generations",
            Self::Decisions => "/v1/systemone",
        }
    }

    /// The high-level media type for audit classification.
    pub fn media_type(&self) -> MediaType {
        match self {
            Self::Embeddings => MediaType::Embedding,
            Self::AudioSpeech | Self::AudioTranscriptions | Self::AudioTranslations => {
                MediaType::Audio
            }
            Self::ImagesGenerations | Self::ImagesEdits | Self::ImagesVariations => {
                MediaType::Image
            }
            Self::VideosGenerations => MediaType::Video,
            Self::Decisions => MediaType::Decision,
        }
    }

    /// The kind of model that answers it.
    fn model_kind(&self) -> ModelKind {
        if *self == Self::Decisions { ModelKind::Decision } else { ModelKind::General }
    }

    /// The media direction for analytics: "generation", "speech", "transcription", "encode", "edit".
    pub fn direction(&self) -> &'static str {
        match self {
            Self::Embeddings => "encode",
            Self::AudioSpeech => "speech",
            Self::AudioTranscriptions => "transcription",
            Self::AudioTranslations => "translation",
            Self::ImagesGenerations => "generation",
            Self::ImagesEdits | Self::ImagesVariations => "edit",
            Self::VideosGenerations => "generation",
            Self::Decisions => "decide",
        }
    }

    /// Whether this endpoint expects a multipart/form-data body.
    pub fn is_multipart(&self) -> bool {
        matches!(
            self,
            Self::AudioTranscriptions
                | Self::AudioTranslations
                | Self::ImagesEdits
                | Self::ImagesVariations
        )
    }

    /// Default model name when the client omits the `model` field.
    pub fn default_model(&self) -> Option<&'static str> {
        match self {
            Self::ImagesGenerations | Self::ImagesEdits | Self::ImagesVariations => {
                Some("dall-e-2")
            }
            _ => None,
        }
    }
}

impl From<MediaEndpoint> for crate::api::domain_request::DomainMediaEndpoint {
    fn from(e: MediaEndpoint) -> Self {
        match e {
            MediaEndpoint::Embeddings => Self::Embeddings,
            MediaEndpoint::AudioSpeech => Self::Speech,
            MediaEndpoint::AudioTranscriptions => Self::Transcription,
            MediaEndpoint::AudioTranslations => Self::Translation,
            MediaEndpoint::ImagesGenerations => Self::ImageGeneration,
            MediaEndpoint::ImagesEdits => Self::ImageEdit,
            MediaEndpoint::ImagesVariations => Self::ImageVariation,
            MediaEndpoint::VideosGenerations => Self::VideoGeneration,
            MediaEndpoint::Decisions => Self::Decision,
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal model extractor (avoids full parse — just grabs the model field)
// ---------------------------------------------------------------------------

/// Minimal struct to extract just the `model` field from a JSON request body.
#[derive(serde::Deserialize)]
struct ModelExtract {
    #[serde(default)]
    model: Option<String>,
}

/// Extract the model name from a JSON body, or `None` if body is not JSON
/// or the model field is missing.
fn extract_model_from_json(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<ModelExtract>(body)
        .ok()
        .and_then(|m| m.model)
}

/// Extract model name from the request body, handling both JSON and multipart.
fn extract_model(body: &[u8], content_type: &str) -> Option<String> {
    if content_type.starts_with("multipart/form-data") {
        super::forward_body::multipart_field(body, content_type, "model")
    } else {
        extract_model_from_json(body)
    }
}

/// Extract input text for audit logging (from JSON or multipart bodies).
fn extract_input_text(body: &[u8], endpoint: MediaEndpoint, content_type: &str) -> Option<String> {
    // For multipart endpoints, extract text fields from the multipart body
    if endpoint.is_multipart() && content_type.starts_with("multipart/") {
        return match endpoint {
            // Image edits send "prompt" as a form field
            MediaEndpoint::ImagesEdits => {
                extract_text_field_from_multipart(body, content_type, "prompt")
                    .map(|s| truncate_text(&s, 500))
            }
            // Transcription/translation/variations have no meaningful text input
            _ => None,
        };
    }

    // JSON body extraction
    #[derive(serde::Deserialize)]
    struct InputExtract {
        #[serde(default)]
        input: Option<serde_json::Value>,
        #[serde(default)]
        prompt: Option<String>,
    }

    let parsed: InputExtract = serde_json::from_slice(body).ok()?;

    match endpoint {
        MediaEndpoint::Embeddings => {
            match parsed.input? {
                serde_json::Value::String(s) => Some(truncate_text(&s, 500)),
                serde_json::Value::Array(arr) => {
                    arr.first()
                        .and_then(|v| v.as_str())
                        .map(|s| truncate_text(s, 500))
                }
                _ => None,
            }
        }
        MediaEndpoint::AudioSpeech => {
            parsed.input
                .and_then(|v| match v {
                    serde_json::Value::String(s) => Some(truncate_text(&s, 500)),
                    _ => None,
                })
        }
        MediaEndpoint::ImagesGenerations
        | MediaEndpoint::ImagesEdits
        | MediaEndpoint::VideosGenerations => {
            parsed.prompt.map(|s| truncate_text(&s, 500))
        }
        _ => None,
    }
}

/// Extract all base64-encoded images from an OpenAI images response JSON.
/// Response format: `{"data": [{"b64_json": "..."}, ...]}` — decode each entry
/// to raw bytes. Entries missing / not decodable are skipped (best-effort);
/// order is preserved to match the caller's `n` prompt semantics.
fn extract_b64_from_image_response(resp: &[u8]) -> Vec<bytes::Bytes> {
    use base64::Engine;
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(resp) else {
        return Vec::new();
    };
    let Some(arr) = v.get("data").and_then(|d| d.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|entry| {
            let b64 = entry.get("b64_json")?.as_str()?;
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .ok()
                .map(bytes::Bytes::from)
        })
        .collect()
}



/// The field name in multipart uploads that contains the primary file.
fn multipart_file_field(endpoint: MediaEndpoint) -> &'static str {
    match endpoint {
        MediaEndpoint::AudioTranscriptions | MediaEndpoint::AudioTranslations => "file",
        MediaEndpoint::ImagesEdits | MediaEndpoint::ImagesVariations => "image",
        _ => "file",
    }
}

/// Extract the file content and its MIME type from a multipart/form-data body.
/// Returns `(file_bytes, mime_type)` for the primary file field.
fn extract_file_from_multipart(body: &[u8], content_type: &str, endpoint: MediaEndpoint) -> Option<(bytes::Bytes, String)> {
    // Parse boundary from Content-Type header
    let boundary = content_type
        .split("boundary=")
        .nth(1)
        .map(|b| b.trim().trim_matches('"'))?;

    let field_name = multipart_file_field(endpoint);
    let boundary_bytes = format!("--{boundary}").into_bytes();

    // Split body by boundary
    let mut parts = Vec::new();
    let mut start = 0;
    while let Some(pos) = find_subsequence(&body[start..], &boundary_bytes) {
        if start > 0 {
            parts.push(&body[start..start + pos]);
        }
        start += pos + boundary_bytes.len();
        // Skip \r\n after boundary
        if start < body.len() && body[start] == b'\r' { start += 1; }
        if start < body.len() && body[start] == b'\n' { start += 1; }
    }

    for part in parts {
        if part.is_empty() || part == b"--\r\n" || part == b"--" {
            continue;
        }

        // Find the header/body separator (\r\n\r\n) — skip malformed parts
        let Some(header_end) = find_subsequence(part, b"\r\n\r\n") else { continue; };
        let Ok(headers_str) = std::str::from_utf8(&part[..header_end]) else { continue; };

        // Check if this part has our target field name
        if !headers_str.contains(&format!("name=\"{field_name}\"")) {
            continue;
        }

        // Extract Content-Type from part headers
        let mut part_mime = match endpoint {
            MediaEndpoint::AudioTranscriptions | MediaEndpoint::AudioTranslations => "audio/mpeg",
            MediaEndpoint::ImagesEdits | MediaEndpoint::ImagesVariations => "image/png",
            _ => "application/octet-stream",
        };
        for line in headers_str.lines() {
            if let Some(ct) = line.strip_prefix("Content-Type:").or_else(|| line.strip_prefix("content-type:")) {
                part_mime = ct.trim();
                break;
            }
        }

        // Body starts after \r\n\r\n, ends before trailing \r\n
        let body_start = header_end + 4;
        let mut body_end = part.len();
        // Strip trailing \r\n before next boundary
        if body_end >= 2 && part[body_end - 2] == b'\r' && part[body_end - 1] == b'\n' {
            body_end -= 2;
        }

        if body_start < body_end {
            return Some((
                bytes::Bytes::copy_from_slice(&part[body_start..body_end]),
                part_mime.to_string(),
            ));
        }
    }
    None
}

/// The video length a request asked for, in whole seconds
/// ([`extract_requested_video_seconds`]).
pub(super) fn requested_video_seconds(body: &[u8]) -> Option<u64> {
    extract_requested_video_seconds(body)
}

/// Extract a text field value from a multipart/form-data body.
fn extract_text_field_from_multipart(body: &[u8], content_type: &str, field_name: &str) -> Option<String> {
    let boundary = content_type
        .split("boundary=")
        .nth(1)
        .map(|b| b.trim().trim_matches('"'))?;

    let boundary_bytes = format!("--{boundary}").into_bytes();

    let mut parts = Vec::new();
    let mut start = 0;
    while let Some(pos) = find_subsequence(&body[start..], &boundary_bytes) {
        if start > 0 {
            parts.push(&body[start..start + pos]);
        }
        start += pos + boundary_bytes.len();
        if start < body.len() && body[start] == b'\r' { start += 1; }
        if start < body.len() && body[start] == b'\n' { start += 1; }
    }

    for part in parts {
        if part.is_empty() || part == b"--\r\n" || part == b"--" {
            continue;
        }
        let Some(header_end) = find_subsequence(part, b"\r\n\r\n") else { continue; };
        let Ok(headers_str) = std::str::from_utf8(&part[..header_end]) else { continue; };

        // Check for target field name (text fields have no filename)
        if !headers_str.contains(&format!("name=\"{field_name}\"")) {
            continue;
        }
        // Skip file fields (they have a filename)
        if headers_str.contains("filename=") {
            continue;
        }

        let body_start = header_end + 4;
        let mut body_end = part.len();
        if body_end >= 2 && part[body_end - 2] == b'\r' && part[body_end - 1] == b'\n' {
            body_end -= 2;
        }
        if body_start < body_end {
            return std::str::from_utf8(&part[body_start..body_end])
                .ok()
                .map(|s| s.to_string());
        }
    }
    None
}

/// Find the first occurrence of `needle` in `haystack`.
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Compute SHA-256 hex digest of a byte slice.
fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Truncate text at a valid UTF-8 boundary and append the `…` surface marker
/// when truncation occurs. Re-export of [`crate::proxy::truncate_with_marker`]
/// kept under the old name so module-local call sites don't need to change.
fn truncate_text(s: &str, max_chars: usize) -> String {
    crate::proxy::truncate_with_marker(s, max_chars)
}

/// How many output units the upstream produced, for the audit row's rendered
/// label — vectors returned, images generated, one job. This answers "what came
/// back", NOT "what is billable": for embeddings those differ, and conflating
/// them bills a request for the number of vectors rather than the tokens behind
/// them. Cost uses [`extract_billable_units`].
///
/// - Embeddings: number of embedding vectors in the response
/// - Images: number of images generated (`data` array length)
/// - Audio speech (TTS): 1 (per request)
/// - Audio transcription/translation: 1 (per request)
/// - Video: 1 (per request)
/// - Decisions: number of questions answered
fn extract_media_output_units(resp_bytes: &[u8], endpoint: MediaEndpoint) -> i32 {
    match endpoint {
        MediaEndpoint::Embeddings => {
            // Response: { "data": [ { "embedding": [...] }, ... ] }
            #[derive(serde::Deserialize)]
            struct EmbeddingResp {
                #[serde(default)]
                data: Vec<serde_json::Value>,
            }
            serde_json::from_slice::<EmbeddingResp>(resp_bytes)
                .map(|r| r.data.len() as i32)
                .unwrap_or(1)
        }
        MediaEndpoint::ImagesGenerations | MediaEndpoint::ImagesEdits | MediaEndpoint::ImagesVariations => {
            // Response: { "data": [ { "url": "..." }, ... ] }
            #[derive(serde::Deserialize)]
            struct ImageResp {
                #[serde(default)]
                data: Vec<serde_json::Value>,
            }
            serde_json::from_slice::<ImageResp>(resp_bytes)
                .map(|r| r.data.len().max(1) as i32)
                .unwrap_or(1)
        }
        MediaEndpoint::AudioSpeech => 1,
        MediaEndpoint::AudioTranscriptions | MediaEndpoint::AudioTranslations => 1,
        MediaEndpoint::VideosGenerations => 1,
        MediaEndpoint::Decisions => i32::try_from(super::decide::answered(resp_bytes)).unwrap_or(i32::MAX),
    }
}

/// What the response says the request consumed, as named billing units.
///
/// Deliberately NOT [`extract_media_output_units`], and deliberately not a bare
/// number: an embeddings request is priced per token but returns one vector per
/// input, so charging the vector count bills a 10,000-token document as three
/// tokens. Naming the unit is what makes that class of mistake impossible —
/// there is no number whose meaning a later reader has to infer.
///
/// Read from the response wherever the provider reports it there, and from the
/// **request** for the two dimensions no response carries: the text a
/// text-to-speech call is billed on, and the duration a video generation was
/// asked for. Those are still the provider's own numbers — the literal string
/// and the literal parameter it was invoiced against, not a re-derivation of
/// something it already counted.
///
/// A unit neither side carries is simply absent. The caller records that as a
/// measurement gap rather than as a free request, because a figure we cannot
/// measure must not be reported as zero.
fn extract_billable_units(
    resp_bytes: &[u8],
    req_bytes: &[u8],
    endpoint: MediaEndpoint,
) -> crate::pricing::Units {
    use crate::pricing::{Unit, Units};
    let mut units = Units::new();
    match endpoint {
        MediaEndpoint::Embeddings => {
            // Priced per token → the unit is the token count the provider
            // reports. Every OpenAI-compatible embeddings endpoint returns
            // `usage`; one that doesn't leaves no basis to charge.
            // Response: { "data": [...], "usage": { "prompt_tokens": N, "total_tokens": N } }
            #[derive(serde::Deserialize)]
            struct EmbeddingUsage {
                #[serde(default)]
                prompt_tokens: Option<i64>,
                #[serde(default)]
                total_tokens: Option<i64>,
            }
            #[derive(serde::Deserialize)]
            struct EmbeddingResp {
                #[serde(default)]
                usage: Option<EmbeddingUsage>,
            }
            let tokens = serde_json::from_slice::<EmbeddingResp>(resp_bytes)
                .ok()
                .and_then(|r| r.usage)
                .and_then(|u| u.prompt_tokens.or(u.total_tokens))
                .unwrap_or(0);
            units.add(Unit::InputToken, tokens.max(0) as u64);
        }
        MediaEndpoint::ImagesGenerations
        | MediaEndpoint::ImagesEdits
        | MediaEndpoint::ImagesVariations => {
            let images = extract_media_output_units(resp_bytes, endpoint);
            units.add(Unit::ImageOutput, images.max(0) as u64);
        }
        MediaEndpoint::AudioTranscriptions | MediaEndpoint::AudioTranslations => {
            // Two shapes, in order of authority. A transcription response may
            // carry an explicit `usage` block naming what it was billed in —
            // seconds of source audio, or tokens for the token-priced models —
            // and that is the provider stating its own basis. Failing that, the
            // verbose response format reports a top-level `duration`. A plain
            // `json` response carries neither, and inventing one second per
            // request would bill a one-hour recording as a one-second one.
            //
            // A `usage` this build cannot interpret must fall through to the
            // `duration`, never suppress it — see `TranscriptionResp::usage`.
            #[derive(serde::Deserialize)]
            struct TokenDetails {
                #[serde(default)]
                audio_tokens: Option<i64>,
            }
            #[derive(serde::Deserialize)]
            #[serde(tag = "type")]
            enum TranscriptionUsage {
                #[serde(rename = "duration")]
                Duration {
                    #[serde(default)]
                    seconds: Option<f64>,
                },
                #[serde(rename = "tokens")]
                Tokens {
                    #[serde(default)]
                    input_tokens: Option<i64>,
                    #[serde(default)]
                    input_token_details: Option<TokenDetails>,
                    #[serde(default)]
                    output_tokens: Option<i64>,
                },
                /// A basis named by a `type` this build does not know.
                #[serde(other)]
                Unrecognised,
            }
            #[derive(serde::Deserialize)]
            struct TranscriptionResp {
                #[serde(default)]
                duration: Option<f64>,
                /// Held as raw JSON and interpreted separately, NOT typed as
                /// `Option<TranscriptionUsage>` directly. A `usage` this build
                /// cannot name — an unknown `type`, no `type` at all (the
                /// chat-shaped `{prompt_tokens,…}` some OpenAI-compatible
                /// upstreams attach), or not an object — would otherwise fail the
                /// whole response parse and take the top-level `duration` sitting
                /// beside it down with it, silently billing nothing for a
                /// response that plainly says how long the audio was.
                #[serde(default)]
                usage: Option<serde_json::Value>,
            }
            let parsed = serde_json::from_slice::<TranscriptionResp>(resp_bytes).ok();
            let usage = parsed
                .as_ref()
                .and_then(|r| r.usage.as_ref())
                .and_then(|v| serde_json::from_value::<TranscriptionUsage>(v.clone()).ok());
            match usage.as_ref() {
                Some(TranscriptionUsage::Duration { seconds }) => {
                    if let Some(s) = seconds.filter(|d| d.is_finite() && *d > 0.0) {
                        units.add(Unit::AudioSecond, s.ceil() as u64);
                    }
                }
                Some(TranscriptionUsage::Tokens {
                    input_tokens,
                    input_token_details,
                    output_tokens,
                }) => {
                    // `input_tokens` is inclusive of the audio tokens inside it,
                    // which is exactly the partition the fold subtracts — so add
                    // both counts as reported and let it do the carving.
                    units.add(Unit::InputToken, input_tokens.unwrap_or(0).max(0) as u64);
                    units.add(
                        Unit::AudioInputToken,
                        input_token_details
                            .as_ref()
                            .and_then(|d| d.audio_tokens)
                            .unwrap_or(0)
                            .max(0) as u64,
                    );
                    units.add(Unit::OutputToken, output_tokens.unwrap_or(0).max(0) as u64);
                }
                // Mistral's chat-shaped `usage` (no `type`) states the seconds
                // of audio it bills by (`prompt_audio_seconds`); its token
                // counts are not a price basis there.
                Some(TranscriptionUsage::Unrecognised) | None
                    if let Some(seconds) = parsed
                        .as_ref()
                        .and_then(|r| r.usage.as_ref())
                        .and_then(|u| u.get("prompt_audio_seconds"))
                        .and_then(serde_json::Value::as_f64)
                        .filter(|s| s.is_finite() && *s > 0.0) =>
                {
                    // A fraction is billed as the whole second, as on chat.
                    units.add(Unit::AudioSecond, seconds.ceil() as u64);
                }
                Some(TranscriptionUsage::Unrecognised) | None => {
                    if let Some(seconds) = parsed
                        .as_ref()
                        .and_then(|r| r.duration)
                        .filter(|d| d.is_finite() && *d > 0.0)
                    {
                        units.add(Unit::AudioSecond, seconds.ceil() as u64);
                    }
                }
            }
        }
        MediaEndpoint::AudioSpeech => {
            // Priced on the text that was spoken. The response is audio and
            // carries no usage at all, so the request's own `input` is the only
            // measurement there is — and it is the literal string the provider
            // charged for, not a re-derivation of something it counted.
            //
            // Read here rather than through `extract_input_text`, which
            // truncates to 500 characters for the audit rendering: billing off
            // that would silently under-charge every request longer than a
            // paragraph, and read exactly right on the short ones a test writes.
            if let Some(chars) = extract_speech_input_chars(req_bytes) {
                units.add(Unit::InputCharacter, chars);
            }
        }
        MediaEndpoint::VideosGenerations => {
            // Priced per second of generated video, and the response reports no
            // duration — the request asked for one, and that is what the job
            // renders and the provider invoices.
            if let Some(seconds) = extract_requested_video_seconds(req_bytes) {
                units.add(Unit::VideoSecond, seconds);
            }
        }
        MediaEndpoint::Decisions => return super::decide::units(resp_bytes),
    }
    units
}

/// Characters of text a speech request asked to be spoken.
///
/// Counted in Unicode scalar values, never bytes: a French or Japanese prompt
/// runs two to three bytes per character, and billing its UTF-8 length would
/// over-charge it by that factor against a rate quoted per character. A body
/// with no `input` string leaves the call unmeasured — `/v1/audio/speech` is
/// JSON-only, so there is no multipart shape to miss.
fn extract_speech_input_chars(req_bytes: &[u8]) -> Option<u64> {
    #[derive(serde::Deserialize)]
    struct SpeechReq {
        #[serde(default)]
        input: Option<String>,
    }
    let text = serde_json::from_slice::<SpeechReq>(req_bytes).ok()?.input?;
    let chars = text.chars().count() as u64;
    (chars > 0).then_some(chars)
}

/// The video duration a generation request asked for, in whole seconds.
///
/// Spelled differently by each vendor and typed differently by the same one:
/// OpenAI's `seconds` is a string enum, Google's `durationSeconds` a number.
/// Read every spelling we forward to, in one place, and accept either JSON type
/// — a request that names none leaves the call unmeasured rather than billed
/// for a duration nobody asked for.
fn extract_requested_video_seconds(req_bytes: &[u8]) -> Option<u64> {
    const KEYS: [&str; 4] = ["seconds", "duration", "duration_seconds", "durationSeconds"];
    // A day of generated video, against a state of the art measured in seconds.
    // Unlike every other measurement here, this one is a number the CLIENT chose
    // and no body size bounds it, so `{"seconds": 1e18}` on an upstream that
    // accepts the request and ignores the field would bill a fantasy — enough to
    // exhaust a workspace budget, and now the organisation's with it. Beyond this
    // the honest answer is that we cannot measure the call, which records nothing
    // and badges the row; a fabricated charge that moves a real budget is worse
    // than an admitted gap.
    const MAX_PLAUSIBLE_SECONDS: f64 = 86_400.0;
    let body: serde_json::Value = serde_json::from_slice(req_bytes).ok()?;
    let obj = body.as_object()?;
    for key in KEYS {
        let raw = match obj.get(key) {
            Some(v) => v,
            None => continue,
        };
        let seconds = match raw {
            serde_json::Value::Number(n) => n.as_f64(),
            serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        };
        if let Some(s) = seconds.filter(|s| s.is_finite() && *s > 0.0 && *s <= MAX_PLAUSIBLE_SECONDS)
        {
            return Some(s.ceil() as u64);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Canonical capture — build a `DomainMediaCall` from raw request/response bytes.
// Mirrors the render-side arrangement so round-trips through the `media_call`
// JSONB column preserve endpoint-appropriate block kinds.
// ---------------------------------------------------------------------------

use crate::api::domain_request::{
    DomainContentBlock, DomainMediaCall, DomainMediaEndpoint, DomainMediaJob, DomainMediaParams,
};

/// Raw blob metadata the capture path has already computed (hash + MIME + size).
/// Kept separate from body bytes because the hashes are sized against
/// `media_blob_max_size_mb` at the same call site that hashes them.
///
/// `stored = false` signals the payload exceeded the tenant's size cap and
/// was intentionally dropped from the blob pipeline — the canonical
/// `media_call` still carries the metadata via a `Stripped` block so the UI
/// can surface "oversized — not stored" without dropping the entry entirely.
pub struct CapturedBlob {
    pub content_hash: String,
    pub media_type: String,
    pub size_bytes: u64,
    pub stored: bool,
}

/// Inputs to [`build_media_call`] — single argument bundle so the constructor
/// stays under clippy's `too_many_arguments` limit and new fields can be added
/// without churning every call site.
pub struct MediaCaptureCtx<'a> {
    pub endpoint: MediaEndpoint,
    pub model: &'a str,
    pub request_bytes: &'a [u8],
    pub request_content_type: &'a str,
    pub response_bytes: &'a [u8],
    pub upstream_success: bool,
    pub request_blob: Option<CapturedBlob>,
    /// All response blobs in upstream order. For image endpoints with `n>1`,
    /// every returned image becomes a `BlobRef` block in `output` so nothing is
    /// silently dropped. For single-blob endpoints (TTS, single-image) the Vec
    /// holds one entry; for endpoints without a binary response it is empty.
    pub response_blobs: Vec<CapturedBlob>,
    /// Upper bound on the persisted size of any one media artifact, in bytes.
    /// Derived from the tenant's `media_blob_max_size_mb` setting — unified
    /// cap for both binary blobs (audio/image bytes) and structured JSON output
    /// (`verbose_json` from Whisper). Oversized payloads are dropped with a
    /// warning rather than inflating `audit_log.media_call` JSONB.
    pub max_artifact_bytes: usize,
    /// Whether the tenant keeps content. Off, a decision request's text,
    /// questions and answers are left out.
    pub keep_content: bool,
}

/// Build the canonical [`DomainMediaCall`] for a completed media request.
///
/// Assembles the per-endpoint `input` / `output` block arrangement the render
/// side reads. Multipart text fields (`language`, `temperature`, `size`, `n`,
/// ...) are captured into [`DomainMediaParams`] so transcription / image-edit
/// params survive capture.
pub fn build_media_call(ctx: MediaCaptureCtx<'_>) -> DomainMediaCall {
    let MediaCaptureCtx {
        endpoint,
        model,
        request_bytes,
        request_content_type,
        response_bytes,
        upstream_success,
        request_blob,
        response_blobs,
        max_artifact_bytes,
        keep_content,
    } = ctx;
    let domain_endpoint: DomainMediaEndpoint = endpoint.into();
    let mut params = extract_domain_params(endpoint, request_bytes, request_content_type);

    let mut input: Vec<DomainContentBlock> = Vec::new();
    let mut output: Vec<DomainContentBlock> = Vec::new();
    let mut output_structured: Option<serde_json::Value> = None;
    let mut job: Option<DomainMediaJob> = None;

    let text_block = |text: String| DomainContentBlock::Text {
        text,
        cache_control: None,
        citations: Vec::new(),
    };
    // When the blob is `stored=true`, emit a BlobRef that resolves to the
    // stored bytes. When dropped for size, emit a `Stripped` placeholder so
    // the UI can show the endpoint + size without a broken download link.
    let blob_block = |b: CapturedBlob, blob_type: BlobType| -> DomainContentBlock {
        if b.stored {
            DomainContentBlock::BlobRef {
                content_hash: b.content_hash,
                media_type: b.media_type,
                size_bytes: Some(b.size_bytes),
                blob_type: Some(blob_type),
                cache_control: None,
            }
        } else {
            DomainContentBlock::Stripped {
                media_type: Some(b.media_type),
                size_bytes: Some(b.size_bytes),
                reason: Some("oversized".to_string()),
            }
        }
    };

    match endpoint {
        MediaEndpoint::Embeddings => {
            if let Some(prompt) = extract_input_text(request_bytes, endpoint, request_content_type) {
                input.push(text_block(prompt));
            }
            // Embeddings output has no renderable content (a vector of floats).
            // The count lives on `output_units` — the UI shows it as "N embedding
            // vector(s)". Pushing a redundant Text block here made the number
            // render twice (once white, once green) in session replay.
        }
        MediaEndpoint::AudioSpeech => {
            if let Some(prompt) = extract_input_text(request_bytes, endpoint, request_content_type) {
                input.push(text_block(prompt));
            }
            for b in response_blobs {
                output.push(blob_block(b, BlobType::ResponseBody));
            }
        }
        MediaEndpoint::AudioTranscriptions | MediaEndpoint::AudioTranslations => {
            if let Some(b) = request_blob {
                input.push(blob_block(b, BlobType::RequestUpload));
            }
            if upstream_success
                && let Some(text) = extract_transcription_text(response_bytes)
            {
                output.push(text_block(truncate_text(&text, 1000)));
            }
            // Whisper's verbose_json variant carries language/duration/segments —
            // surface it as `output_structured` so render / transforms can consume
            // the full payload without re-parsing.
            if upstream_success
                && let Some(v) = parse_verbose_json(response_bytes, max_artifact_bytes)
            {
                output_structured = Some(v);
            }
        }
        MediaEndpoint::ImagesGenerations => {
            if let Some(prompt) = extract_input_text(request_bytes, endpoint, request_content_type) {
                input.push(text_block(prompt));
            }
            for b in response_blobs {
                output.push(blob_block(b, BlobType::ResponseBody));
            }
        }
        MediaEndpoint::ImagesEdits | MediaEndpoint::ImagesVariations => {
            if let Some(b) = request_blob {
                input.push(blob_block(b, BlobType::RequestUpload));
            }
            if let Some(prompt) = extract_input_text(request_bytes, endpoint, request_content_type) {
                input.push(text_block(prompt));
            }
            for b in response_blobs {
                output.push(blob_block(b, BlobType::ResponseBody));
            }
        }
        MediaEndpoint::VideosGenerations => {
            if let Some(prompt) = extract_input_text(request_bytes, endpoint, request_content_type) {
                input.push(text_block(prompt));
            }
            if upstream_success
                && let Some(j) = parse_video_job(response_bytes)
            {
                job = Some(j);
            }
            for b in response_blobs {
                output.push(blob_block(b, BlobType::ResponseBody));
            }
        }
        MediaEndpoint::Decisions if keep_content => {
            let kept = super::decide::capture(request_bytes, upstream_success.then_some(response_bytes));
            input.extend(kept.text.map(text_block));
            output.extend(kept.lines.map(text_block));
            output_structured = kept.answers;
            params.extra.extend(kept.params);
        }
        MediaEndpoint::Decisions => {}
    }

    let output_units = if upstream_success {
        let units = extract_media_output_units(response_bytes, endpoint);
        if units > 0 { Some(units as u32) } else { None }
    } else {
        None
    };

    DomainMediaCall {
        endpoint: domain_endpoint,
        model: model.to_string(),
        input,
        output,
        output_structured,
        job,
        params,
        output_units,
    }
}

/// Projection of raw request body onto `DomainMediaParams`. Covers JSON bodies
/// (speech/embeddings/image-gen) and multipart form fields (transcription,
/// image edits) — the multipart branch is what the prior ad-hoc path dropped.
fn extract_domain_params(
    endpoint: MediaEndpoint,
    body: &[u8],
    content_type: &str,
) -> DomainMediaParams {
    let mut p = DomainMediaParams::default();
    // Its members are read, bounded, by `decide::capture`.
    if endpoint == MediaEndpoint::Decisions {
        return p;
    }
    if content_type.starts_with("multipart/form-data") {
        let get = |name: &str| extract_text_field_from_multipart(body, content_type, name);
        p.language = get("language");
        p.temperature = get("temperature").and_then(|s| s.parse::<f64>().ok());
        p.size = get("size");
        p.n = get("n").and_then(|s| s.parse::<u32>().ok());
        p.format = get("response_format").or_else(|| get("format"));
        return p;
    }

    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return p;
    };
    let Some(obj) = v.as_object() else {
        return p;
    };
    let get_str = |k: &str| obj.get(k).and_then(|v| v.as_str()).map(String::from);
    let get_u = |k: &str| obj.get(k).and_then(|v| v.as_u64()).map(|u| u as u32);
    let get_f = |k: &str| obj.get(k).and_then(|v| v.as_f64());

    p.voice = get_str("voice");
    p.format = obj
        .get("response_format")
        .or_else(|| obj.get("format"))
        .and_then(|v| v.as_str())
        .map(String::from);
    p.size = get_str("size");
    p.n = get_u("n");
    p.language = get_str("language");
    p.temperature = get_f("temperature");

    // Keep other known-optional keys in `extra` so analytics / transforms can
    // inspect them without losing fidelity. Claim list matches the typed fields
    // plus any endpoint-irrelevant keys we intentionally skip (`input`, `prompt`
    // are carried as input blocks, not params).
    let claimed: &[&str] = &[
        "voice",
        "response_format",
        "format",
        "size",
        "n",
        "language",
        "temperature",
        "model",
        "input",
        "prompt",
    ];
    let param_keys: &[&str] = match endpoint {
        MediaEndpoint::Embeddings => &["encoding_format", "dimensions"],
        MediaEndpoint::AudioSpeech => &["speed"],
        MediaEndpoint::ImagesGenerations => &["quality", "style"],
        MediaEndpoint::ImagesEdits | MediaEndpoint::ImagesVariations => &[],
        MediaEndpoint::VideosGenerations => &["seconds", "duration"],
        MediaEndpoint::AudioTranscriptions | MediaEndpoint::AudioTranslations | MediaEndpoint::Decisions => &[],
    };
    for k in param_keys {
        if let Some(v) = obj.get(*k)
            && !v.is_null()
        {
            p.extra.insert((*k).to_string(), v.clone());
        }
    }
    // Preserve any other unmodeled keys (future-proof).
    for (k, v) in obj {
        if !claimed.contains(&k.as_str())
            && !param_keys.contains(&k.as_str())
            && !v.is_null()
        {
            p.extra.insert(k.clone(), v.clone());
        }
    }
    p
}

/// The `data:` payloads of a server-sent-event body, or `None` when the body
/// is not one (it does not open with an SSE field).
fn sse_payloads(body: &[u8]) -> Option<Vec<serde_json::Value>> {
    use tokio_util::codec::Decoder;
    let start = std::str::from_utf8(body).ok()?.trim_start();
    if !(start.starts_with("event:") || start.starts_with("data:") || start.starts_with(':')) {
        return None;
    }
    // The one SSE decoder the proxy reads streams with: a `data:` field
    // spread over several lines is one event's data.
    let mut decoder = crate::api::sse::SseDecoder::new();
    let mut buf = bytes::BytesMut::from(body);
    let mut events = Vec::new();
    while let Ok(Some(event)) = decoder.decode_eof(&mut buf) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&event.data) {
            events.push(v);
        }
    }
    Some(events)
}

/// What a media answer states, as the JSON body the non-streamed answer would
/// be. A streamed transcription (`stream: true` — OpenAI's
/// `transcript.text.done`, Mistral's `transcription.done`) states its result
/// and `usage` in its final event; read as JSON, the whole SSE body parses as
/// nothing and the request would bill — and audit — nothing.
fn media_result(endpoint: MediaEndpoint, resp: &bytes::Bytes) -> bytes::Bytes {
    if !matches!(endpoint, MediaEndpoint::AudioTranscriptions | MediaEndpoint::AudioTranslations) {
        return resp.clone();
    }
    let Some(events) = sse_payloads(resp) else { return resp.clone() };
    events
        .iter()
        .rev()
        .find(|e| e.get("usage").is_some())
        .or_else(|| events.iter().rev().find(|e| e.get("text").is_some()))
        .and_then(|e| serde_json::to_vec(e).ok())
        .map(bytes::Bytes::from)
        .unwrap_or_else(|| resp.clone())
}

/// The audio a speech answer carries, decoded: the body itself (OpenAI), or
/// the base64 `audio_data` of Mistral's JSON answer — or of each of its
/// streamed `speech.audio.delta` events, in order. Stored as anything else, the
/// blob would be the JSON or SSE text, which no player plays.
fn speech_audio(resp: &bytes::Bytes) -> bytes::Bytes {
    use base64::Engine;
    // Mistral's `audio_data`; OpenAI's streamed `speech.audio.delta` says `audio`.
    let decode = |v: &serde_json::Value| {
        v.get("audio_data")
            .or_else(|| v.get("audio"))
            .and_then(serde_json::Value::as_str)
            .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
    };
    if let Some(events) = sse_payloads(resp) {
        let audio: Vec<u8> = events.iter().filter_map(decode).flatten().collect();
        if !audio.is_empty() {
            return bytes::Bytes::from(audio);
        }
    } else if resp.first() == Some(&b'{')
        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(resp)
        && let Some(audio) = decode(&v)
    {
        return bytes::Bytes::from(audio);
    }
    resp.clone()
}

fn extract_transcription_text(resp_bytes: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct TranscriptionResponse {
        #[serde(default)]
        text: Option<String>,
    }
    serde_json::from_slice::<TranscriptionResponse>(resp_bytes)
        .ok()
        .and_then(|r| r.text)
}

/// Build a placeholder value for structured output that was dropped for size.
/// Preserves the size + reason so the UI can surface the omission instead of
/// leaving the field blank.
pub(super) fn truncated_structured_placeholder(bytes: usize, cap: usize) -> serde_json::Value {
    serde_json::json!({
        "truncated": true,
        "reason": "oversized",
        "bytes": bytes,
        "cap_bytes": cap,
    })
}

/// Return the transcription response as structured output iff it genuinely
/// carries Whisper `verbose_json`-shaped metadata (`segments` or `words`).
/// When the payload exceeds the caller-supplied `max_bytes` cap
/// (tenant-configured via `media_blob_max_size_mb`) a
/// [`truncated_structured_placeholder`] is returned so `media_call.output_structured`
/// still carries the metadata without inflating the audit row. Plain `{text}`
/// and non-verbose `{text, duration, language}` shapes return `None` — their
/// scalar fields are already carried elsewhere (params / output text block)
/// and don't need to be persisted verbatim.
fn parse_verbose_json(resp_bytes: &[u8], max_bytes: usize) -> Option<serde_json::Value> {
    if resp_bytes.len() > max_bytes {
        tracing::warn!(
            bytes = resp_bytes.len(),
            cap = max_bytes,
            "oversized verbose_json; keeping metadata-only placeholder on media_call.output_structured"
        );
        return Some(truncated_structured_placeholder(resp_bytes.len(), max_bytes));
    }
    let v: serde_json::Value = serde_json::from_slice(resp_bytes).ok()?;
    let obj = v.as_object()?;
    // Require one of the array-valued structural fields — `duration` /
    // `language` alone appear on non-verbose responses and aren't worth
    // storing as structured output.
    let has_structured_arrays = obj
        .get("segments")
        .or_else(|| obj.get("words"))
        .is_some_and(|f| f.is_array());
    if !has_structured_arrays {
        return None;
    }
    // Double-check the serialized form fits the cap (JSON parsing can compact
    // whitespace; also a defensive belt in case of re-serialization).
    let serialized_len = serde_json::to_vec(&v).ok()?.len();
    if serialized_len > max_bytes {
        tracing::warn!(
            bytes = serialized_len,
            cap = max_bytes,
            "oversized verbose_json; keeping metadata-only placeholder on media_call.output_structured"
        );
        return Some(truncated_structured_placeholder(serialized_len, max_bytes));
    }
    Some(v)
}

/// Best-effort parse of a Sora-style video generation response into a
/// [`DomainMediaJob`]. Absent fields fall back to conservative defaults so the
/// canonical shape is never silently lost.
fn parse_video_job(resp_bytes: &[u8]) -> Option<DomainMediaJob> {
    let v: serde_json::Value = serde_json::from_slice(resp_bytes).ok()?;
    let obj = v.as_object()?;
    let job_id = obj.get("id").and_then(|v| v.as_str())?.to_string();
    let status = obj
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("queued")
        .to_string();
    let progress = obj
        .get("progress")
        .and_then(|v| v.as_f64())
        .map(|f| f as f32);
    let eta = obj
        .get("eta")
        .and_then(|v| v.as_str())
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&chrono::Utc));
    Some(DomainMediaJob {
        job_id,
        status,
        progress,
        eta,
    })
}

// ---------------------------------------------------------------------------
// Error audit context (mirrors proxy/mod.rs pattern)
// ---------------------------------------------------------------------------

/// Context available at the point of failure, used to enrich error audit records.
struct MediaErrorAuditCtx<'a> {
    request_id: uuid::Uuid,
    user_id: crate::ids::UserId,
    tenant_id: TenantId,
    /// The key's workspace once authenticated; nil before.
    workspace_id: crate::ids::WorkspaceId,
    credential: Option<crate::ids::CredentialId>,
    provenance: crate::auth::provenance::Provenance,
    /// The tenant's accounting currency once authenticated: what any cost on the
    /// row is in, and the one currency its group of rows should hold.
    currency: crate::pricing::Currency,
    model_requested: &'a str,
    model_used: Option<&'a str>,
    provider: Option<&'a str>,
    /// Who sent it, once authenticated.
    sent_by: Option<&'a attribution::Attribution>,
    endpoint: Option<MediaEndpoint>,
    /// The upstream the request was last sent to.
    attempted: super::AttemptedUpstream,
    /// The replicas and targets the request moved on from, and the one under way.
    attempts: super::AttemptLog,
    /// Set for a call the gateway makes itself ([`ask_in_process`]).
    called: Option<&'a super::decide::Called>,
}

/// Send a request's row. A client's request waits for the audit trail to have
/// room, as `AUDIT_FAIL_MODE` says; what the gateway asks itself does not.
async fn send_row(state: &AppState, record: AuditRecord, called: Option<&super::decide::Called>) {
    let request_id = record.request_id.to_string();
    let Some(called) = called else { return send_audit(&state.audit_tx, record, &request_id).await };
    called.wrote(&record);
    let audit_tx = state.audit_tx.clone();
    state.audit_task_tracker.spawn(async move { send_audit(&audit_tx, record, &request_id).await });
}

/// Send an error audit record with media-specific fields populated.
async fn send_media_error_audit(state: &AppState, ctx: &MediaErrorAuditCtx<'_>, error: &AppError) {
    let mut record = AuditRecord::error_record(
        ctx.request_id,
        ctx.user_id,
        ctx.tenant_id,
        ctx.workspace_id,
        ctx.credential,
        ctx.currency,
        error,
    );
    ctx.describe(&mut record);
    send_row(state, record, ctx.called).await;
}

impl MediaErrorAuditCtx<'_> {
    /// Put what is known of the request on its row.
    fn describe(&self, record: &mut AuditRecord) {
        let ctx = self;
        record.provenance = ctx.provenance.record().or(record.provenance);
        record.model_requested = ctx.model_requested.to_string();
        if let Some(m) = ctx.model_used {
            record.model_used = m.to_string();
        }
        if let Some(p) = ctx.provider {
            record.provider = p.to_string();
        }
        // After the primary's model and provider: the upstream last attempted
        // names its own, so the row never pairs one target's server with
        // another's model.
        ctx.attempted.stamp(record);
        record.moved_on_from = ctx.attempts.moved_on_from().to_vec();
        if let Some(sent_by) = ctx.sent_by {
            sent_by.stamp(record);
            // A media call is a turn of the session its client names.
            record.conversation_id = record.session_id;
        }
        if let Some(ep) = ctx.endpoint {
            // Even on pre-request errors we tag the canonical endpoint so analytics
            // can classify the failure; input/output are empty because the body was
            // never successfully forwarded.
            record.media_call = Some(crate::api::domain_request::DomainMediaCall {
                endpoint: ep.into(),
                model: ctx.model_requested.to_string(),
                input: Vec::new(),
                output: Vec::new(),
                output_structured: None,
                job: None,
                params: Default::default(),
                output_units: None,
            });
        }
    }
}

/// Count a media request against every limit that covers it: its cost against
/// the budgets, its tokens against the tokens per minute. Nothing moves nothing.
///
/// A call the gateway makes itself (`called`) is counted by no rate: the request
/// it serves was, and a limit reached by it would leave a text unread.
fn accrue_media(ctx: &TenantRequestCtx, state: &AppState, cost: f64, tokens: u32, called: Option<&super::decide::Called>) {
    crate::middleware::rate_limit::update_budget_usage(
        ctx.user.tenant(),
        ctx.user.tenant_budget.is_some(),
        ctx.user.workspace(),
        ctx.user.user(),
        ctx.user.user_rate_override.is_some(),
        ctx.user.budgeted_key(),
        cost,
        &state.usage,
    );
    if called.is_none() && crate::middleware::rate_limit::tpm_capped(&ctx.user) {
        crate::middleware::rate_limit::update_token_usage(
            ctx.user.tenant(),
            ctx.user.workspace(),
            ctx.user.user(),
            ctx.user.user_rate_override.is_some(),
            tokens,
            &state.usage,
        );
    }
}

/// What a media request whose client left while a provider worked on it is
/// charged: what the request itself states is measured (a speech request's
/// characters, the length a video asked for); the rest, which only an answer
/// states, is estimated ([`media_charge`]).
fn abandoned_charge(
    rates: &crate::pricing::Rates,
    endpoint: MediaEndpoint,
    body: &[u8],
    content_type: &str,
    pricing: &crate::pricing::PricingSettings,
) -> MediaCharge {
    let measured = match endpoint {
        MediaEndpoint::AudioSpeech | MediaEndpoint::VideosGenerations => extract_billable_units(b"", body, endpoint),
        _ => crate::pricing::Units::new(),
    };
    media_charge(rates, endpoint, measured, body, content_type, pricing)
}

/// The status of the row of a call the gateway made itself ([`ask_in_process`])
/// and gave up on.
fn out_of_time() -> AuditRecord {
    AuditRecord {
        status_code: Some(504),
        error_category: Some(ErrorCategory::Timeout),
        error_detail: Some("the model did not answer within the time the gateway gave it".to_string()),
        ..Default::default()
    }
}

/// The status of a row a guard writes for a handler that was dropped: the
/// client's leaving (499), or — dropped by a panic unwinding it — the
/// gateway's internal error (500).
fn abandoned_status(panicked: bool) -> AuditRecord {
    if panicked {
        tracing::error!("the handler of a forwarded request panicked");
        AuditRecord {
            status_code: Some(500),
            error_category: Some(ErrorCategory::Internal),
            error_detail: Some("the gateway failed while the request was with the provider".to_string()),
            ..Default::default()
        }
    } else {
        tracing::warn!("client disconnected before the answer was read");
        AuditRecord {
            status_code: Some(499),
            error_category: Some(ErrorCategory::ClientDisconnect),
            ..Default::default()
        }
    }
}

/// A media request's row from its first forward on: while an attempt is sent
/// (`in_flight`), a handler dropped because its client left writes the row
/// here — `client_disconnect` (499), naming that attempt. It is charged only
/// while a provider works on it (`working`, set by the forward as its bytes go
/// out, cleared during a retry's backoff, a refusal's read and an answer that
/// is not a success): first what the request itself measures (a speech
/// request's characters), else its estimate ([`media_charge`]). A handler
/// dropped by a panic writes the gateway's internal error (500) instead, with
/// no charge. Every other end writes its own row and clears `in_flight` first,
/// so a request has one row.
struct MediaRow<'a> {
    ctx: MediaErrorAuditCtx<'a>,
    state: &'a Arc<AppState>,
    user: &'a TenantRequestCtx,
    /// The request as sent (shared bytes, not a copy).
    body: bytes::Bytes,
    content_type: &'a str,
    endpoint: MediaEndpoint,
    /// The attempt sent.
    in_flight: Option<&'a super::routing::UpstreamTarget>,
    /// Whether a provider is working on it ([`super::client::InFlight`]).
    working: super::client::InFlight,
}

impl Drop for MediaRow<'_> {
    fn drop(&mut self) {
        let Some(target) = self.in_flight.take() else { return };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::error!(request_id = %self.ctx.request_id, "a media request's client left outside the runtime; its row is lost");
            return;
        };
        let panicked = std::thread::panicking();
        let mut record = AuditRecord {
            request_id: self.ctx.request_id,
            timestamp: chrono::Utc::now(),
            user_id: self.ctx.user_id.uuid(),
            tenant_id: self.ctx.tenant_id.uuid(),
            workspace_id: self.ctx.workspace_id.uuid(),
            key_id: self.ctx.credential.map(crate::ids::CredentialId::uuid),
            cost_currency: self.ctx.currency,
            finish_reason: "error".to_string(),
            ..if self.ctx.called.is_some() && !panicked { out_of_time() } else { abandoned_status(panicked) }
        };
        self.ctx.attempted = super::AttemptedUpstream::sent_to(target);
        self.ctx.describe(&mut record);
        record.upstream_model_id = target.upstream_model_id.as_deref().and_then(|s| uuid::Uuid::parse_str(s).ok());
        if !panicked && self.working.get() {
            let charge =
                abandoned_charge(&target.pricing, self.endpoint, &self.body, self.content_type, &self.user.config.pricing);
            charge.stamp(&mut record);
            accrue_media(self.user, self.state, record.cost, charge.tokens, self.ctx.called);
        }
        if let Some(called) = self.ctx.called {
            called.wrote(&record);
        }
        let state = self.state.clone();
        let request_id = self.ctx.request_id.to_string();
        self.state.audit_task_tracker.spawn_on(async move { send_audit(&state.audit_tx, record, &request_id).await }, &runtime);
    }
}

// ---------------------------------------------------------------------------
// Public handlers
// ---------------------------------------------------------------------------

/// Media proxy handler — standard auth via `Authorization: Bearer` or `x-api-key`.
pub async fn media_handler(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Result<Response, AppError> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    let request_id = crate::ids::mint_request_id();
    let decides = MediaEndpoint::from_path(&path) == Some(MediaEndpoint::Decisions);
    let answer = media_handler_inner(state, parts.headers, path, body, None, None, request_id, None).await;
    if decides { Ok(super::decide::to_client(answer, request_id)) } else { answer }
}

/// BYOK forward-auth media handler.
///
/// Extracts the virtual key from the URL path (`/fwd/{key}/v1/...`) for proxy auth,
/// and preserves the client's `Authorization`/`x-api-key` header for upstream forwarding.
pub async fn fwd_media_handler(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(key): axum::extract::Path<String>,
    req: Request<Body>,
) -> Result<Response, AppError> {
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let path = parts.uri.path().to_string();

    // Extract the client's credential (header, or Gemini's `?key=` query param).
    let fwd_auth = super::extract_forward_auth_context(&headers, parts.uri.query())?;

    // Authenticate using the path key.
    // The registry guard is released here, never held across an error audit.
    let authenticated = super::authenticate_path_key(&state, &key);

    let request_id = crate::ids::mint_request_id();
    let decides = MediaEndpoint::from_path(&path) == Some(MediaEndpoint::Decisions);
    let answer = media_handler_inner(state, headers, path, body, Some(fwd_auth), Some(authenticated), request_id, None).await;
    if decides { Ok(super::decide::to_client(answer, request_id)) } else { answer }
}

// ---------------------------------------------------------------------------
// Inner implementation
// ---------------------------------------------------------------------------

/// A request the gateway makes itself as `ctx`: the one a client would send to
/// `endpoint`, through the same checks, routing, bill and row. The answer's
/// body, or why there is none.
pub(super) async fn ask_in_process(
    state: Arc<AppState>,
    ctx: TenantRequestCtx,
    endpoint: MediaEndpoint,
    body: bytes::Bytes,
    called: &super::decide::Called,
) -> Result<bytes::Bytes, AppError> {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("content-type", axum::http::HeaderValue::from_static("application/json"));
    headers.insert("x-app-id", axum::http::HeaderValue::from_static(crate::auth::AGENT_APP_ID));
    let path = endpoint.upstream_path().to_string();
    let answer =
        media_handler_inner(state, headers, path, Body::from(body), None, Some(Ok(ctx)), called.request_id, Some(called)).await?;
    axum::body::to_bytes(answer.into_body(), MAX_MEDIA_RESPONSE_SIZE)
        .await
        .map_err(|e| AppError::Internal(format!("failed to read an answer held in memory: {e}")))
}

/// A request to `endpoint` as a client of `ctx` sends it: what [`ask_in_process`]
/// makes, without being the gateway's own.
#[cfg(test)]
pub(super) async fn ask_as_a_client(
    state: Arc<AppState>,
    ctx: TenantRequestCtx,
    endpoint: MediaEndpoint,
    body: serde_json::Value,
) -> Result<Response, AppError> {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("content-type", axum::http::HeaderValue::from_static("application/json"));
    let path = endpoint.upstream_path().to_string();
    media_handler_inner(state, headers, path, Body::from(body.to_string()), None, Some(Ok(ctx)), uuid::Uuid::now_v7(), None).await
}

/// Shared media handler implementation: auth -> rate limit -> route -> forward -> audit.
/// Its row, if it writes one, is `request_id`'s.
#[expect(clippy::too_many_arguments)]
async fn media_handler_inner(
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
    path: String,
    body: Body,
    fwd_auth: Option<ForwardAuthContext>,
    pre_authenticated: Option<Result<TenantRequestCtx, AppError>>,
    request_id: uuid::Uuid,
    called: Option<&super::decide::Called>,
) -> Result<Response, AppError> {
    let request_started_at = std::time::Instant::now();
    state.proxy_stats.count_model_request();

    // Identify endpoint from path.
    let endpoint = MediaEndpoint::from_path(&path).ok_or_else(|| {
        AppError::BadRequest(format!("unknown media endpoint: {path}"))
    })?;

    // Log path with key redacted for /fwd/ routes (the one redactor).
    let log_path = super::vendor_channel::redact_fwd_path(&path);
    tracing::info!(
        request_id = %request_id,
        path = %log_path,
        endpoint = ?endpoint,
        "media_handler invoked"
    );

    // Error audit context — enriched incrementally.
    let mut err_ctx = MediaErrorAuditCtx {
        request_id,
        user_id: crate::ids::UserId::new(uuid::Uuid::nil()),
        tenant_id: TenantId::SYSTEM, // default for pre-auth errors
        workspace_id: crate::ids::WorkspaceId::new(uuid::Uuid::nil()),
        credential: None,
        provenance: Default::default(),
        currency: crate::pricing::Currency::USD,
        model_requested: "",
        model_used: None,
        provider: None,
        sent_by: None,
        endpoint: Some(endpoint),
        attempted: super::AttemptedUpstream::default(),
        attempts: super::AttemptLog::default(),
        called,
    };

    // --- Auth --- the key and its tenant's configuration, from one registry load.
    let ctx = if let Some(authenticated) = pre_authenticated {
        match authenticated {
            Ok(ctx) => ctx,
            Err(e) => {
                send_media_error_audit(&state, &err_ctx, &e).await;
                state.proxy_stats.inc_errors();
                return Err(e);
            }
        }
    } else {
        let bearer = match auth::extract_api_token(&headers) {
            Ok(b) => b,
            Err(e) => {
                send_media_error_audit(&state, &err_ctx, &e).await;
                state.proxy_stats.inc_errors();
                return Err(e);
            }
        };
        let authenticated = state.authenticate_request(&headers, &bearer, super::app_door::Mount::Proxy).await;
        match authenticated {
            Ok(c) => c,
            Err(e) => {
                send_media_error_audit(&state, &err_ctx, &e).await;
                state.proxy_stats.inc_errors();
                return Err(e);
            }
        }
    };

    // Enrich error context with user info.
    err_ctx.user_id = ctx.user.user();
    err_ctx.tenant_id = ctx.user.tenant();
    err_ctx.workspace_id = ctx.user.workspace();
    err_ctx.credential = ctx.user.credential();
    err_ctx.provenance = ctx.user.provenance;
    err_ctx.currency = ctx.config.pricing.accounting_currency;
    let attr = attribution::extract_attribution(&headers, ctx.user.user_id, &ctx.config.app_patterns, ctx.user.inline_ai);
    err_ctx.sent_by = Some(&attr);

    // --- Rate limits (requests, then tokens per minute) — no-op unless a cap is configured ---
    // The tokens of a call the gateway makes itself are counted by no limit
    // (`accrue_media`), and refuse none.
    let within = {
        use crate::middleware::rate_limit::{RateSurface, admit_llm, check_rate_limit};
        match called {
            Some(_) => check_rate_limit(&ctx.user, &state.usage, RateSurface::Llm),
            None => admit_llm(&ctx.user, &state.usage, false).map(|_| ()),
        }
    };
    if let Err(e) = within {
        send_media_error_audit(&state, &err_ctx, &e).await;
        state.proxy_stats.inc_errors();
        return Err(e);
    }

    // --- Budget check (daily + monthly) ---
    if let Err(e) = crate::middleware::rate_limit::check_budget(
        &ctx.user,
        &state.usage,
        ctx.config.pricing.accounting_currency,
    ) {
        send_media_error_audit(&state, &err_ctx, &e).await;
        state.proxy_stats.inc_errors();
        return Err(e);
    }

    // --- Buffer request body ---
    // A decision request is text a model reads, held against the request memory
    // budget like any other until it is answered.
    let read = if endpoint == MediaEndpoint::Decisions {
        let limit = super::request_memory::body_limit(MAX_MEDIA_BODY_SIZE);
        super::request_memory::read_request_body_held(&headers, body, limit).await.map(|(b, hold)| (b, Some(hold)))
    } else {
        crate::error::read_request_body(body, MAX_MEDIA_BODY_SIZE).await.map(|b| (b, None))
    };
    let (body_bytes, _hold) = match read {
        Ok(b) => b,
        Err(err) => {
            send_media_error_audit(&state, &err_ctx, &err).await;
            state.proxy_stats.inc_errors();
            return Err(err);
        }
    };

    // --- Extract content type ---
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();

    // --- MIME validation: check Content-Type matches endpoint expectations ---
    let is_multipart_request = content_type.starts_with("multipart/form-data");
    if endpoint.is_multipart() && !is_multipart_request {
        let err = AppError::BadRequest(format!(
            "endpoint {} expects multipart/form-data, got {}",
            endpoint.upstream_path(),
            content_type
        ));
        send_media_error_audit(&state, &err_ctx, &err).await;
        state.proxy_stats.inc_errors();
        return Err(err);
    }
    if !endpoint.is_multipart() && is_multipart_request {
        let err = AppError::BadRequest(format!(
            "endpoint {} does not accept multipart/form-data",
            endpoint.upstream_path()
        ));
        send_media_error_audit(&state, &err_ctx, &err).await;
        state.proxy_stats.inc_errors();
        return Err(err);
    }

    // --- Extract model from body ---
    let model_from_body = extract_model(&body_bytes, &content_type);
    if model_from_body.is_none() && content_type.starts_with("multipart") {
        tracing::warn!(
            content_type = %content_type,
            body_len = body_bytes.len(),
            "media: failed to extract model from multipart body"
        );
    }
    let model_requested = model_from_body
        .clone()
        .or_else(|| endpoint.default_model().map(|s| s.to_string()))
        .unwrap_or_default();

    if model_requested.is_empty() {
        let err = AppError::BadRequest("missing 'model' field in request body".to_string());
        send_media_error_audit(&state, &err_ctx, &err).await;
        state.proxy_stats.inc_errors();
        return Err(err);
    }

    // Reject an oversized model identifier before routing or any audit write —
    // same bound as the LLM path, covering BYOK pass-through and unknown models.
    // Sits before `err_ctx.model_requested` is set so the rejection's own
    // error-audit row never stores the oversized value.
    if model_requested.len() > super::MAX_MODEL_NAME_LEN {
        let err = AppError::BadRequest(format!(
            "model name exceeds {} bytes",
            super::MAX_MODEL_NAME_LEN
        ));
        send_media_error_audit(&state, &err_ctx, &err).await;
        state.proxy_stats.inc_errors();
        return Err(err);
    }

    err_ctx.model_requested = &model_requested;

    // --- Resolve upstream target ---
    // Session-pin upstream selection (preserves the provider prompt cache across
    // a session's turns for multi-target LB-group aliases; no session id → RR).
    let resolved = super::routing::origin_host(&headers, &ctx.user).and_then(|origin_host| {
        super::routing::resolve_all_upstreams_by_model(
            &model_requested,
            endpoint.model_kind(),
            &ctx.user,
            &ctx.config.credentials,
            &state.lb_counters,
            attr.session_id.as_deref(),
            crate::api::sse::ApiVersion::from_path(&path),
            origin_host,
            &ctx.config.endpoints,
            true,
        )
    });
    let all_targets = match resolved {
        Ok(t) => super::order_by_health(&state, t),
        Err(e) => {
            let e = e.for_model(err_ctx.model_requested);
            send_media_error_audit(&state, &err_ctx, &e).await;
            state.proxy_stats.inc_errors();
            return Err(e);
        }
    };

    let upstream_target = match all_targets.first() {
        Some(t) => t.clone(),
        None => {
            let e = AppError::ModelNotFound { model: "no upstream target available for media".into(), ask: false };
            send_media_error_audit(&state, &err_ctx, &e).await;
            state.proxy_stats.inc_errors();
            return Err(e);
        }
    };

    err_ctx.model_used = Some(&upstream_target.model);
    err_ctx.provider = Some(&upstream_target.provider);

    // --- Forward to upstream with failover ---
    let upstream_path = endpoint.upstream_path();
    let mut actual_target = upstream_target.clone();
    let mut upstream_response = None;
    let mut last_err = None;
    // What the forward removed from the client's body — the same on every
    // target, so the first preparation's record stands for the row.
    let mut forward_diff = None;

    // The request's row from the first forward on, written whatever happens to
    // its caller ([`MediaRow`]).
    let mut row = MediaRow {
        ctx: err_ctx,
        state: &state,
        user: &ctx,
        body: body_bytes.clone(),
        content_type: &content_type,
        endpoint,
        in_flight: None,
        working: Default::default(),
    };

    // Routes whose replica gave an answer no other replica would change (a
    // client error): their remaining replicas are skipped, their fallbacks are
    // not. A set — the breaker reorder can interleave one route's replicas
    // with another route's.
    let mut settled_slots: Vec<usize> = Vec::new();
    // The attempt sent last: the one that answered, once the loop is over.
    let mut sent = super::provider_call::Sent::after(std::time::Duration::ZERO, endpoint.operation(), false);
    for (i, target) in all_targets.iter().enumerate() {
        if settled_slots.contains(&target.route_slot) {
            continue;
        }
        if i > 0 {
            actual_target = target.clone();
        }
        // Per target: a routed target's body names THIS target's upstream
        // model, never the client's alias (a pass-through keeps the client's
        // own); no body carries a gateway-owned field.
        // An attempt begins here: the one before it, if any, is one the
        // request moved on from.
        row.ctx.attempts.begin();
        let prepared = match super::forward_body::prepare(&body_bytes, &content_type, target.forward_model()) {
            Ok(p) => p,
            Err(e) => {
                // The body could not be prepared for this target, so the
                // request was never offered to it: the row names no upstream
                // (its failure is not a server's), and the previous target's
                // failure, if any, is one it moved on from.
                row.ctx.attempted = super::AttemptedUpstream::default();
                send_media_error_audit(&state, &row.ctx, &e).await;
                state.proxy_stats.inc_errors();
                return Err(e);
            }
        };
        if i == 0 {
            forward_diff = prepared.audit_diff();
        }
        // A target with another endpoint of its route still to try gets no
        // retries: the next attempt goes to that replica, not this URL again.
        // Anywhere later in the list, not only next: the health reorder can put
        // another route's target between two replicas of one.
        let spill_next = all_targets[i + 1..]
            .iter()
            .any(|later| later.same_route_as(target) && !settled_slots.contains(&later.route_slot));
        let max_retries = if spill_next { 0 } else if i == 0 { 2 } else { 1 };
        // BYOK credential rule: forward the client's credential ONLY when this
        // target has no stored credential (pass-through / keyless route). A
        // target WITH a stored key (e.g. an override route to an on-prem
        // upstream) uses ITS key — the client's credential never leaks to it.
        let auth_override = if target.has_stored_credential {
            None
        } else {
            fwd_auth.as_ref()
        };

        sent = super::provider_call::Sent::after(std::time::Duration::ZERO, endpoint.operation(), auth_override.is_some());
        // Sent from here: should the client leave, the row names this attempt.
        row.in_flight = Some(target);
        match state.http_client.forward_media_with_retry_tracked(
            target.endpoint(),
            prepared.bytes,
            &headers,
            upstream_path,
            &content_type,
            max_retries,
            auth_override,
            Some(&row.working),
        ).await {
            Ok(resp) => {
                super::note_forward_outcome(&state, ctx.user.tenant(), target, Ok(()));
                upstream_response = Some(resp);
                break;
            }
            Err(e) => {
                // The provider holds nothing of a failed attempt.
                row.in_flight = None;
                row.working.idle();
                // Media is never gated, so an attempt waits for nothing.
                if !super::record_failed_attempt(
                    &state,
                    ctx.user.tenant(),
                    target,
                    &e,
                    sent,
                    &mut row.ctx.attempted,
                    &mut row.ctx.attempts,
                ) {
                    settled_slots.push(target.route_slot);
                }
                if all_targets.len() > 1 {
                    tracing::warn!(
                        target = i,
                        model = %target.model,
                        provider = %target.provider,
                        error = %e,
                        "media upstream target failed, trying next"
                    );
                }
                let the_callers = endpoint == MediaEndpoint::Decisions && super::decide::is_the_callers(&e);
                last_err = Some(e);
                if the_callers {
                    break;
                }
            }
        }
    }

    let upstream_resp = match upstream_response {
        Some(r) => r,
        None => {
            let e = last_err
                .unwrap_or_else(|| {
                    AppError::Internal("no upstream targets available for media".into())
                })
                .for_model(row.ctx.model_requested);
            send_media_error_audit(&state, &row.ctx, &e).await;
            state.proxy_stats.inc_errors();
            return Err(e);
        }
    };
    // The attempts the answering one followed; the row keeps them too, for
    // a client that leaves while the answer is read.
    let moved_on_from = row.ctx.attempts.moved_on_from().to_vec();

    let latency_total_ms = request_started_at.elapsed().as_millis() as u64;
    let upstream_status = upstream_resp.status();
    // An answer that is not a success is billed nothing: a client leaving
    // while it is read is charged nothing either.
    if !upstream_status.is_success() {
        row.working.idle();
    }

    tracing::info!(
        request_id = %request_id,
        model = %actual_target.model,
        provider = %actual_target.provider,
        endpoint = ?endpoint,
        status = upstream_status.as_u16(),
        latency_ms = latency_total_ms,
        "media request completed"
    );

    // --- Read upstream response ---
    let resp_content_type = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let resp_headers = upstream_resp.headers().clone();
    let most = if endpoint == MediaEndpoint::Decisions { super::decide::MAX_ANSWER_BYTES } else { MAX_MEDIA_RESPONSE_SIZE as u64 };
    let resp_bytes = crate::http_body::read_body_capped(upstream_resp, most).await;
    let resp_bytes = match resp_bytes {
        Ok(b) => b,
        Err(e) => {
            // The upstream's answer broke off (or outgrew its cap): its
            // failure, answered as the gateway's internal error, and on the
            // row as what the client was answered. Like a model answer that
            // could not be read, nothing is charged.
            super::outcome::report(super::outcome::Reason::UpstreamError);
            state.proxy_stats.record_provider_call(&sent.ended(
                super::outcome::ProviderLabel::of(&actual_target.provider),
                super::provider_call::CallEnd::Failed(super::provider_call::CallError::OTHER),
            ));
            let e = AppError::Internal(format!("failed to read upstream media response: {e}"));
            row.in_flight = None;
            row.ctx.attempted = super::AttemptedUpstream::sent_to(&actual_target);
            send_media_error_audit(&state, &row.ctx, &e).await;
            state.proxy_stats.inc_errors();
            return Err(e);
        }
    };
    // The answer is read: nothing awaits from here until its row is sent
    // (`send_audit`, which delivers it whatever happens to the caller), so
    // the request's row is that one.
    row.in_flight = None;
    drop(row);
    // /metrics: the call is over with its last byte.
    let provider = super::outcome::ProviderLabel::of(&actual_target.provider);
    state
        .proxy_stats
        .record_provider_call(&sent.ended(provider, super::provider_call::CallEnd::of_status(upstream_status.as_u16(), sent.callers_credential)));
    // What the answer states, for billing and the audit: the body, or a
    // streamed answer's final result event. The client is sent the body.
    let result_bytes = media_result(endpoint, &resp_bytes);

    // --- Blob extraction (decoded final binary + hash + MIME) ---
    // Response blobs: TTS raw, image b64_json decoded. Request blobs: multipart file.
    // Hashes feed the BlobRef entries inside `media_call`; bytes ride through the
    // transient `media_*_blob_data` fields to the blob sync pipeline.
    let max_blob_bytes = ctx.config.media_blob_max_size_mb as usize * 1024 * 1024;
    let capture_blobs = ctx.config.content_logging_enabled
        && ctx.config.media_blob_storage_enabled
        && upstream_status.is_success();

    // Per-endpoint response-blob extraction. Image endpoints with `n>1` return
    // multiple b64_json entries — capture all of them; everything else yields
    // zero or one blob.
    let extracted_blobs: Vec<bytes::Bytes> = if !capture_blobs || resp_bytes.is_empty() {
        Vec::new()
    } else {
        match endpoint {
            MediaEndpoint::AudioSpeech => vec![speech_audio(&resp_bytes)],
            MediaEndpoint::ImagesGenerations
            | MediaEndpoint::ImagesEdits
            | MediaEndpoint::ImagesVariations => {
                let imgs = extract_b64_from_image_response(&resp_bytes);
                if imgs.is_empty() {
                    // Response didn't parse as the canonical `{data:[{b64_json}]}`
                    // shape — fall back to storing the raw body so operators can
                    // still retrieve something.
                    vec![resp_bytes.clone()]
                } else {
                    imgs
                }
            }
            // Video POST: async job — no binary to capture here (see TODO on
            // video catch-all content capture). Transcription / translation /
            // embeddings: JSON text, no binary blob.
            MediaEndpoint::VideosGenerations
            | MediaEndpoint::AudioTranscriptions
            | MediaEndpoint::AudioTranslations
            | MediaEndpoint::Embeddings
            | MediaEndpoint::Decisions => Vec::new(),
        }
    };

    // Hash + size-check each blob individually. Oversized entries emit
    // metadata (hash, mime, size, reason="oversized") into the canonical
    // `media_call.output` via a `Stripped` block — the UI shows the entry
    // with "not stored" so operators see the omission instead of a silent
    // drop. In-cap entries: the first rides through `media_response_blob_data`
    // (paired with the media call's first blob reference when the edge
    // buffers it); extras are pushed into `message_blobs` so they ship
    // alongside chat-turn media.
    let mut response_blobs_meta: Vec<CapturedBlob> = Vec::new();
    let mut response_blob_data: Option<bytes::Bytes> = None;
    let mut extra_response_blobs: Vec<(CapturedBlob, bytes::Bytes)> = Vec::new();
    let mime = endpoint.media_type().default_response_mime().to_string();
    for data in extracted_blobs {
        let size_bytes = data.len() as u64;
        let hash = sha256_hex(&data);
        let stored = data.len() <= max_blob_bytes;
        if !stored {
            tracing::warn!(
                bytes = data.len(),
                cap_mb = ctx.config.media_blob_max_size_mb,
                "media response blob exceeds cap; surfacing as Stripped placeholder"
            );
            response_blobs_meta.push(CapturedBlob {
                content_hash: hash,
                media_type: mime.clone(),
                size_bytes,
                stored: false,
            });
            continue;
        }
        let meta = CapturedBlob {
            content_hash: hash,
            media_type: mime.clone(),
            size_bytes,
            stored: true,
        };
        if response_blob_data.is_none() {
            response_blob_data = Some(data);
            response_blobs_meta.push(CapturedBlob {
                content_hash: meta.content_hash.clone(),
                media_type: meta.media_type.clone(),
                size_bytes: meta.size_bytes,
                stored: true,
            });
        } else {
            extra_response_blobs.push((
                CapturedBlob {
                    content_hash: meta.content_hash.clone(),
                    media_type: meta.media_type.clone(),
                    size_bytes: meta.size_bytes,
                    stored: true,
                },
                data,
            ));
            response_blobs_meta.push(meta);
        }
    }

    let mut request_blob_data: Option<bytes::Bytes> = None;
    let mut request_blob_meta: Option<CapturedBlob> = None;
    if capture_blobs && endpoint.is_multipart() && !body_bytes.is_empty()
        && let Some((file_data, mime)) = extract_file_from_multipart(&body_bytes, &content_type, endpoint)
    {
        let size_bytes = file_data.len() as u64;
        let hash = sha256_hex(&file_data);
        if file_data.len() <= max_blob_bytes {
            request_blob_meta = Some(CapturedBlob {
                content_hash: hash,
                media_type: mime,
                size_bytes,
                stored: true,
            });
            request_blob_data = Some(file_data);
        } else {
            tracing::warn!(
                bytes = file_data.len(),
                cap_mb = ctx.config.media_blob_max_size_mb,
                "media request upload exceeds cap; surfacing as Stripped placeholder"
            );
            request_blob_meta = Some(CapturedBlob {
                content_hash: hash,
                media_type: mime,
                size_bytes,
                stored: false,
            });
        }
    }

    // --- Canonical media call (source of truth — serialized to audit_log.media_call) ---
    let media_call = build_media_call(MediaCaptureCtx {
        endpoint,
        model: &actual_target.model,
        request_bytes: &body_bytes,
        request_content_type: &content_type,
        response_bytes: &result_bytes,
        upstream_success: upstream_status.is_success(),
        request_blob: request_blob_meta,
        response_blobs: response_blobs_meta,
        max_artifact_bytes: max_blob_bytes,
        keep_content: ctx.config.content_logging_enabled,
    });

    // --- Build audit record ---
    let estimated_input_tokens =
        crate::middleware::tokens::estimate_input_tokens_from_bytes(body_bytes.len(), None);
    let mut record = AuditRecord {
        request_id,
        timestamp: chrono::Utc::now(),
        user_id: ctx.user.user_id,
        tenant_id: ctx.user.tenant_id,
        workspace_id: ctx.user.workspace_id,
        key_id: ctx.user.key_id,
        provenance: ctx.user.provenance.record(),
        // A failed call books nothing, in the same currency as the rest.
        cost_currency: ctx.config.pricing.accounting_currency,
        app_id: attr.app_id,
        user_agent: attr.user_agent,
        client_ip: attr.client_ip,
        end_user: attr.end_user,
        end_user_groups: attr.end_user_groups,
        detection_method: attr.detection_method,
        model_requested,
        model_used: actual_target.model.clone(),
        provider: actual_target.provider.clone(),
        api_version: crate::api::sse::ApiVersion::ChatCompletions, // Media uses OpenAI format
        stream: false,
        prompt_tokens: estimated_input_tokens,
        completion_tokens: 0,
        finish_reason: if upstream_status.is_success() {
            "stop".to_string()
        } else {
            "error".to_string()
        },
        latency_total_ms,
        latency_ttft_ms: latency_total_ms, // No streaming, TTFT = total
        upstream_server_id: actual_target
            .upstream_server_id
            .as_deref()
            .and_then(|s| uuid::Uuid::parse_str(s).ok()),
        endpoint_id: actual_target.endpoint_id,
        endpoint_url: actual_target.endpoint_id.map(|_| actual_target.url.clone()),
        moved_on_from,
        upstream_model_id: actual_target
            .upstream_model_id
            .as_deref()
            .and_then(|s| uuid::Uuid::parse_str(s).ok()),
        media_call: Some(media_call),
        media_blob_data: request_blob_data,
        media_response_blob_data: response_blob_data,
        // Error fields (if upstream returned non-2xx)
        status_code: if !upstream_status.is_success() {
            Some(upstream_status.as_u16())
        } else {
            None
        },
        error_category: if !upstream_status.is_success() {
            Some(ErrorCategory::Upstream)
        } else {
            None
        },
        error_detail: if !upstream_status.is_success() {
            // Sanitize: don't expose raw upstream error body to audit
            Some(format!("upstream returned {}", upstream_status.as_u16()))
        } else {
            None
        },
        // Media endpoints have 0 completion tokens by design — not an error.
        zero_completion: false,
        ..Default::default()
    };
    if let Some(diff) = forward_diff {
        record.transform_diff = Some(diff);
        record.badges.push(crate::audit::AuditBadge::Modified);
    }

    // For image endpoints with `n>1`, extra response images (beyond the first
    // carried by `media_response_blob_data`) ride on `message_blobs` so the
    // blob sync pipeline streams them to admin-api. Their BlobRef entries
    // already live in `media_call.output`.
    for (meta, data) in extra_response_blobs {
        let size_bytes = data.len();
        record.message_blobs.push(crate::audit::MessageBlobEntry {
            content_hash: meta.content_hash,
            blob_type: BlobType::ResponseBody,
            media_type: meta.media_type,
            data,
            size_bytes,
        });
    }

    // Gateway session id: hash the raw `X-Session-Id` into the same
    // `session_id_from_client` UUID form every other `gateway_audit.session_id`
    // producer (LLM, MCP, A2A) stores, so media rows correlate cross-protocol.
    record.session_id = attr
        .session_id
        .as_deref()
        .map(|sid| super::content::session_id_from_client(sid, ctx.user.tenant(), ctx.user.user()));

    // --- Session detection ---
    // A media request has no conversation to continue: under a client
    // X-Session-Id it is a turn of the session that id names, else a session
    // of its own. Nothing to record — no request continues it.
    let session_info = state.session_detector.detect(
        ctx.user.user(),
        ctx.user.credential(),
        ctx.user.tenant(),
        &[],
        None,
        attr.session_id.as_deref(),
    );
    record.conversation_session_id = Some(session_info.session_id);
    record.turn_number = Some(session_info.turn_number);
    record.parent_request_id = session_info.parent_request_id;
    record.is_baseline = Some(session_info.is_baseline);

    // --- Calculate media cost from resolved pricing ---
    let mut tokens = 0;
    if upstream_status.is_success() {
        let measured = extract_billable_units(&result_bytes, &body_bytes, endpoint);
        if endpoint == MediaEndpoint::Decisions && !measured.is_empty() {
            let count = |unit| i32::try_from(measured.get(unit)).unwrap_or(i32::MAX).unsigned_abs();
            record.prompt_tokens = count(crate::pricing::Unit::InputToken);
            record.completion_tokens = count(crate::pricing::Unit::OutputToken);
        }
        if endpoint != MediaEndpoint::Embeddings {
            let counted = [crate::pricing::Unit::InputToken, crate::pricing::Unit::OutputToken].map(|u| measured.get(u));
            state.proxy_stats.record_provider_tokens(endpoint.operation(), provider, counted);
        }
        let charge = media_charge(&actual_target.pricing, endpoint, measured, &body_bytes, &content_type, &ctx.config.pricing);
        charge.stamp(&mut record);
        tokens = charge.tokens;
    }

    // /metrics: media requests carry the upstream's actual status
    // (record.status_code is only set on failure), relayed to the client.
    super::outcome::report(super::outcome::Reason::of_upstream_status(upstream_status.as_u16()));
    // The limits move before the row is sent, since the send may wait for
    // room and a caller gone then must not take the charge with it.
    accrue_media(&ctx, &state, record.cost, tokens, called);
    send_row(&state, record, called).await;

    // --- Validate response Content-Type for binary endpoints (audio/speech) ---
    let sanitized_resp_content_type = if endpoint == MediaEndpoint::AudioSpeech
        && upstream_status.is_success()
    {
        // Speech responses are audio/* or application/octet-stream, or
        // Mistral's JSON / SSE carrying base64 `audio_data`. Anything else
        // (e.g. text/html) is logged.
        if !resp_content_type.starts_with("audio/")
            && !resp_content_type.starts_with("application/octet-stream")
            && !resp_content_type.starts_with("application/json")
            && !resp_content_type.starts_with("text/event-stream")
        {
            tracing::warn!(
                request_id = %request_id,
                resp_content_type = %resp_content_type,
                "unexpected content-type on audio/speech response"
            );
        }
        resp_content_type.clone()
    } else {
        resp_content_type.clone()
    };

    // --- Build client response ---
    let mut response = Response::builder().status(upstream_status);

    // Forward content-type from upstream (sanitized).
    response = response.header("content-type", &sanitized_resp_content_type);

    // Forward select response headers — strip unexpected headers from binary responses.
    let allowed_response_headers: &[&str] = &[
        "x-request-id",
        "openai-organization",
        "openai-processing-ms",
        "x-ratelimit-limit-requests",
        "x-ratelimit-remaining-requests",
    ];
    // The account the upstream billed is relayed only when it was the
    // client's own ([`super::client::is_account_response_header`]).
    let client_credential = fwd_auth.is_some() && !actual_target.has_stored_credential;
    for key in allowed_response_headers {
        if !client_credential && super::client::is_account_response_header(key) {
            continue;
        }
        if let Some(value) = resp_headers.get(*key) {
            response = response.header(*key, value);
        }
    }

    response
        .body(Body::from(resp_bytes))
        .map_err(|e| AppError::Internal(format!("failed to build media response: {e}")))
}

/// What a media request is charged, and how the row says so.
struct MediaCharge {
    billing: crate::pricing::Billing,
    /// The charge is an estimate ([`super::media_measure`]): the provider
    /// counted nothing the model is priced by.
    estimated: bool,
    /// Nothing priced was measured or estimated, or a price could not be
    /// stated in the accounting currency: the cost is a floor.
    unpriced: bool,
    /// The tokens of it, measured or estimated as the charge is: what counts
    /// toward the tokens per minute. Characters, images and seconds are none.
    tokens: u32,
}

/// The tokens among `units`. An input's audio tokens are part of its input ones.
fn tokens_of(units: &crate::pricing::Units) -> u32 {
    use crate::pricing::Unit;
    u32::try_from(units.get(Unit::InputToken).saturating_add(units.get(Unit::OutputToken))).unwrap_or(u32::MAX)
}

/// Price a media request: what the provider counted (`measured`), else — when
/// it counted nothing and the model is priced by a unit the request itself
/// shows — an estimate of it ([`super::media_measure::estimate`]).
///
/// Invariant to preserve: the row's billed lines are only ever the measured
/// ones. An estimate moves the cost and the budget and is badged
/// `cost_estimated`; it is never recorded as a count. Traffic the client
/// funded on its own account is free, measured or not.
fn media_charge(
    rates: &crate::pricing::Rates,
    endpoint: MediaEndpoint,
    measured: crate::pricing::Units,
    body: &[u8],
    content_type: &str,
    pricing: &crate::pricing::PricingSettings,
) -> MediaCharge {
    let bill = |units: &crate::pricing::Units| rates.bill(units, pricing.accounting_currency, &pricing.fx);
    if !measured.is_empty() || rates.zero_rated {
        let billing = bill(&measured);
        // A successful media call did work the provider will invoice, so a
        // response carrying no meterable unit is a gap in what is measured,
        // not a free request — unless the client funded it.
        let unpriced = !billing.is_known() || (measured.is_empty() && !rates.zero_rated);
        return MediaCharge { billing, estimated: false, unpriced, tokens: tokens_of(&measured) };
    }
    let priced = |unit: crate::pricing::Unit| rates.units.contains_key(&unit);
    match super::media_measure::estimate(endpoint, body, content_type, priced) {
        Some(estimate) => {
            let billing = bill(&estimate);
            MediaCharge { unpriced: !billing.is_known(), estimated: true, billing, tokens: tokens_of(&estimate) }
        }
        None => MediaCharge { billing: bill(&measured), estimated: false, unpriced: true, tokens: 0 },
    }
}

impl MediaCharge {
    /// Put the charge on the row: its amount and currencies, the measured
    /// lines only, and its badges.
    fn stamp(&self, record: &mut AuditRecord) {
        record.cost = self.billing.amount();
        record.cost_currency = self.billing.accounting;
        record.source_cost = self.billing.source.amount;
        record.source_currency = self.billing.source.currency;
        record.fx_rate = self.billing.fx_rate;
        record.billed_units = if self.estimated { Default::default() } else { self.billing.accounted_lines() };
        // As a chat row says it: wherever the estimate is in the cost, in part included.
        if self.estimated && (!self.unpriced || self.billing.amount() > 0.0) {
            record.badges.push(crate::audit::AuditBadge::CostEstimated);
        }
        if self.unpriced {
            record.badges.push(crate::audit::AuditBadge::Unpriced);
        }
    }
}

// ---------------------------------------------------------------------------
// Catch-all proxy handlers
// ---------------------------------------------------------------------------

use crate::settings::core_settings;

/// Extract the canonical `/v1/...` path from a request path.
///
/// Handles both direct paths (`/v1/batches/123`) and BYOK paths
/// (`/fwd/{key}/v1/batches/123`).
fn extract_catchall_path(path: &str) -> Option<String> {
    if path.starts_with("/fwd/") {
        // /fwd/{key}/v1/... -> /v1/...
        path.find("/v1/").map(|idx| path[idx..].to_string())
    } else if path.starts_with("/v1/") {
        Some(path.to_string())
    } else {
        None
    }
}

/// Error audit context for catch-all requests.
struct CatchallErrorAuditCtx {
    request_id: uuid::Uuid,
    user_id: crate::ids::UserId,
    tenant_id: TenantId,
    /// The key's workspace once authenticated; nil before.
    workspace_id: crate::ids::WorkspaceId,
    credential: Option<crate::ids::CredentialId>,
    provenance: crate::auth::provenance::Provenance,
    /// The tenant's accounting currency once authenticated: what any cost on the
    /// row is in, and the one currency its group of rows should hold.
    currency: crate::pricing::Currency,
    path: String,
    method: String,
    /// Who sent it, once authenticated.
    sent_by: Option<attribution::Attribution>,
    /// The upstream the request was sent to, once it was.
    attempted: super::AttemptedUpstream,
}

/// Send an error audit record for a catch-all request.
async fn send_catchall_error_audit(state: &AppState, ctx: &CatchallErrorAuditCtx, error: &AppError) {
    send_audit(&state.audit_tx, ctx.error_record(error), &ctx.request_id.to_string()).await;
}

/// Put the fields the gateway removed from a forwarded body on its row.
fn record_removed(record: &mut AuditRecord, forward_diff: Option<serde_json::Value>) {
    if let Some(diff) = forward_diff {
        record.transform_diff = Some(diff);
        record.badges.push(crate::audit::AuditBadge::Modified);
    }
}

/// What a forwarded path's row says of a provider's refusal: the message the
/// client was given, at most 500 bytes of it, and nothing else of `body`.
fn refusal_told(status: u16, body: &str) -> String {
    match crate::error::envelope::upstream_error_message(body) {
        Some(message) => crate::error::truncate_error_detail(&message, 500),
        None => format!("upstream returned {status}"),
    }
}

impl CatchallErrorAuditCtx {
    /// The row of a request that ended on `error`.
    fn error_record(&self, error: &AppError) -> AuditRecord {
        let mut record = AuditRecord::error_record(
            self.request_id,
            self.user_id,
            self.tenant_id,
            self.workspace_id,
            self.credential,
            self.currency,
            error,
        );
        // Members read this row: it says no more of the provider's body than
        // the client was told.
        if let AppError::Upstream { status, body, .. } = error {
            record.error_detail = Some(refusal_told(*status, body));
        }
        self.describe(&mut record);
        record
    }

    /// Put what is known of the request on its row.
    fn describe(&self, record: &mut AuditRecord) {
        record.provenance = self.provenance.record().or(record.provenance);
        self.attempted.stamp(record);
        if let Some(sent_by) = &self.sent_by {
            sent_by.stamp(record);
        }
        record.badges = vec![crate::audit::AuditBadge::Catchall];
        record.catchall_path = Some(self.path.clone());
        record.catchall_method = Some(self.method.clone());
    }
}

/// A forwarded path's row while the request is with the provider: a handler
/// dropped then because its client left writes it here, `client_disconnect`
/// (499), naming the upstream it was sent to — or, dropped by a panic, the
/// gateway's internal error (500). A forwarded path is priced by
/// nothing, so nothing is charged. Every other end writes its own row and
/// clears `in_flight` first.
struct CatchallRow<'a> {
    ctx: CatchallErrorAuditCtx,
    state: &'a Arc<AppState>,
    in_flight: Option<super::AttemptedUpstream>,
}

impl Drop for CatchallRow<'_> {
    fn drop(&mut self) {
        let Some(attempted) = self.in_flight.take() else { return };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::error!(request_id = %self.ctx.request_id, "a forwarded path's client left outside the runtime; its row is lost");
            return;
        };
        let mut record = AuditRecord {
            request_id: self.ctx.request_id,
            timestamp: chrono::Utc::now(),
            user_id: self.ctx.user_id.uuid(),
            tenant_id: self.ctx.tenant_id.uuid(),
            workspace_id: self.ctx.workspace_id.uuid(),
            key_id: self.ctx.credential.map(crate::ids::CredentialId::uuid),
            cost_currency: self.ctx.currency,
            finish_reason: "error".to_string(),
            ..abandoned_status(std::thread::panicking())
        };
        self.ctx.attempted = attempted;
        self.ctx.describe(&mut record);
        let state = self.state.clone();
        let request_id = self.ctx.request_id.to_string();
        self.state.audit_task_tracker.spawn_on(async move { send_audit(&state.audit_tx, record, &request_id).await }, &runtime);
    }
}

/// Catch-all proxy handler — forwards unmatched `/v1/{*path}` requests as-is.
///
/// Auth via `Authorization: Bearer` or `x-api-key`. Route must be enabled by a
/// matching [`RoutePolicy`] for the key's downstream provider.
pub async fn catchall_handler(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Result<Response, AppError> {
    let method = req.method().clone();
    let (parts, body) = req.into_parts();
    catchall_handler_inner(state, parts.headers, parts.uri.path().to_string(), method, body, None, None).await
}

/// BYOK catch-all proxy handler — forwards unmatched `/fwd/{key}/v1/{*path}` requests.
pub async fn fwd_catchall_handler(
    State(state): State<Arc<AppState>>,
    axum::extract::Path((key, _path)): axum::extract::Path<(String, String)>,
    req: Request<Body>,
) -> Result<Response, AppError> {
    let method = req.method().clone();
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let path = parts.uri.path().to_string();

    // Extract the client's credential (header, or Gemini's `?key=` query param).
    let fwd_auth = super::extract_forward_auth_context(&headers, parts.uri.query())?;

    // Authenticate using the path key.
    // The registry guard is released here, never held across an error audit.
    let authenticated = super::authenticate_path_key(&state, &key);

    catchall_handler_inner(state, headers, path, method, body, Some(fwd_auth), Some(authenticated)).await
}

/// Shared catch-all handler: auth -> policy check -> rate limit -> forward -> audit.
async fn catchall_handler_inner(
    state: Arc<AppState>,
    headers: axum::http::HeaderMap,
    path: String,
    method: axum::http::Method,
    body: Body,
    fwd_auth: Option<super::ForwardAuthContext>,
    pre_authenticated: Option<Result<TenantRequestCtx, AppError>>,
) -> Result<Response, AppError> {
    let request_id = crate::ids::mint_request_id();
    let request_started_at = std::time::Instant::now();
    state.proxy_stats.count_model_request();

    // Extract canonical path (strip /fwd/{key} prefix if present).
    let canonical_path = match extract_catchall_path(&path) {
        Some(p) => p,
        None => {
            return Err(AppError::BadRequest(format!("invalid catch-all path: {path}")));
        }
    };

    // Log path with key redacted for /fwd/ routes (the one redactor).
    let log_path = super::vendor_channel::redact_fwd_path(&path);
    tracing::info!(
        request_id = %request_id,
        path = %log_path,
        method = %method,
        "catchall_handler invoked"
    );

    // Error audit context — enriched incrementally.
    let mut err_ctx = CatchallErrorAuditCtx {
        request_id,
        user_id: crate::ids::UserId::new(uuid::Uuid::nil()),
        tenant_id: TenantId::SYSTEM, // default for pre-auth errors
        workspace_id: crate::ids::WorkspaceId::new(uuid::Uuid::nil()),
        credential: None,
        provenance: Default::default(),
        currency: crate::pricing::Currency::USD,
        path: canonical_path.clone(),
        method: method.to_string(),
        sent_by: None,
        attempted: super::AttemptedUpstream::default(),
    };

    // --- Auth --- the key and its tenant's configuration, from one registry load.
    let ctx = if let Some(authenticated) = pre_authenticated {
        match authenticated {
            Ok(ctx) => ctx,
            Err(e) => {
                send_catchall_error_audit(&state, &err_ctx, &e).await;
                state.proxy_stats.inc_errors();
                return Err(e);
            }
        }
    } else {
        let bearer = match auth::extract_api_token(&headers) {
            Ok(b) => b,
            Err(e) => {
                send_catchall_error_audit(&state, &err_ctx, &e).await;
                state.proxy_stats.inc_errors();
                return Err(e);
            }
        };
        let authenticated = state.authenticate_request(&headers, &bearer, super::app_door::Mount::Proxy).await;
        match authenticated {
            Ok(c) => c,
            Err(e) => {
                send_catchall_error_audit(&state, &err_ctx, &e).await;
                state.proxy_stats.inc_errors();
                return Err(e);
            }
        }
    };

    // Enrich error context with user info.
    err_ctx.user_id = ctx.user.user();
    err_ctx.tenant_id = ctx.user.tenant();
    err_ctx.workspace_id = ctx.user.workspace();
    err_ctx.credential = ctx.user.credential();
    err_ctx.provenance = ctx.user.provenance;
    err_ctx.currency = ctx.config.pricing.accounting_currency;
    // The end client's identity is honored only from an inline key (the /fwd
    // BYOK path), never a normal key.
    let attr = attribution::extract_attribution(&headers, ctx.user.user_id, &ctx.config.app_patterns, ctx.user.inline_ai);
    err_ctx.sent_by = Some(attr.clone());

    // A path the provider could read as another one is refused before any rule
    // sees it.
    let canonical_path = match crate::config::ForwardPath::parse(&canonical_path) {
        Ok(path) => path,
        Err(why) => {
            let e = AppError::BadRequest(why.to_string());
            send_catchall_error_audit(&state, &err_ctx, &e).await;
            state.proxy_stats.inc_errors();
            return Err(e);
        }
    };

    // --- Route policy check ---
    // A workspace key may reach several providers; pick the allowed provider
    // whose enabled route policy matches this path. Every key (the agent
    // included) is bounded by its workspace's explicit provider grants. A path
    // carrying an origin host is served by the provider that host names or by
    // none: the client addressed that provider, and its data must not reach
    // another. Without one, the first matching provider in grant order serves,
    // unless its target would hand the client's credential to a different
    // pass-through provider (`routing::CredentialScope`).
    let origin_host = match super::routing::origin_host(&headers, &ctx.user) {
        Ok(h) => h,
        Err(e) => {
            send_catchall_error_audit(&state, &err_ctx, &e).await;
            state.proxy_stats.inc_errors();
            return Err(e);
        }
    };
    let path_matches: Vec<(uuid::Uuid, &crate::config::RoutePolicy)> = ctx
        .user
        .allowed_provider_ids
        .iter()
        .filter_map(|pid| {
            let policies = ctx.config.route_policies.get(pid)?;
            crate::config::find_matching_policy(policies, &canonical_path).map(|p| (*pid, p))
        })
        .collect();
    let (downstream_id, policy) = match super::routing::forwarded_path_provider(&ctx.user, origin_host, &path_matches) {
        Ok((pid, policy)) => (*pid, (*policy).clone()),
        Err(refusal) => {
            use super::routing::ForwardedPathRefusal as R;
            let reason = match refusal {
                R::NoPolicy => "route not enabled for this provider",
                R::NotTheAddressedProvider => "the provider this request addresses does not forward this path",
                R::CredentialUnattributed => {
                    "this key holds several pass-through providers and the request names none of them \
                     (no origin host), so the path cannot be forwarded with its credential"
                }
            };
            tracing::debug!(
                request_id = %request_id,
                path = %canonical_path,
                origin_host = origin_host.unwrap_or("-"),
                ?refusal,
                "forwarded path refused"
            );
            let e = AppError::ModelNotFound { model: format!("{reason}: {canonical_path}"), ask: false };
            send_catchall_error_audit(&state, &err_ctx, &e).await;
            state.proxy_stats.inc_errors();
            return Err(e);
        }
    };

    // --- Rate limit — no-op unless capped ---
    if let Err(e) = crate::middleware::rate_limit::check_rate_limit(&ctx.user, &state.usage, crate::middleware::rate_limit::RateSurface::Llm) {
        send_catchall_error_audit(&state, &err_ctx, &e).await;
        state.proxy_stats.inc_errors();
        return Err(e);
    }

    // --- Budget check (daily + monthly) ---
    if let Err(e) = crate::middleware::rate_limit::check_budget(
        &ctx.user,
        &state.usage,
        ctx.config.pricing.accounting_currency,
    ) {
        send_catchall_error_audit(&state, &err_ctx, &e).await;
        state.proxy_stats.inc_errors();
        return Err(e);
    }

    // --- Buffer request body (respecting policy max_body_bytes) ---
    let max_body = if policy.max_body_bytes > 0 {
        policy.max_body_bytes as usize
    } else {
        core_settings().max_body_size
    };

    let body_bytes = match crate::error::read_request_body(body, max_body).await {
        Ok(b) => b,
        // Over the size cap (413), or not received within the body deadline.
        Err(err) => {
            send_catchall_error_audit(&state, &err_ctx, &err).await;
            state.proxy_stats.inc_errors();
            return Err(err);
        }
    };

    // --- Extract content type ---
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();

    // --- Resolve upstream target ---
    // Pick the upstream that backs the route-policy-matched provider
    // (`downstream_id`), not an arbitrary `model_map` entry — a wildcard
    // (default) workspace key spans several providers, so HashMap iteration
    // order would otherwise route to the wrong upstream. Among the matched
    // provider's targets we take the highest `priority` (deterministic in the
    // provider; equal-priority targets on the provider's servers are
    // interchangeable load-balancing peers). A pass-through of this key is
    // forwarded to its bound endpoint, override routes or not
    // (`routing::forwarded_path_target`); any other provider with no target has
    // nowhere to go and is refused — there is no fallback host.
    let downstream_id_str = downstream_id.to_string();
    let resolved = {
        match super::routing::forwarded_path_target(&ctx.user, &downstream_id_str) {
            // A catch-all path names no model, so it has no replica set to
            // spread over: it goes to the server's primary endpoint.
            Some(target) => match target
                .upstream_server_id
                .as_deref()
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                .map(crate::ids::ServerId::new)
                .and_then(|server| ctx.config.endpoints.members(server, None))
                .and_then(|eps| eps.first().map(|e| (e.id, e.url.clone())))
            {
                Some((endpoint_id, url)) => {
                    let server_id = target.upstream_server_id.clone();
                    super::routing::route_credential(target, &ctx.user, &ctx.config.credentials).map(|credential| (url, credential, server_id, target.has_credential, target.transport, Some(endpoint_id)))
                }
                None => Err(super::routing::no_serving_endpoint(target.upstream_model_id.as_deref())),
            },
            None => match ctx.user.byok_passthrough.iter()
                .find(|pt| pt.downstream_provider_id == downstream_id_str)
            {
                // Keyless pass-through: the client's own credential rides
                // `fwd_auth` below, never a stored one.
                Some(pt) => Ok((
                    pt.upstream_url.clone(),
                    super::routing::RouteCredential { text: ctx.user.real_api_key.clone(), secret: None },
                    None,
                    false,
                    pt.transport,
                    None,
                )),
                None => Err(super::routing::no_route_target(&downstream_id_str)),
            },
        }
    };
    // A sign-in pass-through serves model requests only: no forwarded path
    // reaches it, whatever its route policy says.
    let resolved = resolved.and_then(|r| match r.4.sign_in() {
        Some(backend) => Err(super::client::sign_in_unserved(backend, canonical_path.as_str())),
        None => Ok(r),
    });
    let (upstream_url, credential, upstream_server_id, target_has_stored_cred, transport, endpoint_id) =
        match resolved {
            Ok(r) => r,
            Err(e) => {
                send_catchall_error_audit(&state, &err_ctx, &e).await;
                state.proxy_stats.inc_errors();
                return Err(e);
            }
        };

    // --- Forward to upstream ---
    let reqwest_method = match method.as_str() {
        "GET" => reqwest::Method::GET,
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "DELETE" => reqwest::Method::DELETE,
        "PATCH" => reqwest::Method::PATCH,
        "HEAD" => reqwest::Method::HEAD,
        "OPTIONS" => reqwest::Method::OPTIONS,
        _ => reqwest::Method::POST,
    };

    // BYOK credential rule: forward the client's credential only when the
    // resolved target has no stored credential (pure pass-through); an override
    // route with a stored key uses ITS key — the client's never leaks to it.
    let auth_override = if target_has_stored_cred { None } else { fwd_auth.as_ref() };
    // The catch-all has no model routing, so only the gateway-owned fields
    // are removed; the path decides everything else.
    let prepared = match super::forward_body::prepare(&body_bytes, &content_type, None) {
        Ok(p) => p,
        Err(e) => {
            send_catchall_error_audit(&state, &err_ctx, &e).await;
            state.proxy_stats.inc_errors();
            return Err(e);
        }
    };
    let forward_diff = prepared.audit_diff();
    // Sent from here: should the client leave, the row names this upstream.
    let mut row = CatchallRow {
        ctx: err_ctx,
        state: &state,
        in_flight: Some(super::AttemptedUpstream::new(upstream_server_id.as_deref(), endpoint_id, &upstream_url)),
    };
    let upstream_resp = state.http_client.forward_catchall_with_retry(
        crate::proxy::client::UpstreamEndpoint { url: &upstream_url, api_key: &credential.text, secret: credential.secret.as_ref(), transport },
        reqwest_method,
        prepared.bytes,
        &headers,
        &canonical_path,
        &content_type,
        1, // max_retries
        auth_override,
    ).await;
    // Answered, so this gateway routes there and is served: it has its say in
    // whether the server is down. Only an ANSWER counts here — this path feeds
    // no breaker, so a transport failure would state the endpoint in rotation
    // with nothing ever to take it out.
    if let Some(endpoint_id) = endpoint_id
        && super::ReplicaSignal::of(upstream_resp.as_ref().map(|_| ())) == super::ReplicaSignal::Answered
    {
        state.circuit_breaker.note_reached(&endpoint_id.to_string(), ctx.user.tenant(), endpoint_id, &upstream_url);
    }
    let upstream_resp = match upstream_resp {
        Ok(resp) => resp,
        Err(e) => {
            row.in_flight = None;
            // A request that never left names no replica.
            let reached = super::ReplicaSignal::of(Err(&e)) != super::ReplicaSignal::NotReached;
            row.ctx.attempted = super::AttemptedUpstream::new(
                upstream_server_id.as_deref(),
                endpoint_id.filter(|_| reached),
                &upstream_url,
            );
            let mut record = row.ctx.error_record(&e);
            record.latency_total_ms = request_started_at.elapsed().as_millis() as u64;
            record_removed(&mut record, forward_diff);
            super::send_audit(&state.audit_tx, record, &request_id.to_string()).await;
            state.proxy_stats.inc_errors();
            return Err(e);
        }
    };

    let latency_total_ms = request_started_at.elapsed().as_millis() as u64;
    let upstream_status = upstream_resp.status();

    tracing::info!(
        request_id = %request_id,
        path = %canonical_path,
        method = %method,
        status = upstream_status.as_u16(),
        latency_ms = latency_total_ms,
        "catchall request completed"
    );

    // --- Read upstream response ---
    let resp_content_type = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let resp_headers = upstream_resp.headers().clone();
    let resp_bytes = crate::http_body::read_body_capped(upstream_resp, MAX_MEDIA_RESPONSE_SIZE as u64)
        .await;
    let resp_bytes = match resp_bytes {
        Ok(b) => b,
        Err(e) => {
            // The upstream's answer broke off (or outgrew its cap): its
            // failure, answered as the gateway's internal error, and on the
            // row as what the client was answered.
            super::outcome::report(super::outcome::Reason::UpstreamError);
            let e = AppError::Internal(format!("failed to read upstream catchall response: {e}"));
            row.ctx.attempted = row.in_flight.take().unwrap_or_default();
            send_catchall_error_audit(&state, &row.ctx, &e).await;
            state.proxy_stats.inc_errors();
            return Err(e);
        }
    };

    // --- Build audit record (minimal — path, status, latency, body size) ---
    let mut record = AuditRecord {
        request_id,
        timestamp: chrono::Utc::now(),
        user_id: ctx.user.user_id,
        tenant_id: ctx.user.tenant_id,
        workspace_id: ctx.user.workspace_id,
        key_id: ctx.user.key_id,
        provenance: ctx.user.provenance.record(),
        cost_currency: ctx.config.pricing.accounting_currency,
        latency_total_ms,
        latency_ttft_ms: latency_total_ms,
        badges: vec![crate::audit::AuditBadge::Catchall],
        catchall_path: Some(canonical_path.to_string()),
        catchall_method: Some(method.to_string()),
        upstream_server_id: upstream_server_id
            .as_deref()
            .and_then(|s| uuid::Uuid::parse_str(s).ok()),
        endpoint_id,
        endpoint_url: endpoint_id.map(|_| upstream_url.clone()),
        finish_reason: "stop".to_string(),
        ..Default::default()
    };
    attr.stamp(&mut record);
    record_removed(&mut record, forward_diff);

    // Optionally capture body in audit if policy says so.
    if policy.audit_body && !body_bytes.is_empty()
        && let Ok(body_json) = serde_json::from_slice::<serde_json::Value>(&body_bytes)
    {
        record.request_messages = Some(body_json);
    }
    if policy.audit_body && !resp_bytes.is_empty()
        && let Ok(resp_json) = serde_json::from_slice::<serde_json::Value>(&resp_bytes)
    {
        record.response_content = Some(
            serde_json::to_string(&resp_json)
                .unwrap_or_default()
                .chars()
                .take(2000)
                .collect()
        );
    }

    // /metrics: the request's outcome alone. A path the gateway does not know
    // names no model operation, so its call is not among the timed ones.
    super::outcome::report(super::outcome::Reason::of_upstream_status(upstream_status.as_u16()));
    // This is the row.
    row.in_flight = None;
    super::send_audit(&state.audit_tx, record, &request_id.to_string()).await;

    // --- Build client response ---
    let mut response = Response::builder().status(upstream_status);

    // Forward content-type from upstream.
    response = response.header("content-type", &resp_content_type);

    // Forward select response headers; the account the upstream billed only
    // when it was the client's own.
    let client_credential = auth_override.is_some();
    for key in &[
        "x-request-id",
        "openai-organization",
        "openai-processing-ms",
        "x-ratelimit-limit-requests",
        "x-ratelimit-remaining-requests",
    ] {
        if !client_credential && super::client::is_account_response_header(key) {
            continue;
        }
        if let Some(value) = resp_headers.get(*key) {
            response = response.header(*key, value);
        }
    }

    response
        .body(Body::from(resp_bytes))
        .map_err(|e| AppError::Internal(format!("failed to build catchall response: {e}")))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "media_tests.rs"]
mod tests;
