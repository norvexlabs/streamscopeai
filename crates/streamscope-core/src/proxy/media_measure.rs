//! What a media request is estimated to cost when the provider states no
//! count of the unit its model is priced by.
//!
//! A media answer may carry no such count: a video request naming no length
//! is rendered at the provider's default, an image answer may count no image,
//! an embeddings answer may omit `usage`. Left at that, the caller chooses a
//! request that costs nothing and no budget stops it. [`estimate`] states the
//! units the request is taken to have used, from the request itself:
//!
//! - a video: the length the request asked for, or [`DEFAULT_VIDEO_SECONDS`];
//! - an image request: the largest `n` it could be read as asking for (at most
//!   [`MAX_IMAGES`]);
//! - an embeddings or decision request: its input at four characters per token.
//!
//! A transcription or translation answered with no duration (`text`, `srt`,
//! `vtt`) is not estimated: the request states no length the gateway can
//! trust, and it stays unpriced.
//!
//! Invariant to preserve: an estimate is only ever charged, never recorded as
//! a count (the row's units stay what the provider counted).

use crate::pricing::{Unit, Units};

use super::media::MediaEndpoint;

/// The length a video request naming none is charged for: the default of the
/// `/v1/videos/generations` reference (xAI, "default 8", range 1–15).
pub const DEFAULT_VIDEO_SECONDS: u64 = 8;

/// The most images one request is charged for when its answer counted none.
pub const MAX_IMAGES: u64 = 10;

/// The units a media request is estimated to have used, for the units its
/// model is priced by (`priced`), or `None` when nothing priced can be
/// estimated. `body` is the request as the client sent it.
pub fn estimate(
    endpoint: MediaEndpoint,
    body: &[u8],
    content_type: &str,
    priced: impl Fn(Unit) -> bool,
) -> Option<Units> {
    let units = match endpoint {
        MediaEndpoint::VideosGenerations if priced(Unit::VideoSecond) => Units::new().with(
            Unit::VideoSecond,
            super::media::requested_video_seconds(body).unwrap_or(DEFAULT_VIDEO_SECONDS),
        ),
        MediaEndpoint::ImagesGenerations | MediaEndpoint::ImagesEdits | MediaEndpoint::ImagesVariations
            if priced(Unit::ImageOutput) =>
        {
            Units::new().with(Unit::ImageOutput, requested_images(body, content_type))
        }
        MediaEndpoint::Embeddings | MediaEndpoint::Decisions if priced(Unit::InputToken) => Units::new().with(
            Unit::InputToken,
            u64::from(crate::middleware::tokens::estimate_input_tokens_from_bytes(body.len(), None)),
        ),
        _ => return None,
    };
    (!units.is_empty()).then_some(units)
}

/// The images a request asked for: the LARGEST `n` it could be read as
/// naming — every form part any reading could take for `n`, every `n` key of
/// a JSON body (a parser may keep the first or the last) — one when it names
/// none, never more than [`MAX_IMAGES`].
fn requested_images(body: &[u8], content_type: &str) -> u64 {
    let n = if content_type.starts_with("multipart/form-data") {
        super::forward_body::multipart_candidates(body, content_type, "n")
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| std::str::from_utf8(v).ok()?.trim().parse::<u64>().ok())
            .max()
    } else {
        serde_json::from_slice::<EveryN>(body).ok().and_then(|n| n.0.into_iter().max())
    };
    n.unwrap_or(1).clamp(1, MAX_IMAGES)
}

/// Every whole-number value of a JSON object's `n` keys, duplicates included.
struct EveryN(Vec<u64>);

impl<'de> serde::Deserialize<'de> for EveryN {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Keys;
        impl<'de> serde::de::Visitor<'de> for Keys {
            type Value = EveryN;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<EveryN, A::Error> {
                let mut found = Vec::new();
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    let value = map.next_value::<serde_json::Value>()?;
                    if key == "n"
                        && let Some(n) = value.as_u64()
                    {
                        found.push(n);
                    }
                }
                Ok(EveryN(found))
            }
        }
        d.deserialize_map(Keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_video_naming_no_length_is_charged_the_default_and_one_naming_one_its_own() {
        let priced = |u: Unit| u == Unit::VideoSecond;
        let named = estimate(MediaEndpoint::VideosGenerations, br#"{"model":"v","seconds":"4"}"#, "application/json", priced);
        assert_eq!(named.map(|u| u.get(Unit::VideoSecond)), Some(4));
        let unnamed = estimate(MediaEndpoint::VideosGenerations, br#"{"model":"v"}"#, "application/json", priced);
        assert_eq!(unnamed.map(|u| u.get(Unit::VideoSecond)), Some(DEFAULT_VIDEO_SECONDS));
        let fantasy = estimate(MediaEndpoint::VideosGenerations, br#"{"model":"v","seconds":1e18}"#, "application/json", priced);
        assert_eq!(fantasy.map(|u| u.get(Unit::VideoSecond)), Some(DEFAULT_VIDEO_SECONDS));
        // A model priced by something else gets no estimate.
        assert!(estimate(MediaEndpoint::VideosGenerations, br#"{"model":"v"}"#, "application/json", |_| false).is_none());
    }

    #[test]
    fn an_image_request_is_charged_the_images_it_asked_for_within_the_cap() {
        let priced = |u: Unit| u == Unit::ImageOutput;
        let n = |body: &[u8]| estimate(MediaEndpoint::ImagesGenerations, body, "application/json", priced).map(|u| u.get(Unit::ImageOutput));
        assert_eq!(n(br#"{"prompt":"a"}"#), Some(1));
        assert_eq!(n(br#"{"prompt":"a","n":3}"#), Some(3));
        assert_eq!(n(br#"{"prompt":"a","n":10000}"#), Some(MAX_IMAGES));
    }

    /// Where a body could be read as naming its `n` more than once — two JSON
    /// keys, two form parts — the largest is charged, in either order.
    #[test]
    fn the_largest_n_is_charged_in_either_order() {
        let priced = |u: Unit| u == Unit::ImageOutput;
        let images = |body: &[u8], ct: &str| estimate(MediaEndpoint::ImagesGenerations, body, ct, priced).map(|u| u.get(Unit::ImageOutput));
        assert_eq!(images(br#"{"n":2,"prompt":"a","n":5}"#, "application/json"), Some(5));
        assert_eq!(images(br#"{"n":5,"prompt":"a","n":2}"#, "application/json"), Some(5));
        let part = |value: &str| format!("--B\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n{value}\r\n");
        for (first, second) in [("2", "5"), ("5", "2")] {
            let body = format!("{}{}--B--\r\n", part(first), part(second));
            assert_eq!(images(body.as_bytes(), "multipart/form-data; boundary=B"), Some(5));
        }
    }

    /// A transcription or translation is never estimated, whatever its model
    /// is priced by.
    #[test]
    fn a_transcription_is_never_estimated() {
        for endpoint in [MediaEndpoint::AudioTranscriptions, MediaEndpoint::AudioTranslations] {
            assert!(estimate(endpoint, b"--B\r\n", "multipart/form-data; boundary=B", |_| true).is_none());
        }
    }
}
