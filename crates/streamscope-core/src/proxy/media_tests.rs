use super::*;

/// A decision request's row holds its text, questions and answers, unless
/// the tenant keeps no content: then none of them, in any part of it.
#[test]
fn a_forwarded_refusal_is_told_in_the_clients_words_and_bounded() {
    let long = serde_json::json!({ "error": { "message": "m".repeat(501) } }).to_string();
    let full = serde_json::json!({ "error": { "message": "m".repeat(500) } }).to_string();
    assert_eq!(refusal_told(422, &full).len(), 500);
    assert_eq!(refusal_told(422, &long).len(), 500);
    let named = r#"{"error":{"message":"no such batch"},"detail":"account org-1"}"#;
    assert_eq!(refusal_told(404, named), "no such batch");
    assert_eq!(refusal_told(422, r#"{"detail":"account org-1"}"#), "upstream returned 422");
}

#[test]
fn a_decision_row_holds_no_content_when_none_is_kept() {
    let request = br#"{"model":"d","state":"SECRET text","questions":{"q":{"type":"noul","instructions":"SECRET question"}},"other":"SECRET"}"#;
    let response = br#"{"model":"d-1","answers":{"q":{"type":"noul","noul":0.9,"note":"SECRET"}}}"#;
    let row = |keep_content| {
        let call = build_media_call(MediaCaptureCtx {
            endpoint: MediaEndpoint::Decisions,
            model: "d-1",
            request_bytes: request,
            request_content_type: "application/json",
            response_bytes: response,
            upstream_success: true,
            request_blob: None,
            response_blobs: Vec::new(),
            max_artifact_bytes: 1 << 20,
            keep_content,
        });
        assert_eq!((call.endpoint.as_str(), call.output_units), ("decision", Some(1)));
        serde_json::to_string(&call).unwrap()
    };
    assert!(!row(false).contains("SECRET"), "{}", row(false));
    assert_eq!(row(true).matches("SECRET text").count(), 1);
    assert!(row(true).contains("SECRET question") && row(true).contains("yes 0.90"));
}

#[test]
fn endpoint_from_path_standard() {
    assert_eq!(
        MediaEndpoint::from_path("/v1/embeddings"),
        Some(MediaEndpoint::Embeddings)
    );
    assert_eq!(
        MediaEndpoint::from_path("/v1/audio/speech"),
        Some(MediaEndpoint::AudioSpeech)
    );
    assert_eq!(
        MediaEndpoint::from_path("/v1/audio/transcriptions"),
        Some(MediaEndpoint::AudioTranscriptions)
    );
    assert_eq!(
        MediaEndpoint::from_path("/v1/images/generations"),
        Some(MediaEndpoint::ImagesGenerations)
    );
    assert_eq!(
        MediaEndpoint::from_path("/v1/videos/generations"),
        Some(MediaEndpoint::VideosGenerations)
    );
}

#[test]
fn endpoint_from_path_fwd() {
    assert_eq!(
        MediaEndpoint::from_path("/fwd/vk-abc123/v1/embeddings"),
        Some(MediaEndpoint::Embeddings)
    );
    assert_eq!(
        MediaEndpoint::from_path("/fwd/vk-abc123/v1/audio/transcriptions"),
        Some(MediaEndpoint::AudioTranscriptions)
    );
    for path in ["/v1/systemone", "/fwd/vk-abc123/v1/systemone"] {
        assert_eq!(MediaEndpoint::from_path(path), Some(MediaEndpoint::Decisions));
    }
}

#[test]
fn endpoint_from_path_unknown() {
    assert_eq!(MediaEndpoint::from_path("/v1/chat/completions"), None);
    assert_eq!(MediaEndpoint::from_path("/v1/unknown"), None);
}

#[test]
fn endpoint_media_type() {
    assert_eq!(MediaEndpoint::Embeddings.media_type(), MediaType::Embedding);
    assert_eq!(MediaEndpoint::AudioSpeech.media_type(), MediaType::Audio);
    assert_eq!(
        MediaEndpoint::ImagesGenerations.media_type(),
        MediaType::Image
    );
    assert_eq!(
        MediaEndpoint::VideosGenerations.media_type(),
        MediaType::Video
    );
}

#[test]
fn endpoint_is_multipart() {
    assert!(!MediaEndpoint::Embeddings.is_multipart());
    assert!(!MediaEndpoint::AudioSpeech.is_multipart());
    assert!(MediaEndpoint::AudioTranscriptions.is_multipart());
    assert!(MediaEndpoint::AudioTranslations.is_multipart());
    assert!(MediaEndpoint::ImagesEdits.is_multipart());
    assert!(MediaEndpoint::ImagesVariations.is_multipart());
    assert!(!MediaEndpoint::ImagesGenerations.is_multipart());
    assert!(!MediaEndpoint::VideosGenerations.is_multipart());
}

#[test]
fn extract_model_from_json_body() {
    let body = br#"{"model":"text-embedding-3-small","input":"hello"}"#;
    assert_eq!(
        extract_model_from_json(body),
        Some("text-embedding-3-small".to_string())
    );
}

#[test]
fn extract_model_from_json_missing() {
    let body = br#"{"input":"hello"}"#;
    assert_eq!(extract_model_from_json(body), None);
}

#[test]
fn extract_model_multipart() {
    let ct = "multipart/form-data; boundary=----WebKitFormBoundary";
    let body = "------WebKitFormBoundary\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nwhisper-1\r\n------WebKitFormBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"audio.mp3\"\r\nContent-Type: audio/mpeg\r\n\r\n<binary>\r\n------WebKitFormBoundary--\r\n";
    assert_eq!(extract_model(body.as_bytes(), ct), Some("whisper-1".to_string()));
    // A file whose NAME is not `model` is never read as the model, however
    // its filename or content reads.
    let decoy = "------WebKitFormBoundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"model\"\r\n\r\nname=\"model\"\r\n------WebKitFormBoundary--\r\n";
    assert_eq!(extract_model(decoy.as_bytes(), ct), None);
}

#[test]
fn extract_model_dispatch() {
    let body = br#"{"model":"dall-e-3","prompt":"A cat"}"#;
    assert_eq!(
        extract_model(body, "application/json"),
        Some("dall-e-3".to_string())
    );
}

#[test]
fn truncate_text_short() {
    assert_eq!(truncate_text("hello", 10), "hello");
}

#[test]
fn truncate_text_long() {
    let long = "a".repeat(600);
    let result = truncate_text(&long, 500);
    assert!(result.ends_with('…'));
    // 500 ASCII 'a' bytes + 3 UTF-8 bytes for '…' = 503 bytes.
    assert!(result.len() <= 503);
}

#[test]
fn extract_input_text_embeddings() {
    let body = br#"{"model":"emb","input":"hello world"}"#;
    assert_eq!(
        extract_input_text(body, MediaEndpoint::Embeddings, "application/json"),
        Some("hello world".to_string())
    );
}

#[test]
fn extract_input_text_image_gen() {
    let body = br#"{"model":"dall-e-3","prompt":"A sunset"}"#;
    assert_eq!(
        extract_input_text(body, MediaEndpoint::ImagesGenerations, "application/json"),
        Some("A sunset".to_string())
    );
}

#[test]
fn extract_domain_params_image_gen() {
    let body = br#"{"model":"dall-e-3","prompt":"cat","n":2,"size":"1024x1024","quality":"hd"}"#;
    let p = extract_domain_params(MediaEndpoint::ImagesGenerations, body, "application/json");
    assert_eq!(p.n, Some(2));
    assert_eq!(p.size.as_deref(), Some("1024x1024"));
    assert_eq!(p.extra.get("quality"), Some(&serde_json::json!("hd")));
    // `prompt` is an input block, not a param.
    assert!(!p.extra.contains_key("prompt"));
}

#[test]
fn extract_domain_params_multipart_transcription() {
    let boundary = "----abc";
    let body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nwhisper-1\r\n--{b}\r\nContent-Disposition: form-data; name=\"language\"\r\n\r\nfr\r\n--{b}\r\nContent-Disposition: form-data; name=\"temperature\"\r\n\r\n0.3\r\n--{b}--\r\n",
        b = boundary
    );
    let ct = format!("multipart/form-data; boundary={boundary}");
    let p = extract_domain_params(MediaEndpoint::AudioTranscriptions, body.as_bytes(), &ct);
    assert_eq!(p.language.as_deref(), Some("fr"));
    assert_eq!(p.temperature, Some(0.3));
}

#[test]
fn build_media_call_embeddings_roundtrip() {
    let body = br#"{"model":"text-embedding-3-small","input":"hello world"}"#;
    let resp = br#"{"data":[{"embedding":[0.1,0.2]},{"embedding":[0.3,0.4]}]}"#;
    let call = build_media_call(MediaCaptureCtx {
        endpoint: MediaEndpoint::Embeddings,
        model: "text-embedding-3-small",
        request_bytes: body,
        request_content_type: "application/json",
        response_bytes: resp,
        upstream_success: true,
        request_blob: None,
        response_blobs: Vec::new(),
        max_artifact_bytes: 10 * 1024 * 1024,
        keep_content: true,
    });
    let json = serde_json::to_value(&call).unwrap();
    assert_eq!(json["endpoint"], "embeddings");
    assert_eq!(json["input"][0]["type"], "text");
    // Embeddings have no renderable output blocks — the vector count is
    // carried on `output_units` and rendered by the UI as a derived label.
    assert_eq!(json["output_units"], 2);
    assert!(call.output.is_empty(), "embeddings output should be empty, got: {:?}", call.output);
    // Round-trip through serde preserves shape.
    let back: DomainMediaCall = serde_json::from_value(json).unwrap();
    assert_eq!(back.endpoint, DomainMediaEndpoint::Embeddings);
    assert_eq!(back.input.len(), 1);
    assert_eq!(back.output.len(), 0);
    assert_eq!(back.output_units, Some(2));
}

/// Embeddings are priced per TOKEN but return one vector per input, so the
/// count the audit row renders and the count the bill is computed from are
/// different numbers. Charging the vector count prices a long document at a
/// few tokens — a silent 1000× under-bill that looks like an ordinary cheap
/// request.
#[test]
fn embeddings_bill_on_tokens_not_vector_count() {
    use crate::pricing::{Currency, FxTable, Rate, Rates, Unit};
    let resp = br#"{"data":[{"embedding":[0.1]},{"embedding":[0.2]},{"embedding":[0.3]}],
                        "usage":{"prompt_tokens":10000,"total_tokens":10000}}"#;
    // Three vectors produced, ten thousand tokens consumed.
    assert_eq!(extract_media_output_units(resp, MediaEndpoint::Embeddings), 3);
    let units = extract_billable_units(resp, b"{}", MediaEndpoint::Embeddings);
    assert_eq!(units.get(Unit::InputToken), 10_000);

    let rates = Rates::from_units(
        std::collections::BTreeMap::from([(Unit::InputToken, Rate::Flat(2.0))]),
        Currency::USD,
    );
    let cost = rates.bill(&units, Currency::USD, &FxTable::default()).amount();
    assert!((cost - 0.02).abs() < 1e-9, "expected $0.02, got {cost}");
}

/// A provider that reports no usage leaves nothing to charge against. Record
/// nothing rather than inventing a unit count from the response shape.
#[test]
fn embeddings_without_usage_bill_nothing() {
    let resp = br#"{"data":[{"embedding":[0.1]},{"embedding":[0.2]}]}"#;
    assert!(extract_billable_units(resp, b"{}", MediaEndpoint::Embeddings).is_empty());
}

/// Images are charged per image produced, so the displayed count and the
/// billed count agree — and because the unit is named rather than inferred
/// from the endpoint, they cannot drift into meaning different things.
#[test]
fn images_bill_the_images_they_produced() {
    use crate::pricing::Unit;
    let images = br#"{"data":[{"url":"a"},{"url":"b"}]}"#;
    for ep in [
        MediaEndpoint::ImagesGenerations,
        MediaEndpoint::ImagesEdits,
        MediaEndpoint::ImagesVariations,
    ] {
        let units = extract_billable_units(images, b"{}", ep);
        assert_eq!(units.get(Unit::ImageOutput), 2, "{ep:?}");
        assert_eq!(
            units.get(Unit::ImageOutput) as i32,
            extract_media_output_units(images, ep),
            "{ep:?} bills a different count than it produced"
        );
    }
}

/// Transcription is priced per second of source audio, which only the
/// verbose response format carries. Charging one second per request would
/// bill an hour-long recording as a one-second one, so an absent duration
/// measures nothing and the caller badges the row instead.
#[test]
fn transcription_bills_reported_seconds_and_never_invents_them() {
    use crate::pricing::Unit;
    for ep in [
        MediaEndpoint::AudioTranscriptions,
        MediaEndpoint::AudioTranslations,
    ] {
        let verbose = br#"{"text":"hello","duration":93.4}"#;
        // Rounded up: a provider billing whole seconds never bills fewer.
        assert_eq!(
            extract_billable_units(verbose, b"{}", ep).get(Unit::AudioSecond),
            94,
            "{ep:?}"
        );
        let plain = br#"{"text":"hello"}"#;
        assert!(
            extract_billable_units(plain, b"{}", ep).is_empty(),
            "{ep:?} invented a duration the response never reported"
        );
        let nonsense = br#"{"text":"hello","duration":-5.0}"#;
        assert!(extract_billable_units(nonsense, b"{}", ep).is_empty(), "{ep:?}");
    }
}

/// A transcription response that names its own billing basis is believed
/// over the shape we would otherwise infer. The token variant reports an
/// `input_tokens` INCLUSIVE of the audio tokens inside it, which is exactly
/// the partition the fold carves — so both go in as reported.
#[test]
fn transcription_reads_the_usage_block_the_provider_sent() {
    use crate::pricing::Unit;
    for ep in [
        MediaEndpoint::AudioTranscriptions,
        MediaEndpoint::AudioTranslations,
    ] {
        let by_duration = br#"{"text":"hi","usage":{"type":"duration","seconds":9.2}}"#;
        let units = extract_billable_units(by_duration, b"{}", ep);
        assert_eq!(units.get(Unit::AudioSecond), 10, "{ep:?}");
        assert_eq!(units.get(Unit::InputToken), 0, "{ep:?}");

        let by_tokens = br#"{"text":"hi","usage":{"type":"tokens","input_tokens":14,
                                  "input_token_details":{"text_tokens":0,"audio_tokens":14},
                                  "output_tokens":45,"total_tokens":59}}"#;
        let units = extract_billable_units(by_tokens, b"{}", ep);
        assert_eq!(units.get(Unit::InputToken), 14, "{ep:?}");
        assert_eq!(units.get(Unit::AudioInputToken), 14, "{ep:?}");
        assert_eq!(units.get(Unit::OutputToken), 45, "{ep:?}");
        assert_eq!(units.get(Unit::AudioSecond), 0, "{ep:?} billed seconds it was not sent");

        // A usage block naming a basis it then fails to fill measures
        // nothing, rather than falling back to a duration that is about a
        // different basis entirely.
        let empty_usage = br#"{"text":"hi","duration":93.4,"usage":{"type":"duration"}}"#;
        assert!(
            extract_billable_units(empty_usage, b"{}", ep).is_empty(),
            "{ep:?}"
        );
    }
}

/// A `usage` this build cannot interpret must fall through to the verbose
/// `duration`, never suppress it.
///
/// The shapes below all fail to parse as a `TranscriptionUsage`, and typing
/// the field as one directly would have failed the WHOLE response parse and
/// discarded the `duration` sitting next to it — billing nothing for a
/// response that plainly says how long the audio was. The chat-shaped block
/// is the live case: several OpenAI-compatible transcription upstreams
/// attach one, and it carries no `type` at all.
#[test]
fn a_usage_block_this_build_cannot_read_does_not_suppress_the_duration() {
    use crate::pricing::Unit;
    for ep in [
        MediaEndpoint::AudioTranscriptions,
        MediaEndpoint::AudioTranslations,
    ] {
        for body in [
            // No `type` key at all.
            &br#"{"text":"hi","duration":93.4,"usage":{"prompt_tokens":9,"total_tokens":9}}"#[..],
            // A `type` published after this build.
            &br#"{"text":"hi","duration":93.4,"usage":{"type":"characters","count":40}}"#[..],
            // Not an object.
            &br#"{"text":"hi","duration":93.4,"usage":7}"#[..],
        ] {
            assert_eq!(
                extract_billable_units(body, b"{}", ep).get(Unit::AudioSecond),
                94,
                "{ep:?} discarded the duration beside an unreadable usage block: {}",
                String::from_utf8_lossy(body)
            );
        }
    }
}

/// Mistral's transcription answers with a chat-shaped `usage` (no `type`)
/// whose `prompt_audio_seconds` is the basis it bills (per audio minute);
/// its token counts are not. Live shape, 2026-10-05.
#[test]
fn mistral_transcription_bills_its_reported_audio_seconds() {
    use crate::pricing::Unit;
    let body = br#"{"model":"voxtral-mini-latest","text":"","language":null,"segments":[],
            "usage":{"prompt_audio_seconds":3,"prompt_tokens":3,"total_tokens":379,"completion_tokens":1,
            "prompt_tokens_details":{"cached_tokens":0,"audio_tokens":375}}}"#;
    let units = extract_billable_units(body, b"{}", MediaEndpoint::AudioTranscriptions);
    assert_eq!(units.get(Unit::AudioSecond), 3);
    assert_eq!(units.get(Unit::InputToken), 0);
    assert_eq!(units.get(Unit::AudioInputToken), 0);
    // A fraction is billed as the whole second.
    let fraction = br#"{"text":"","usage":{"prompt_audio_seconds":3.4,"prompt_tokens":3}}"#;
    assert_eq!(extract_billable_units(fraction, b"{}", MediaEndpoint::AudioTranscriptions).get(Unit::AudioSecond), 4);
    // A top-level `duration` the seconds outrank: the provider's own basis.
    let both = br#"{"text":"","duration":9.0,"usage":{"prompt_audio_seconds":3}}"#;
    assert_eq!(extract_billable_units(both, b"{}", MediaEndpoint::AudioTranscriptions).get(Unit::AudioSecond), 3);
}

/// `stream: true` answers SSE; the final event states the result and its
/// usage, so that event is what is billed and audited — on OpenAI's stream
/// and Mistral's alike; a JSON answer is its own result.
#[test]
fn a_streamed_transcription_is_billed_and_audited_from_its_final_event() {
    use crate::pricing::Unit;
    let mistral = bytes::Bytes::from_static(
        b"event: transcription.text.delta\ndata: {\"type\":\"transcription.text.delta\",\"text\":\"Hel\"}\n\n\
event: transcription.done\ndata: {\"model\":\"voxtral-mini-latest\",\"text\":\"Hello\",\"usage\":{\"prompt_audio_seconds\":3,\"prompt_tokens\":3},\"type\":\"transcription.done\"}\n\n",
    );
    let result = media_result(MediaEndpoint::AudioTranscriptions, &mistral);
    assert_eq!(extract_billable_units(&result, b"{}", MediaEndpoint::AudioTranscriptions).get(Unit::AudioSecond), 3);
    assert_eq!(extract_transcription_text(&result).as_deref(), Some("Hello"));

    let openai = bytes::Bytes::from_static(
        b"data: {\"type\":\"transcript.text.delta\",\"delta\":\"Hi\"}\n\n\
data: {\"type\":\"transcript.text.done\",\"text\":\"Hi there\",\"usage\":{\"type\":\"tokens\",\"input_tokens\":14,\"input_token_details\":{\"audio_tokens\":14},\"output_tokens\":4}}\n\n",
    );
    let result = media_result(MediaEndpoint::AudioTranslations, &openai);
    let units = extract_billable_units(&result, b"{}", MediaEndpoint::AudioTranslations);
    assert_eq!((units.get(Unit::InputToken), units.get(Unit::OutputToken)), (14, 4));
    assert_eq!(extract_transcription_text(&result).as_deref(), Some("Hi there"));

    // A JSON answer is its own result; other endpoints are untouched.
    let json = bytes::Bytes::from_static(br#"{"text":"x","duration":2.0}"#);
    assert_eq!(media_result(MediaEndpoint::AudioTranscriptions, &json), json);
    assert_eq!(media_result(MediaEndpoint::AudioSpeech, &mistral), mistral);
}

/// The speech blob is the audio itself: OpenAI's raw body, or the decoded
/// `audio_data` of Mistral's JSON answer or of its streamed deltas in
/// order. Live shapes, 2026-10-05.
#[test]
fn speech_stores_the_decoded_audio_whatever_the_answer_carries_it_in() {
    let raw = bytes::Bytes::from_static(b"ID3\x04\x00raw-mp3");
    assert_eq!(speech_audio(&raw), raw);
    let json = bytes::Bytes::from_static(br#"{"audio_data":"SUQzBABtcDM="}"#);
    assert_eq!(&speech_audio(&json)[..], b"ID3\x04\x00mp3");
    let sse = bytes::Bytes::from_static(
        b"event: speech.audio.delta\ndata: {\"type\":\"speech.audio.delta\",\"audio_data\":\"SUQz\"}\n\n\
event: speech.audio.delta\ndata: {\"type\":\"speech.audio.delta\",\"audio_data\":\"BABtcDM=\"}\n\n\
event: speech.audio.done\ndata: {\"type\":\"speech.audio.done\",\"usage\":{\"prompt_tokens\":3}}\n\n",
    );
    assert_eq!(&speech_audio(&sse)[..], b"ID3\x04\x00mp3");
    // OpenAI's streamed speech (`stream_format: "sse"`) names it `audio`.
    let openai_sse = bytes::Bytes::from_static(
        b"data: {\"type\":\"speech.audio.delta\",\"audio\":\"SUQz\"}\n\n\
data: {\"type\":\"speech.audio.delta\",\"audio\":\"BABtcDM=\"}\n\n\
data: {\"type\":\"speech.audio.done\",\"usage\":{\"input_tokens\":3}}\n\n",
    );
    assert_eq!(&speech_audio(&openai_sse)[..], b"ID3\x04\x00mp3");
    // A JSON body without audio (an error object) is stored as it came.
    let err = bytes::Bytes::from_static(br#"{"error":"x"}"#);
    assert_eq!(speech_audio(&err), err);
}

/// Text-to-speech is priced on the text it was asked to speak, which the
/// audio response cannot carry — so the request is the measurement. Counted
/// in characters, not bytes: a rate quoted per character applied to a UTF-8
/// length over-bills every non-ASCII language by two to three times.
#[test]
fn speech_bills_the_characters_it_was_asked_to_speak() {
    use crate::pricing::Unit;
    let ascii = br#"{"model":"tts-1","input":"hello","voice":"alloy"}"#;
    assert_eq!(
        extract_billable_units(b"<binary audio>", ascii, MediaEndpoint::AudioSpeech)
            .get(Unit::InputCharacter),
        5
    );
    let text = "éèêëà";
    assert_eq!(text.chars().count(), 5);
    assert_eq!(text.len(), 10, "fixture must be multi-byte or this proves nothing");
    let accented = format!(r#"{{"model":"tts-1","input":"{text}","voice":"alloy"}}"#);
    assert_eq!(
        extract_billable_units(b"<binary audio>", accented.as_bytes(), MediaEndpoint::AudioSpeech)
            .get(Unit::InputCharacter),
        5,
        "billed UTF-8 bytes instead of characters"
    );
    // Longer than the 500-character audit truncation: billing must read the
    // whole string, not the rendered excerpt.
    let long = format!(r#"{{"model":"tts-1","input":"{}"}}"#, "a".repeat(1200));
    assert_eq!(
        extract_billable_units(b"<binary audio>", long.as_bytes(), MediaEndpoint::AudioSpeech)
            .get(Unit::InputCharacter),
        1200
    );
    for empty in [&br#"{"model":"tts-1"}"#[..], &br#"{"input":""}"#[..]] {
        assert!(
            extract_billable_units(b"", empty, MediaEndpoint::AudioSpeech).is_empty(),
            "invented characters nobody sent"
        );
    }
}

/// A transcription whose answer states no duration (`text`, `srt`, `vtt`)
/// is charged nothing and marked unpriced — no estimate, no
/// `cost_estimated` — on the answered path and on the abandoned one (a
/// cost of 0 accrues to no budget). The positive control: the same
/// request answered as `verbose_json` with a duration is charged it.
#[test]
fn an_unmeasured_transcription_is_unpriced_answered_or_abandoned() {
    use crate::audit::AuditBadge;
    use crate::pricing::{Currency, PricingSettings, Rate, Rates, Unit};
    let rates = Rates::from_units(std::collections::BTreeMap::from([(Unit::AudioSecond, Rate::Flat(0.01))]), Currency::USD);
    let pricing = PricingSettings::default();
    let ct = "multipart/form-data; boundary=B";
    let mut body = b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\n".to_vec();
    body.resize(body.len() + 160_000, 0);
    body.extend_from_slice(b"\r\n--B--\r\n");
    let unpriced = |record: &AuditRecord| {
        assert_eq!(record.cost, 0.0);
        assert!(record.billed_units.is_empty());
        assert_eq!(record.badges, vec![AuditBadge::Unpriced]);
    };
    for endpoint in [MediaEndpoint::AudioTranscriptions, MediaEndpoint::AudioTranslations] {
        let mut answered = AuditRecord::default();
        let measured = extract_billable_units(b"hello there", &body, endpoint);
        media_charge(&rates, endpoint, measured, &body, ct, &pricing).stamp(&mut answered);
        unpriced(&answered);

        let mut abandoned = AuditRecord::default();
        abandoned_charge(&rates, endpoint, &body, ct, &pricing).stamp(&mut abandoned);
        unpriced(&abandoned);

        let mut counted = AuditRecord::default();
        let measured = extract_billable_units(br#"{"text":"hi","duration":9.2}"#, &body, endpoint);
        media_charge(&rates, endpoint, measured, &body, ct, &pricing).stamp(&mut counted);
        assert!((counted.cost - 0.10).abs() < 1e-9, "charged {}", counted.cost);
        assert_eq!(counted.billed_units.get(&Unit::AudioSecond).map(|l| l.count), Some(10));
        assert!(counted.badges.is_empty(), "{:?}", counted.badges);
    }

    // Funded by the client: free, and not unpriced.
    let mut funded = AuditRecord::default();
    media_charge(&Rates::free(), MediaEndpoint::AudioTranscriptions, crate::pricing::Units::new(), &body, ct, &pricing)
        .stamp(&mut funded);
    assert_eq!(funded.cost, 0.0);
    assert!(funded.badges.is_empty(), "{:?}", funded.badges);
}

/// A speech request whose client left is charged the characters it asked
/// to speak, as counted from the request (no estimate badge); a
/// transcription on a model priced by tokens has nothing to measure or
/// estimate and stays unpriced.
#[test]
fn an_abandoned_speech_request_is_charged_its_characters() {
    use crate::pricing::{Currency, PricingSettings, Rate, Rates, Unit};
    let pricing = PricingSettings::default();
    let per_char = Rates::from_units(std::collections::BTreeMap::from([(Unit::InputCharacter, Rate::Flat(15.0))]), Currency::USD);
    let mut speech = AuditRecord::default();
    abandoned_charge(&per_char, MediaEndpoint::AudioSpeech, br#"{"model":"tts","input":"0123456789"}"#, "application/json", &pricing)
        .stamp(&mut speech);
    assert!((speech.cost - 10.0 * 15.0 / 1_000_000.0).abs() < 1e-12, "charged {}", speech.cost);
    assert_eq!(speech.billed_units.get(&Unit::InputCharacter).map(|l| l.count), Some(10));
    assert!(speech.badges.is_empty(), "{:?}", speech.badges);

    let per_token = Rates::from_units(std::collections::BTreeMap::from([(Unit::InputToken, Rate::Flat(6.0))]), Currency::USD);
    let mut transcription = AuditRecord::default();
    abandoned_charge(&per_token, MediaEndpoint::AudioTranscriptions, b"", "multipart/form-data; boundary=B", &pricing)
        .stamp(&mut transcription);
    assert_eq!(transcription.cost, 0.0);
    assert_eq!(transcription.badges, vec![crate::audit::AuditBadge::Unpriced]);
}

/// The tokens a media request is limited by are the provider's count, else
/// the estimate it is charged by; characters, images and seconds are none, and
/// an input's audio tokens are not counted twice.
#[test]
fn only_tokens_count_toward_the_tokens_per_minute() {
    use crate::pricing::{Currency, PricingSettings, Rate, Rates, Unit};
    let rates = Rates::from_units(std::collections::BTreeMap::from([(Unit::InputToken, Rate::Flat(1.0))]), Currency::USD);
    let tokens = |endpoint, answer: &str, body: &str| {
        let measured = extract_billable_units(answer.as_bytes(), body.as_bytes(), endpoint);
        media_charge(&rates, endpoint, measured, body.as_bytes(), "application/json", &PricingSettings::default()).tokens
    };
    assert_eq!(tokens(MediaEndpoint::Embeddings, r#"{"usage":{"prompt_tokens":7,"total_tokens":7}}"#, "{}"), 7);
    assert_eq!(tokens(MediaEndpoint::Embeddings, r#"{"data":[]}"#, &"a".repeat(400)), 100);
    let transcribed = r#"{"text":"hi","usage":{"type":"tokens","input_tokens":14,"input_token_details":{"audio_tokens":10},"output_tokens":5}}"#;
    assert_eq!(tokens(MediaEndpoint::AudioTranscriptions, transcribed, ""), 19);
    assert_eq!(tokens(MediaEndpoint::AudioTranscriptions, r#"{"text":"hi","duration":9.2}"#, ""), 0);
    assert_eq!(tokens(MediaEndpoint::AudioSpeech, "", r#"{"input":"hello"}"#), 0);
    assert_eq!(tokens(MediaEndpoint::ImagesGenerations, r#"{"data":[{"b64_json":"QQ=="}]}"#, r#"{"prompt":"a cat"}"#), 0);
    assert_eq!(tokens(MediaEndpoint::VideosGenerations, "{}", r#"{"seconds":4}"#), 0);
}

/// A guard's row for a handler unwound by a panic is the gateway's
/// internal error; for one its client dropped, the client's leaving.
#[test]
fn a_guard_row_says_whether_the_client_left_or_the_gateway_failed() {
    let failed = abandoned_status(true);
    assert_eq!((failed.status_code, failed.error_category.map(crate::audit::ErrorCategory::as_str)), (Some(500), Some("internal")));
    let left = abandoned_status(false);
    assert_eq!((left.status_code, left.error_category.map(crate::audit::ErrorCategory::as_str)), (Some(499), Some("client_disconnect")));
}

/// Video generation is priced per second of the video asked for, and the
/// response reports no duration — so the request parameter is the
/// measurement. Vendors spell and type it differently; all the spellings we
/// forward read the same.
#[test]
fn video_bills_the_duration_the_request_asked_for() {
    use crate::pricing::Unit;
    let cases: [(&[u8], u64); 5] = [
        (br#"{"model":"sora-2","prompt":"a dog","seconds":"8"}"#, 8),
        (br#"{"model":"sora-2","prompt":"a dog","seconds":12}"#, 12),
        (br#"{"model":"veo","prompt":"a dog","durationSeconds":6}"#, 6),
        (br#"{"model":"x","prompt":"a dog","duration":4.0}"#, 4),
        // Rounded up, like audio seconds: a provider billing whole seconds
        // never bills fewer than one.
        (br#"{"model":"x","prompt":"a dog","duration":7.2}"#, 8),
    ];
    for (body, expected) in cases {
        assert_eq!(
            extract_billable_units(br#"{"id":"job_1"}"#, body, MediaEndpoint::VideosGenerations)
                .get(Unit::VideoSecond),
            expected,
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    for absent in [
        &br#"{"model":"sora-2","prompt":"a dog"}"#[..],
        &br#"{"prompt":"a dog","seconds":"auto"}"#[..],
        &br#"{"prompt":"a dog","seconds":-3}"#[..],
        // Beyond any video a model could render: a number the client made
        // up, not a charge. Unlike every other measurement here this one is
        // client-chosen with no body size bounding it, so billing it would
        // invent a figure large enough to exhaust a budget — and a
        // workspace's spend rolls into the organisation's.
        &br#"{"prompt":"a dog","seconds":1e18}"#[..],
        &br#"{"prompt":"a dog","duration":100000}"#[..],
    ] {
        assert!(
            extract_billable_units(br#"{"id":"job_1"}"#, absent, MediaEndpoint::VideosGenerations)
                .is_empty(),
            "invented a duration from {}",
            String::from_utf8_lossy(absent)
        );
    }
}

#[test]
fn build_media_call_video_extracts_job() {
    let body = br#"{"model":"sora","prompt":"a dog"}"#;
    let resp = br#"{"id":"job_123","status":"queued","progress":0.25}"#;
    let call = build_media_call(MediaCaptureCtx {
        endpoint: MediaEndpoint::VideosGenerations,
        model: "sora",
        request_bytes: body,
        request_content_type: "application/json",
        response_bytes: resp,
        upstream_success: true,
        request_blob: None,
        response_blobs: Vec::new(),
        max_artifact_bytes: 10 * 1024 * 1024,
        keep_content: true,
    });
    let job = call.job.expect("video job");
    assert_eq!(job.job_id, "job_123");
    assert_eq!(job.status, "queued");
    assert_eq!(job.progress, Some(0.25));
}

#[test]
fn default_model_for_images() {
    assert_eq!(
        MediaEndpoint::ImagesGenerations.default_model(),
        Some("dall-e-2")
    );
    assert_eq!(MediaEndpoint::Embeddings.default_model(), None);
    assert_eq!(MediaEndpoint::AudioSpeech.default_model(), None);
}

// ── Catch-all path extraction tests ──

#[test]
fn extract_catchall_path_standard() {
    assert_eq!(
        extract_catchall_path("/v1/batches/123"),
        Some("/v1/batches/123".to_string())
    );
    assert_eq!(
        extract_catchall_path("/v1/completions"),
        Some("/v1/completions".to_string())
    );
}

#[test]
fn extract_catchall_path_fwd() {
    assert_eq!(
        extract_catchall_path("/fwd/vk-abc123/v1/batches/123"),
        Some("/v1/batches/123".to_string())
    );
    assert_eq!(
        extract_catchall_path("/fwd/vk-abc123/v1/files"),
        Some("/v1/files".to_string())
    );
}

#[test]
fn extract_catchall_path_invalid() {
    assert_eq!(extract_catchall_path("/api/v1/admin"), None);
    assert_eq!(extract_catchall_path("/health"), None);
}

// ── Route policy matching tests ──

fn forward_path(path: &str) -> crate::config::ForwardPath {
    crate::config::ForwardPath::parse(path).unwrap()
}

#[test]
fn route_policy_exact_match() {
    let policy = crate::config::RoutePolicy {
        path_pattern: "/v1/completions".to_string(),
        enabled: true,
        max_body_bytes: 1024,
        audit_body: false,
    };
    assert!(policy.matches(&forward_path("/v1/completions")));
    assert!(!policy.matches(&forward_path("/v1/completions/extra")));
    assert!(!policy.matches(&forward_path("/v1/complete")));
}

#[test]
fn route_policy_wildcard_match() {
    let policy = crate::config::RoutePolicy {
        path_pattern: "/v1/batches/*".to_string(),
        enabled: true,
        max_body_bytes: 1024,
        audit_body: false,
    };
    assert!(policy.matches(&forward_path("/v1/batches/123")));
    assert!(policy.matches(&forward_path("/v1/batches/123/cancel")));
    assert!(!policy.matches(&forward_path("/v1/batches")));  // No trailing slash
    assert!(!policy.matches(&forward_path("/v1/batch/123")));
}

#[test]
fn route_policy_disabled_never_matches() {
    let policy = crate::config::RoutePolicy {
        path_pattern: "/v1/completions".to_string(),
        enabled: false,
        max_body_bytes: 1024,
        audit_body: false,
    };
    assert!(!policy.matches(&forward_path("/v1/completions")));
}

#[test]
fn find_matching_policy_returns_first_match() {
    let policies = vec![
        crate::config::RoutePolicy {
            path_pattern: "/v1/batches/*".to_string(),
            enabled: true,
            max_body_bytes: 1024,
            audit_body: false,
        },
        crate::config::RoutePolicy {
            path_pattern: "/v1/files".to_string(),
            enabled: true,
            max_body_bytes: 2048,
            audit_body: true,
        },
    ];
    let p = crate::config::find_matching_policy(&policies, &forward_path("/v1/batches/abc"));
    assert!(p.is_some());
    assert_eq!(p.unwrap().max_body_bytes, 1024);

    let p2 = crate::config::find_matching_policy(&policies, &forward_path("/v1/files"));
    assert!(p2.is_some());
    assert_eq!(p2.unwrap().max_body_bytes, 2048);

    let p3 = crate::config::find_matching_policy(&policies, &forward_path("/v1/unknown"));
    assert!(p3.is_none());
}
