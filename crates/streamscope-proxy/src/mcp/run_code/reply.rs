//! What a program reads of a tool's answer.
//!
//! The answer is the HTTP one a client would have got, so everything done to it on the way (tool
//! rules, guardrail) was done. Read up to [`MOST_READ`], whatever its form.

use axum::body::Body;
use axum::response::Response;
use bytes::BytesMut;
use futures::StreamExt;
use serde_json::{Value, json};
use streamscope_core::api::sse::SseDecoder;
use tokio_util::codec::Decoder;

use streamscope_core::audit::ErrorCategory;

use super::NO_ROOM;
use super::memory::{NO_MEMORY, NoMemory, answers_share};
use crate::mcp::left_row::{Stop, Why};

/// Bytes read of one answer: more than a program may take
/// ([`streamscope_sandbox::program::MAX_ANSWER_BYTES`]), as a server may send its content twice, as
/// text and as data.
const MOST_READ: usize = 4 << 20;

const TOO_LARGE: &str = "the tool's answer is too large for a program: ask it for less";

/// The answer as JSON text, or why there is none.
pub(in crate::mcp) async fn read(response: Response<Body>) -> Result<String, String> {
    let streamed = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));
    let share = answers_share();
    let counted = |read: usize| match &share {
        Some(share) => share.reading(read as u64).map_err(|NoMemory| NO_MEMORY.to_owned()),
        None => Ok(()),
    };
    if !streamed {
        let body = axum::body::to_bytes(response.into_body(), MOST_READ).await.map_err(|_| TOO_LARGE.to_owned())?;
        counted(body.len())?;
        let message = serde_json::from_slice(&body).map_err(|_| "the tool's answer is malformed".to_owned())?;
        return value(message).unwrap_or_else(|| Err("the tool gave no answer".into()));
    }
    // Returning ends the stream: where that is before the answer, its row says why.
    let stop = |status, category, detail| {
        Stop::current().because(Why { status, category, detail });
        detail.to_owned()
    };
    let too_large = || stop(502, ErrorCategory::Oversized, TOO_LARGE);
    let mut body = response.into_body().into_data_stream();
    let mut decoder = SseDecoder::with_max_frame_bytes(MOST_READ);
    let mut buffer = BytesMut::new();
    loop {
        while let Some(event) = decoder.decode(&mut buffer).map_err(|_| too_large())? {
            // Progress and log lines come before the answer.
            if let Some(answer) = serde_json::from_str(&event.data).ok().and_then(value) {
                if answer.as_ref().is_err_and(|why| why == crate::mcp::handler::QUESTION_REFUSED) {
                    stop(502, ErrorCategory::ToolError, crate::mcp::handler::QUESTION_REFUSED);
                }
                return answer;
            }
        }
        match body.next().await {
            Some(Ok(bytes)) => {
                counted(buffer.len() + bytes.len()).inspect_err(|_| Stop::current().because(NO_ROOM))?;
                buffer.extend_from_slice(&bytes);
            }
            // Where the gateway cut it, it said why.
            Some(Err(_)) | None => return Err(Stop::current().why().map_or("the tool's answer was cut off", |why| why.detail).into()),
        }
    }
}

/// What a JSON-RPC message answers; `None` for one that is no answer: a notification, a `ping`.
fn value(mut message: Value) -> Option<Result<String, String>> {
    if message.get("method").is_some() {
        // A program has no user to ask, and `call` on this connection cannot ask one either.
        let asks = crate::mcp::modern::input_request_entry(&message).is_some();
        return asks.then(|| Err(crate::mcp::handler::QUESTION_REFUSED.into()));
    }
    if let Some(error) = message.get("error") {
        // How a modern server says it has a question: the client declared nothing it can be asked.
        // A legacy client, as a program is, is given that code beside one it knows.
        let code = error.pointer("/data/upstreamCode").or_else(|| error.get("code")).and_then(Value::as_i64);
        if code == Some(crate::mcp::modern::MISSING_REQUIRED_CLIENT_CAPABILITY.into()) {
            return Some(Err(crate::mcp::handler::QUESTION_REFUSED.into()));
        }
        return Some(Err(error.get("message").and_then(Value::as_str).unwrap_or("the tool failed").to_owned()));
    }
    let result = message.get_mut("result")?;
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return Some(Err(crate::mcp::jsonrpc::tool_failure_text(result).unwrap_or_default()));
    }
    // What the tool's output schema describes, where it has one.
    if let Some(data) = result.get("structuredContent").filter(|data| !data.is_null()) {
        return Some(Ok(data.to_string()));
    }
    let mut blocks: Vec<Value> = match result.get_mut("content").map(Value::take) {
        Some(Value::Array(blocks)) => blocks.into_iter().map(block).collect(),
        _ => Vec::new(),
    };
    Some(Ok(match blocks.len() {
        0 => Value::Null,
        1 => blocks.remove(0),
        _ => Value::Array(blocks),
    }
    .to_string()))
}

/// A content block as a program reads it. Media is named, not given: a program can do nothing with it.
fn block(mut block: Value) -> Value {
    let media = |of: &Value, data: &str| {
        let bytes = of.get(data).and_then(Value::as_str).map_or(0, |b| b.len() / 4 * 3);
        let kind = of.get("mimeType").and_then(Value::as_str).unwrap_or("unknown type");
        json!(format!("[{kind}, about {} KB, not available in a program: run the tool with `call`]", bytes.div_ceil(1024)))
    };
    match block.get("type").and_then(Value::as_str) {
        Some("text") => match block.get_mut("text").map(Value::take) {
            Some(Value::String(text)) => parsed(text),
            _ => Value::Null,
        },
        Some("image" | "audio") => media(&block, "data"),
        Some("resource") => match block.get_mut("resource").map(Value::take) {
            Some(resource) if resource.get("blob").is_some() => media(&resource, "blob"),
            Some(mut resource) => match resource.get_mut("text").map(Value::take) {
                Some(Value::String(text)) => parsed(text),
                _ => resource,
            },
            None => Value::Null,
        },
        _ => block,
    }
}

/// Text that is a JSON object or list is that; any other text, a number's included, is text.
fn parsed(text: String) -> Value {
    if text.trim_start().starts_with(['{', '['])
        && let Ok(value) = serde_json::from_str(&text)
    {
        return value;
    }
    Value::String(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(result: Value) -> Result<Value, String> {
        value(json!({"jsonrpc": "2.0", "id": 1, "result": result})).expect("an answer").map(|t| serde_json::from_str(&t).unwrap())
    }

    fn text(text: &str) -> Value {
        json!({"type": "text", "text": text})
    }

    /// What the program reads of a stream, and what the call's row will say of it.
    async fn streamed(stop: Stop, chunks: Vec<Result<Vec<u8>, std::io::Error>>) -> (Result<String, String>, Option<ErrorCategory>) {
        let body = Body::from_stream(futures::stream::iter(chunks));
        let response = Response::builder().header("content-type", "text/event-stream").body(body).unwrap();
        let read = stop.clone().over(read(response)).await;
        (read, stop.why().map(|why| why.category))
    }

    #[tokio::test]
    async fn an_answer_the_gateway_cuts_says_why() {
        let cut = || vec![Err(std::io::Error::other("cut"))];
        let event = |message: Value| vec![Ok(format!("data: {message}\n\n").into_bytes())];
        assert_eq!(streamed(Stop::default(), cut()).await, (Err("the tool's answer was cut off".into()), None));
        let full = Stop::default();
        full.because(NO_ROOM);
        assert_eq!(streamed(full, cut()).await, (Err(NO_MEMORY.into()), Some(ErrorCategory::Capacity)));
        let large = vec![Ok(b"data: ".to_vec()), Ok(vec![b'x'; MOST_READ + 1])];
        assert_eq!(streamed(Stop::default(), large).await, (Err(TOO_LARGE.into()), Some(ErrorCategory::Oversized)));
        let asks = json!({"jsonrpc": "2.0", "id": 7, "method": "elicitation/create", "params": {"message": "?"}});
        let (told, why) = streamed(Stop::default(), event(asks)).await;
        assert_eq!((told, why), (Err(crate::mcp::handler::QUESTION_REFUSED.into()), Some(ErrorCategory::ToolError)));
        // An answer read whole is stopped by no one.
        let whole = json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [text("done")]}});
        assert_eq!(streamed(Stop::default(), event(whole)).await, (Ok("\"done\"".into()), None));
        let room = Stop::default();
        let body = Body::from_stream(futures::stream::iter([Ok::<_, std::io::Error>(vec![b'x'; 4096])]));
        let response = Response::builder().header("content-type", "text/event-stream").body(body).unwrap();
        assert_eq!(room.clone().over(super::super::with_room(1024, read(response))).await, Err(NO_MEMORY.into()));
        assert_eq!(room.why(), Some(NO_ROOM));
    }

    #[test]
    fn data_comes_before_text() {
        assert_eq!(of(json!({"content": [text("x")], "structuredContent": {"a": 1}})), Ok(json!({"a": 1})));
        assert_eq!(of(json!({"content": [text("x")], "structuredContent": null})), Ok(json!("x")));
    }

    #[test]
    fn text_is_json_only_when_it_is_an_object_or_a_list() {
        for (given, read) in [("{\"a\": 1}", json!({"a": 1})), (" [1]", json!([1])), ("42", json!("42")), ("{a", json!("{a")), ("", json!(""))] {
            assert_eq!(of(json!({"content": [text(given)]})), Ok(read), "{given}");
        }
        assert_eq!(of(json!({"content": [text("a"), text("[1]")]})), Ok(json!(["a", [1]])));
        assert_eq!(of(json!({"content": []})), Ok(Value::Null));
    }

    #[test]
    fn media_is_named_and_a_text_resource_is_its_text() {
        let image = of(json!({"content": [{"type": "image", "mimeType": "image/png", "data": "A".repeat(4096)}]})).unwrap();
        assert_eq!(image, json!("[image/png, about 3 KB, not available in a program: run the tool with `call`]"));
        assert_eq!(of(json!({"content": [{"type": "resource", "resource": {"uri": "u", "text": "t"}}]})), Ok(json!("t")));
        let link = json!({"type": "resource_link", "uri": "u"});
        assert_eq!(of(json!({"content": [link]})), Ok(link));
    }

    #[test]
    fn a_failure_is_its_message() {
        assert_eq!(of(json!({"isError": true, "content": [text("no such page")]})), Err("no such page".into()));
        assert_eq!(value(json!({"id": 1, "error": {"code": 1, "message": "refused"}})), Some(Err("refused".into())));
        // As the handler gives it to a legacy client.
        let mut asks = crate::mcp::jsonrpc::JsonRpcError {
            code: crate::mcp::modern::MISSING_REQUIRED_CLIENT_CAPABILITY,
            message: "upstream refused the request".into(),
            data: None,
        };
        crate::mcp::modern::legacyize_error(&mut asks);
        assert_ne!(asks.code, crate::mcp::modern::MISSING_REQUIRED_CLIENT_CAPABILITY);
        assert!(value(json!({"id": 1, "error": asks})).unwrap().unwrap_err().contains("own MCP connection"));
    }

    fn stream(events: &str) -> Response<Body> {
        // Cut anywhere: an event is read whole.
        let chunks: Vec<_> = events.as_bytes().chunks(7).map(|c| Ok::<_, std::io::Error>(bytes::Bytes::copy_from_slice(c))).collect();
        Response::builder()
            .header("content-type", "text/event-stream")
            .body(Body::from_stream(futures::stream::iter(chunks)))
            .unwrap()
    }

    #[tokio::test]
    async fn a_streamed_answer_is_read_past_its_notifications() {
        let progress = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n";
        let answer = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"done\"}]}}\n\n";
        assert_eq!(read(stream(&format!("{progress}{answer}"))).await, Ok("\"done\"".into()));
        assert!(read(stream(progress)).await.unwrap_err().contains("cut off"));
        let ping = "data: {\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n\n";
        assert_eq!(read(stream(&format!("{ping}{answer}"))).await, Ok("\"done\"".into()));
        let asks = "data: {\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"elicitation/create\"}\n\n";
        assert!(read(stream(asks)).await.unwrap_err().contains("own MCP connection"));
    }

    #[tokio::test]
    async fn an_answer_is_read_up_to_a_limit_in_either_form() {
        let body = |len: usize| format!("{{\"id\":1,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}", "a".repeat(len));
        let whole = |body: String| Response::new(Body::from(body));
        let around = body(0).len();
        assert!(read(whole(body(MOST_READ - around))).await.is_ok());
        assert_eq!(read(whole(body(MOST_READ - around + 1))).await, Err(TOO_LARGE.into()));
        assert_eq!(read(stream(&format!("data: {}\n\n", body(MOST_READ + 1)))).await, Err(TOO_LARGE.into()));
    }
}
