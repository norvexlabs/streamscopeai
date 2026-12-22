//! Central token estimation module.
//!
//! All `bytes / 4` and `chars / 4` estimation goes through here.
//! The `_body` parameter is reserved for future smarter estimation
//! (parse content, per-model ratios).

const CHARS_PER_TOKEN: usize = 4;

/// Estimate input tokens from raw body byte count.
pub fn estimate_input_tokens_from_bytes(byte_count: usize, _body: Option<&[u8]>) -> u32 {
    (byte_count / CHARS_PER_TOKEN).max(1) as u32
}

/// Estimate tokens from a character count (for pre-parsed content).
pub fn estimate_tokens_from_chars(char_count: usize) -> u32 {
    (char_count / CHARS_PER_TOKEN).max(1) as u32
}

/// A JSON string this long or longer, of the base64 alphabet alone, is taken
/// for encoded media (an image, an audio clip, a file), not text.
const ENCODED_MEDIA_MIN_BYTES: usize = 1024;

/// How many bytes of a JSON request body are encoded media: the strings of at
/// least [`ENCODED_MEDIA_MIN_BYTES`] whose bytes are all base64 (an optional
/// `data:…;base64,` prefix aside; JSON's `\/` escape of a slash accepted).
/// What is left is the request's text, for an estimate that does not count an
/// image's bytes as words.
///
/// One pass over the body's quotes (`memchr`): a quote preceded by an odd run
/// of backslashes is escaped and is not a string's end. A string is read
/// through only when it is long enough to be media. It claims nothing about
/// what the media costs a provider: that is not measured here.
pub fn encoded_media_bytes(body: &[u8]) -> usize {
    let unescaped = |at: usize| body[..at].iter().rev().take_while(|b| **b == b'\\').count() % 2 == 0;
    let mut quotes = memchr::memchr_iter(b'"', body).filter(|at| unescaped(*at));
    let mut media = 0usize;
    while let (Some(open), Some(close)) = (quotes.next(), quotes.next()) {
        let string = &body[open + 1..close];
        if string.len() < ENCODED_MEDIA_MIN_BYTES {
            continue;
        }
        let payload = match memchr::memmem::find(string, b";base64,") {
            Some(at) if string.starts_with(b"data:") => &string[at + 8..],
            _ => string,
        };
        if is_base64_text(payload) {
            media += string.len();
        }
    }
    media
}

/// Whether a JSON string's raw bytes are base64 (or base64url): its alphabet,
/// with a slash written plain or as the escape `\/`.
fn is_base64_text(raw: &[u8]) -> bool {
    let mut bytes = raw.iter();
    while let Some(b) = bytes.next() {
        let ok = match b {
            b'\\' => bytes.next() == Some(&b'/'),
            b => b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'),
        };
        if !ok {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A long base64 string is media and a long sentence is not: the
    /// sentence is the positive control (text of any length is counted).
    #[test]
    fn encoded_media_is_told_apart_from_text() {
        let image = "A".repeat(4096);
        let words = "lorem ipsum ".repeat(400);
        let body = format!(
            r#"{{"messages":[{{"role":"user","content":[{{"type":"text","text":"{words}"}},{{"type":"image_url","image_url":{{"url":"data:image/png;base64,{image}"}}}}]}}]}}"#
        );
        assert_eq!(encoded_media_bytes(body.as_bytes()), image.len() + "data:image/png;base64,".len());
        let text_only = format!(r#"{{"messages":[{{"role":"user","content":"{words}"}}]}}"#);
        assert_eq!(encoded_media_bytes(text_only.as_bytes()), 0);
        // Under the length, a base64-looking string is not media.
        assert_eq!(encoded_media_bytes(format!(r#"{{"k":"{}"}}"#, "A".repeat(1023)).as_bytes()), 0);
        assert_eq!(encoded_media_bytes(format!(r#"{{"k":"{}"}}"#, "A".repeat(1024)).as_bytes()), 1024);
    }

    /// An escaped quote inside a text before an image does not shift the
    /// pairing (the image is still found and the text not taken for media),
    /// and a payload whose slashes are written `\/` is still base64.
    #[test]
    fn escaped_quotes_and_slashes_are_read_as_json_writes_them() {
        let image = "A".repeat(4096);
        let words = "lorem ipsum ".repeat(400);
        let body = format!(
            r#"{{"messages":[{{"content":"5\" screen: {words}"}},{{"url":"data:image/png;base64,{image}"}}]}}"#
        );
        assert_eq!(encoded_media_bytes(body.as_bytes()), image.len() + "data:image/png;base64,".len());
        let slashed = "AB\\/".repeat(500);
        let body = format!(r#"{{"k":"{slashed}"}}"#);
        assert_eq!(encoded_media_bytes(body.as_bytes()), slashed.len());
        // A backslash escaping anything but a slash is not base64.
        assert_eq!(encoded_media_bytes(format!(r#"{{"k":"{}"}}"#, "AB\\n".repeat(500)).as_bytes()), 0);
    }

    #[test]
    fn estimate_from_bytes_basic() {
        assert_eq!(estimate_input_tokens_from_bytes(400, None), 100);
    }

    #[test]
    fn estimate_from_bytes_minimum() {
        assert_eq!(estimate_input_tokens_from_bytes(0, None), 1);
    }

    #[test]
    fn estimate_from_chars() {
        assert_eq!(estimate_tokens_from_chars(1000), 250);
    }

    #[test]
    fn estimate_from_chars_minimum() {
        assert_eq!(estimate_tokens_from_chars(0), 1);
    }
}
