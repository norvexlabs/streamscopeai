//! Bounded response-body reader shared by every proxy egress path.
//!
//! A hostile, buggy, or compromised upstream (LLM provider, BYOK backend,
//! search engine, guardrail classifier) can return an arbitrarily large body.
//! Reading it whole with `reqwest::Response::bytes()`/`.text()`/`.json()` lets
//! that body OOM the shared edge process and take down every tenant on the
//! replica. [`read_body_capped`] streams the body instead, aborting the moment
//! the cumulative length crosses the caller's per-surface cap and dropping the
//! response (cancelling the underlying TCP connection) — so a target
//! advertising a huge `Content-Length` never makes the gateway buffer it.
//!
//! Every caller passes a cap appropriate to its surface (LLM responses, media,
//! error bodies, search, classifier); there is deliberately no single global
//! cap, because the right bound differs by an order of magnitude across them.

use bytes::{Bytes, BytesMut};

/// Failure reading a capped response body.
#[derive(Debug, thiserror::Error)]
pub enum CappedReadError {
    /// The body crossed the byte cap before the stream ended.
    #[error("response body exceeds the {limit_bytes}-byte cap")]
    Oversized { limit_bytes: u64 },
    /// A transport error surfaced while streaming the body.
    #[error("failed to read response body: {0}")]
    Transport(#[from] reqwest::Error),
}

/// Stream `resp`'s body, accumulating up to `cap` bytes. The moment the
/// cumulative length would exceed `cap` the read aborts with
/// [`CappedReadError::Oversized`] and `resp` is dropped, cancelling the TCP
/// connection instead of finishing the download.
pub async fn read_body_capped(
    resp: reqwest::Response,
    cap: u64,
) -> Result<Bytes, CappedReadError> {
    match read_body_capped_admitted(resp, cap, u64::MAX, |_| Ok::<(), std::convert::Infallible>(())).await {
        Ok(body) => Ok(body),
        Err(MeteredReadError::Capped(e)) => Err(e),
        Err(MeteredReadError::Refused(never)) => match never {},
    }
}

/// Failure reading a body under [`read_body_capped_admitted`].
#[derive(Debug)]
pub enum MeteredReadError<E> {
    /// The cap or the transport, as [`read_body_capped`] fails.
    Capped(CappedReadError),
    /// `admit` refused the body's next length.
    Refused(E),
}

/// [`read_body_capped`], asking `admit` before the buffer takes each chunk,
/// with the length the body then reaches — only bytes received, never an
/// advertised `Content-Length`, which also preallocates at most
/// `first_capacity` bytes. A refusal aborts the read, dropping `resp`, so a
/// body is never kept past what was admitted.
pub async fn read_body_capped_admitted<E>(
    resp: reqwest::Response,
    cap: u64,
    first_capacity: u64,
    mut admit: impl FnMut(u64) -> Result<(), E>,
) -> Result<Bytes, MeteredReadError<E>> {
    let first = resp.content_length().map_or(8192, |n| n.min(cap.saturating_add(1))).min(first_capacity);
    let mut buf = BytesMut::with_capacity(usize::try_from(first).unwrap_or(usize::MAX));
    let mut stream = resp;
    while let Some(chunk) = stream.chunk().await.map_err(|e| MeteredReadError::Capped(e.into()))? {
        let len = buf.len() as u64 + chunk.len() as u64;
        if len > cap {
            return Err(MeteredReadError::Capped(CappedReadError::Oversized { limit_bytes: cap }));
        }
        admit(len).map_err(MeteredReadError::Refused)?;
        buf.extend_from_slice(&chunk);
    }
    Ok(buf.freeze())
}

/// Reduce a reqwest error to a short, body-free description safe to
/// surface.
pub(crate) fn sanitize_reqwest(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timeout".to_string()
    } else if e.is_connect() {
        "connection failed".to_string()
    } else if e.is_decode() {
        "decode error".to_string()
    } else {
        "request failed".to_string()
    }
}
