//! The gateway as a sandboxed client reaches it with a pass-through key
//! ([`crate::gateway_address`]): the guard ends the client's plain HTTP here,
//! puts the run's key where the client's file has its own, and sends the
//! request on to the gateway over a connection of its own.
//!
//! What holds here:
//! * a request goes to the address recorded for its key, and nowhere else,
//!   whatever host the client names;
//! * only a key this run holds is exchanged: any other path is refused;
//! * nothing else of a request or of an answer is changed, and neither is
//!   read whole: both are passed on as they come;
//! * no head, body or key is ever printed.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use http::{header, HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use hyper::body::Incoming;
use reqwest::Body;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::run_keys::RunKeys;

/// The longest head read of a request: a sign-in's own token is in it.
const MAX_HEAD: usize = 256 << 10;

/// One pass-through key of the run.
#[derive(Clone)]
pub struct Pass {
    /// The key the client's file holds.
    pub written: String,
    /// The gateway's own address (`scheme://host[:port]`).
    pub origin: String,
    /// What the gateway is given in its place.
    pub keys: Arc<RunKeys>,
    pub http: reqwest::Client,
}

/// Never a key.
impl std::fmt::Debug for Pass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pass({}, {:?})", self.origin, self.keys)
    }
}

/// The connections to a gateway: the computer's trust and the roots in
/// `files`. Direct, as every connection of the guard is, and without a limit on
/// an answer's length or silence: a model may think for minutes.
pub fn http_to(origin: &str, portal: &str, files: &[std::path::PathBuf]) -> Result<reqwest::Client> {
    crate::api::client_for(origin, portal, files, || {
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .no_proxy()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
    })
}

/// Serve the requests of one client connection, each decided alone. `once`: a
/// request written to a proxy, whose connection may carry one for another host
/// next: it is closed after the answer.
pub async fn serve<S>(client: S, passes: &[Pass], once: bool) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let service = hyper::service::service_fn(|request| async move { Ok::<_, std::convert::Infallible>(answer(request, passes).await) });
    hyper::server::conn::http1::Builder::new()
        .keep_alive(!once)
        .max_buf_size(MAX_HEAD)
        .serve_connection(hyper_util::rt::TokioIo::new(client), service)
        .await
        .context("serve the gateway to the client")
}

async fn answer(request: Request<Incoming>, passes: &[Pass]) -> Response<Body> {
    let path = request.uri().path();
    let found = path.strip_prefix("/fwd/").and_then(|rest| {
        let (key, rest) = rest.split_once('/').unwrap_or((rest, ""));
        Some((passes.iter().find(|p| p.written == key)?, rest))
    });
    let Some((pass, rest)) = found else {
        return said(StatusCode::FORBIDDEN, "this run holds no such key: run `ssai sync`, then start the tool again");
    };
    let key = match pass.keys.for_helper(None).await {
        Ok(key) => key,
        Err(e) => return said(StatusCode::SERVICE_UNAVAILABLE, &format!("this run could not get its key: {e:#}")),
    };
    let query = request.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    let url = format!("{}/fwd/{key}/{rest}{query}", pass.origin);
    let (mut head, body) = request.into_parts();
    for_this_hop_alone(&mut head.headers);
    // The client named the sandbox's: the connection names the gateway's.
    head.headers.remove(header::HOST);
    match pass.http.request(head.method, url).headers(head.headers).body(Body::wrap(body)).send().await {
        Ok(answer) => {
            let mut answer: Response<Body> = answer.into();
            for_this_hop_alone(answer.headers_mut());
            answer
        }
        // The address in it holds the key.
        Err(e) => said(StatusCode::BAD_GATEWAY, &format!("the gateway did not answer: {:#}", anyhow::Error::from(e.without_url()))),
    }
}

/// Take out what is said of one connection only (RFC 9110 §7.6.1).
fn for_this_hop_alone(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in ["connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"] {
        headers.remove(name);
    }
}

/// An answer of the guard's own, in the form most clients show the text of.
fn said(status: StatusCode, text: &str) -> Response<Body> {
    let body = serde_json::json!({ "error": { "type": "ssai", "message": text } }).to_string();
    let mut answer = Response::new(Body::from(body));
    *answer.status_mut() = status;
    answer.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    answer
}

#[cfg(test)]
#[path = "pass_tests.rs"]
mod tests;
