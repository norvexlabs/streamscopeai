//! What a request asks of the admin service while it waits.

use std::time::Duration;

/// How long a request waits for an answer.
const TIMEOUT: Duration = Duration::from_secs(3);

/// The largest answer read.
const ANSWER_MAX_BYTES: u64 = 64 * 1024;

/// The admin service, as this gateway reaches it.
#[derive(Clone)]
pub struct AdminService {
    http: Option<reqwest::Client>,
    edge_token: String,
}

impl AdminService {
    pub fn new() -> Self {
        let builder = streamscope_core::tls::add_custom_roots(
            reqwest::Client::builder().timeout(TIMEOUT),
            streamscope_core::settings::core_settings().custom_ca_bundle.as_deref(),
        );
        let http = builder
            .build()
            .inspect_err(|e| {
                tracing::error!("no client for the admin service, so nobody new is added to an app and no A2A task is reached: {e}")
            })
            .ok();
        Self { http, edge_token: std::env::var("EDGE_TOKEN").unwrap_or_default() }
    }

    /// The answer to `question` at `/api/v2/edge/<path>`, or why there is none, for
    /// the log.
    pub async fn ask<A: serde::de::DeserializeOwned>(
        &self,
        path: &'static str,
        question: &(impl serde::Serialize + Sync),
    ) -> Result<A, String> {
        let http = self.http.as_ref().ok_or("no client")?;
        let url = format!("{}/api/v2/edge/{path}", crate::settings::proxy_settings().admin_api_url);
        let response =
            http.post(url).bearer_auth(&self.edge_token).json(question).send().await.map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("HTTP {}", response.status()));
        }
        let body = streamscope_core::http_body::read_body_capped(response, ANSWER_MAX_BYTES)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }
}
