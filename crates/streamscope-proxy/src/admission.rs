//! Asks the admin service about the person an app's token names
//! (`POST /api/v2/edge/admit`).

use std::time::Duration;

use futures::FutureExt as _;
use futures::future::BoxFuture;
use streamscope_core::proxy::app_door::{Admission, AskAdmission};
use streamscope_edge_api::admit::{AdmitRequest, AdmitResponse};

/// How long a person's request waits for the answer.
const TIMEOUT: Duration = Duration::from_secs(3);

/// The largest answer read: one member, or one sentence.
const ANSWER_MAX_BYTES: u64 = 64 * 1024;

pub struct AdminService {
    http: Option<reqwest::Client>,
    url: String,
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
            .inspect_err(|e| tracing::error!("apps: no client for the admin service, so nobody new is added: {e}"))
            .ok();
        Self {
            http,
            url: format!("{}/api/v2/edge/admit", crate::settings::proxy_settings().admin_api_url),
            edge_token: std::env::var("EDGE_TOKEN").unwrap_or_default(),
        }
    }
}

impl AskAdmission for AdminService {
    fn ask(&self, token: String) -> BoxFuture<'static, Option<Admission>> {
        let Some(http) = &self.http else { return futures::future::ready(None).boxed() };
        let request = http.post(&self.url).bearer_auth(&self.edge_token).json(&AdmitRequest { token });
        async move {
            let answered = async {
                let response = request.send().await.map_err(|e| e.to_string())?;
                if !response.status().is_success() {
                    return Err(format!("HTTP {}", response.status()));
                }
                let body = streamscope_core::http_body::read_body_capped(response, ANSWER_MAX_BYTES)
                    .await
                    .map_err(|e| e.to_string())?;
                serde_json::from_slice::<AdmitResponse>(&body).map_err(|e| e.to_string())
            };
            match answered.await {
                Ok(AdmitResponse::Admitted { app_id, member }) => Some(Admission::Admitted { app_id, member }),
                Ok(AdmitResponse::Refused { message }) => Some(Admission::Refused(message)),
                Err(e) => {
                    tracing::warn!("apps: the admin service did not answer about a new person: {e}");
                    None
                }
            }
        }
        .boxed()
    }
}
