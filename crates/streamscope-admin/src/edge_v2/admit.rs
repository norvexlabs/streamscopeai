//! `POST /api/v2/edge/admit`: the person an app's token names, for an edge whose
//! configuration does not list them. Everything is decided in
//! [`crate::oidc::admission`], from the token alone.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use streamscope_edge_api::admit::{ADMIT_REQUEST_MAX_BYTES, AdmitRequest, AdmitResponse};

use crate::AdminState;
use crate::oidc::admission::{self, Admission};
use crate::routes::{ApiError, ApiErrorResponse};

#[utoipa::path(
    post,
    path = "/api/v2/edge/admit",
    request_body = streamscope_edge_api::admit::AdmitRequest,
    responses(
        (status = 200, description = "Whether the person may use the app, as whom, or why not", body = streamscope_edge_api::admit::AdmitResponse),
        (status = 400, description = "Malformed request", body = ApiErrorResponse),
        (status = 401, description = "Missing or unknown edge token", body = ApiErrorResponse),
        (status = 413, description = "Request larger than a token may be", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = [])),
    tag = "Edge Nodes"
)]
pub(crate) async fn admit_handler(State(state): State<Arc<AdminState>>, request: axum::extract::Request) -> Response {
    let (_, body) = match super::auth::authenticated_body(request, &state.db, ADMIT_REQUEST_MAX_BYTES).await {
        Ok(parts) => parts,
        Err(refused) => return refused,
    };
    let Ok(request) = serde_json::from_slice::<AdmitRequest>(&body) else {
        return ApiError::bad_request("Malformed admission request").into_response();
    };
    match admission::admit(&state.db, &request.token).await {
        Ok(Admission::Admitted { app_id, member }) => Json(AdmitResponse::Admitted { app_id, member }).into_response(),
        Ok(Admission::Refused(message)) => Json(AdmitResponse::Refused { message }).into_response(),
        Err(e) => e.into_response(),
    }
}
