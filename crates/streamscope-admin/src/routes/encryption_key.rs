//! Where a change of `ENCRYPTION_KEY` stands — `GET
//! /api/v1/admin/global/encryption-key`, for the platform administrator: the
//! last step of the change removes the old key, and with it every value still
//! sealed with it.

use std::sync::Arc;

use axum::{Json, extract::State};
use serde::Serialize;
use streamscope_core::crypto::{ring, Step};
use utoipa::ToSchema;

use crate::AdminState;
use crate::reseal::{self, Tally};
use crate::routes::{ApiError, ApiErrorResponse};

/// The step of a change of `ENCRYPTION_KEY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionKeyStep {
    /// No change is under way.
    None,
    /// The next key is known. The present one is still in use.
    Staged,
    /// The new key is in use. What the previous one encrypted is encrypted again.
    Swapped,
}

impl From<Option<Step>> for EncryptionKeyStep {
    fn from(step: Option<Step>) -> Self {
        match step {
            None => Self::None,
            Some(Step::Staged) => Self::Staged,
            Some(Step::Swapped) => Self::Swapped,
        }
    }
}

/// Where a change of `ENCRYPTION_KEY` stands.
#[derive(Serialize, ToSchema)]
pub struct EncryptionKeyStatus {
    /// The step the change is at. It is finished only from `swapped`.
    pub step: EncryptionKeyStep,
    /// The stored values, counted now. `left` must be 0 before the change is finished.
    pub values: Tally,
}

#[utoipa::path(
    get,
    path = "/encryption-key",
    tag = "Platform",
    responses(
        (status = 200, description = "Where the change stands", body = EncryptionKeyStatus),
        (status = 401, description = "Not signed in", body = ApiErrorResponse),
        (status = 403, description = "Not a platform administrator", body = ApiErrorResponse),
        (status = 500, description = "The stored values could not all be read", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn encryption_key_status(State(state): State<Arc<AdminState>>) -> Result<Json<EncryptionKeyStatus>, ApiError> {
    let ring = ring().ok_or_else(|| ApiError::server_misconfigured("ENCRYPTION_KEY not configured"))?;
    let values = reseal::standing(&state.db, ring)
        .await
        .map_err(|e| {
            tracing::error!("encryption key: count the stored values: {e}");
            ApiError::internal("Failed to read the stored values")
        })?
        .ok_or_else(|| ApiError::internal("Not every stored value could be read"))?;
    Ok(Json(EncryptionKeyStatus { step: ring.step().into(), values }))
}
