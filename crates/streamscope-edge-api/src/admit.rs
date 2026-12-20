//! `POST /api/v2/edge/admit` — the person an app's token names, for an edge whose
//! configuration does not list them. The edge sends the token and nothing it
//! concluded from it: admin-api verifies it again and derives the organisation,
//! the app and the person itself.

use serde::{Deserialize, Serialize};
use streamscope_core::auth::apps::AppMember;

/// The largest request admin-api reads: one token, and no header a gateway
/// accepts is larger.
pub const ADMIT_REQUEST_MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AdmitRequest {
    /// The access token as the app sent it.
    pub token: String,
}

impl std::fmt::Debug for AdmitRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdmitRequest { token: … }")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdmitResponse {
    /// The person may use the app: a member of its workspace, added now or
    /// before.
    Admitted {
        /// The app the token was found to be for.
        app_id: uuid::Uuid,
        /// Who to serve the request as: `link` (the identifier the account is
        /// linked to), `user_id`, `email`, `display_name` and their own limit.
        #[schema(value_type = Object)]
        member: AppMember,
    },
    /// They may not, and why, in words to show.
    Refused { message: String },
}
