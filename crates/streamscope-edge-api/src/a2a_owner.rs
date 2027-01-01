//! `POST /api/v2/edge/a2a-owner`: whose the tasks and contexts of an A2A agent
//! are. The edge asks before it sends a call that names one, and records a new one
//! before its caller sees it.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The most ids one request names: a page of a task list and what comes with it.
pub const OWNER_MAX_IDS: usize = 256;

/// The largest request admin-api reads: [`OWNER_MAX_IDS`] ids at about 120 bytes each.
pub const OWNER_REQUEST_MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OwnedKind {
    Task,
    Context,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct OwnedId {
    pub kind: OwnedKind,
    /// SHA-256 of the id, in hexadecimal: the agent chooses the id, and its length.
    pub id_key: String,
    /// Whether it becomes the caller's when nobody has it. All of a request do or none:
    /// only where every id of the request is then the caller's.
    pub claim: bool,
    /// Whether the client chose it, not the agent. It is then the caller's only where no
    /// one else has it at any agent of the organisation: an agent may have two addresses.
    pub named: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct OwnerRequest {
    pub tenant_id: uuid::Uuid,
    pub agent_id: uuid::Uuid,
    /// The key of the address this call goes to, in hexadecimal; the agent may have left it since.
    pub agent_key: String,
    /// The caller: an account, in the workspace of its key.
    pub workspace_id: uuid::Uuid,
    pub account_id: uuid::Uuid,
    /// None: whether anyone can say.
    pub ids: Vec<OwnedId>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct OwnerResponse {
    /// For each id asked about, in order, whether it is the caller's. An id nobody
    /// has and another's read the same.
    pub owned: Vec<bool>,
}
