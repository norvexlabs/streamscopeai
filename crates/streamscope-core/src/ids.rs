//! The ids of the things a request names, each a type of its own, and request-id minting.
//!
//! # One type for each thing
//!
//! A user, a workspace and a key are all UUIDs, and a function taking two bare ones
//! compiles with them swapped. Each type here is one kind of id: a function that
//! takes them refuses the wrong one, or the right ones in the wrong order.
//!
//! ```
//! use streamscope_core::ids::{UserId, WorkspaceId};
//! fn member(workspace: WorkspaceId, user: UserId) {}
//! let (workspace, user) = (WorkspaceId::new(uuid::Uuid::nil()), UserId::new(uuid::Uuid::nil()));
//! member(workspace, user);
//! ```
//!
//! ```compile_fail,E0308
//! use streamscope_core::ids::{UserId, WorkspaceId};
//! fn member(workspace: WorkspaceId, user: UserId) {}
//! let (workspace, user) = (WorkspaceId::new(uuid::Uuid::nil()), UserId::new(uuid::Uuid::nil()));
//! member(user, workspace);
//! ```
//!
//! They are written, read and logged exactly as the UUID they hold. `new` is a claim
//! about what the UUID names, so it belongs where the id is read (a row, a
//! credential, a config body), never at a call that asks for one. There is no `From`
//! or `Into`: a conversion that needs no name would let the swap back in.
//!
//! # Request ids
//!
//! Every fact row's `request_id` (LLM, media, analyze, MCP, A2A, web) and the
//! admin plane's correlation id are minted here, as UUIDv7: the leading 48 bits
//! are the Unix time in milliseconds and the process-wide counter after them
//! keeps ids minted by one process strictly increasing. Ids minted close in time
//! therefore land next to each other in every `(tenant_id, request_id, …)` btree,
//! instead of scattering across its leaves as random v4 ids do.
//!
//! The id is an identifier only. No reader derives a time bound from it — the
//! row's own `timestamp` is the partition key — and the ingest accepts any UUID
//! version an edge sends.
//!
//! Its leading hex digits are the mint time, shared by every id minted in the
//! same span (8 digits: ~65 s; 12: ~16 ms), across tenants, so no identifier is
//! ever a slice of one. An id built from a request id for a client — a
//! translated response's or message's id, a minted tool-call id — carries the
//! whole id, through [`client_id`].

use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! id_types {
    ($($(#[$doc:meta])* $name:ident;)*) => {$(
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            pub const fn new(id: Uuid) -> Self {
                Self(id)
            }

            /// The UUID, for a record, a bind or a wire that carries it bare.
            pub const fn uuid(self) -> Uuid {
                self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Display::fmt(&self.0, f)
            }
        }

        // As the UUID prints, so a log line reads the same whichever of the two it is given.
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Debug::fmt(&self.0, f)
            }
        }
    )*};
}

id_types! {
    /// A user of an organisation (`users.id`).
    UserId;
    /// A workspace of an organisation (`workspaces.id`).
    WorkspaceId;
    /// An API key (`api_keys.id`).
    KeyId;
    /// What a request authenticated with: an API key, an app or an MCP token, by its
    /// own id ([`crate::auth::UserContext::credential`]). It keeps two credentials
    /// apart, and is a [`KeyId`] only where it is known to be a key.
    CredentialId;
    /// A profile of any kind (`profiles.id`): tools, guardrail, transform, expert, client access,
    /// skills and MCP.
    ProfileId;
    /// A QoS class of an organisation (`qos_classes.id`).
    QosClassId;
    /// A server that models are reached on (`upstream_servers.id`), never an MCP one.
    ServerId;
    /// An MCP virtual server, the one a client connects to.
    VirtualServerId;
    /// An MCP server behind a virtual one.
    UpstreamId;
    /// Whose stored MCP sign-ins and live MCP state a credential uses: its user's, or a
    /// key's own ([`crate::auth::UserContext::account`]). Never a stand-in for a
    /// [`UserId`]: audit rows and limits name the user.
    McpAccount;
    /// An A2A agent behind the gateway (`a2a_upstream_agents.id`).
    A2aAgentId;
    /// Whose A2A tasks a credential reaches: a service account's user, else its
    /// [`McpAccount`]. The two differ for a service account's key, so neither
    /// stands in for the other.
    A2aAccount;
}

/// Mint a fresh request id (UUIDv7) for a fact row or an admin correlation id.
///
/// Keep every fact mint site on this function: an id minted elsewhere with
/// another version still ingests, but loses the index locality v7 buys.
pub fn mint_request_id() -> Uuid {
    Uuid::now_v7()
}

/// A request id as a client-facing identifier's body: the whole id, without
/// its hyphens (a UUID's simple form). Never shortened — a prefix is the mint
/// time and a short tail too few random bits to stay unique.
pub fn client_id(request_id: &str) -> String {
    request_id.replace('-', "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_written_read_and_logged_as_its_uuid() {
        let raw = Uuid::from_u128(0x1234);
        let id = UserId::new(raw);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, serde_json::to_string(&raw).unwrap());
        assert_eq!(serde_json::from_str::<UserId>(&json).unwrap(), id);
        assert_eq!(format!("{id} {id:?} {:?}", Some(id)), format!("{raw} {raw:?} {:?}", Some(raw)));
        let keyed = std::collections::HashMap::from([(id, 1)]);
        assert_eq!(serde_json::to_string(&keyed).unwrap(), format!("{{\"{raw}\":1}}"));
    }

    /// `Uuid::now_v7` draws from one process-wide context, so ids are
    /// strictly increasing across every thread of a process — never across
    /// processes or replicas.
    #[test]
    fn a_minted_request_id_is_v7_and_strictly_increasing() {
        let ids: Vec<Uuid> = (0..10_000).map(|_| mint_request_id()).collect();
        for id in &ids {
            assert_eq!(id.get_version_num(), 7, "{id} is not a v7 id");
        }
        for pair in ids.windows(2) {
            assert!(
                pair[0] < pair[1],
                "ids minted in sequence must increase: {} then {}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn a_client_id_is_the_whole_request_id() {
        let a = mint_request_id();
        let b = mint_request_id();
        assert_eq!(client_id(&a.to_string()), a.simple().to_string());
        // Two ids minted together share their time prefix, never a client id.
        assert_ne!(client_id(&a.to_string()), client_id(&b.to_string()));
        assert_eq!(client_id("req-1"), "req1");
    }
}
