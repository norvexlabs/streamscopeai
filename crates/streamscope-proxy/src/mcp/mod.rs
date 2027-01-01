//! MCP gateway — transport, virtualization, and multiplexer.
//!
//! Layout:
//! - [`jsonrpc`] — JSON-RPC 2.0 framing, error codes, scope classification.
//! - [`virtualize`] — namespace prefix strip-and-stamp, capability merging,
//!   per-route filter logic. Resource URIs are virtualized statelessly via
//!   `streamscope_core::mcp::tokens` (`stsmcp://<prefix>/<b64>`) so any proxy
//!   replica can decode without consulting per-session state.
//! - [`upstream`] — outbound HTTP client to upstream MCP servers.
//! - [`handler`] — Axum entry point + dispatcher. Mounted at
//!   `/mcp/<slug>` in `main.rs`.
//!
//! The multiplexer streams `tools/call` responses and passes through
//! server-initiated `sampling/createMessage` and `elicitation/create`, plus
//! `notifications/message` log forwarding. The reverse path (the agent's
//! response to a server-initiated request) is routed back to the originating
//! upstream via [`session::McpSessionMap`].

mod arguments;
mod ask;
pub mod cache;
pub mod event_bus;
pub mod handler;
pub mod jsonrpc;
pub mod left_row;
pub mod legacy_sse;
pub mod modern;
pub mod multiplex;
pub mod oauth;
pub mod policy;
pub mod run_code;
pub mod sampling;
mod screen;
mod screen_lists;
mod send;
pub mod session;
pub mod spec_oauth;
pub mod sse_seq;
mod stream_access;
pub mod tool_search;
pub mod upstream;
pub mod upstream_auth;
pub mod upstream_listen;
pub mod virtual_servers;
pub mod virtualize;

pub use handler::{McpAppState, McpRouterState, mcp_fwd_handler, mcp_handler};
pub use handler::{mcp_delete_handler, mcp_fwd_delete_handler, mcp_fwd_get_handler, mcp_get_handler};
