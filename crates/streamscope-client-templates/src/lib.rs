//! Client-config template system shared by the admin server and the
//! `ssai` CLI: the profile/template wire types and the pure
//! Handlebars-based render engine with per-format escaping and post-render
//! validation. No I/O, no async, no server dependencies — the server builds
//! the placeholder map (DB/auth/key-mint entangled) and the web quickstart or
//! the CLI render with the exact same code.
//!
//! [`destination`] is the other half of what the CLI is provisioned with: the
//! entry syntax of a tenant's destination lists and the matcher the sandbox
//! guard applies (and the server's Web filter), and [`network_profile`] the
//! named sandbox network profiles built from those lists. [`trust`] is what a
//! workspace says of skills and local MCP servers, and the hash of a skill.

// A test sets process variables, which is `unsafe`; the product needs none.
#![cfg_attr(not(test), forbid(unsafe_code))]

pub mod blocked;
pub mod companions;
pub mod destination;
pub mod fixture;
pub mod network_profile;
pub mod render;
pub mod run_mcp;
pub mod sandbox_image;
pub mod skill;
pub mod trust;
pub mod types;

pub use companions::{companion_files, CompanionFile};
pub use render::{
    local_command_line, mcp_client_header_placeholder, mcp_header_item, mcp_local_server_item, render, RenderError, Value, API_KEY_PLACEHOLDER, MCP_ITEM_ENABLED, PROJECT_SCOPE, YAML_STRING_HELPER,
    UPSTREAM_API_KEY_PLACEHOLDER,
};
pub use run_mcp::{given_servers, gives_all};
pub use types::{
    default_llm_template_index, composite_identity, keyed_entry_identity, scalar_identity, string_entry_identity, ClientProfile, ClientProfileTemplate, CompanionTemplate, companion_project_path,
    KeyDelivery, LocalMcpForm, McpAuthMode, McpDisabledForm, TemplateFormat, TemplateKind, STRING_ENTRIES,
    bare_host_error, ChannelId, DirectHost, KnownDestination, VendorTraffic, VENDOR_URL_PREFIX,
};
