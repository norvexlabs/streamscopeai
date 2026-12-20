//! Sending sessions to a destination: an OpenTelemetry collector, Phoenix or
//! any product that takes OTLP over HTTP.
//!
//! - [`rules`] — what a workspace's export profile sends where.
//! - [`queue`] — `export_deliveries`: what is to be sent.
//! - [`triggers`] — what puts a session there by itself.
//! - [`build`] — a session as a destination may hold it.
//! - [`send`] — the wire: OTLP protobuf through the guarded client.
//! - [`worker`] — the leader-elected worker that does the sending.
//!
//! Invariants:
//! - **The rules as they stand when a session is sent decide** whether it is
//!   and at which level, not the rules as they stood when it was queued.
//! - **Nothing of a workspace leaves under another's rules**: a session is
//!   read confined to its own workspace, and a session linked to it travels
//!   only where its own workspace's rules send it too.
//! - The Agent workspace, and the expert agent's own sessions, never leave.
//! - No database connection is held while a destination is spoken to.

pub mod build;
pub mod queue;
pub mod rules;
pub mod send;
pub mod triggers;
pub mod worker;
