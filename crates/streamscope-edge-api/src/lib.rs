// A test sets process variables, which is `unsafe`; the product needs none.
#![cfg_attr(not(test), forbid(unsafe_code))]

//! The admin ⇄ edge wire: the edge-called endpoints, the config body they
//! carry, and the canonical encoding both ends digest it with.

pub mod a2a_owner;
pub mod admit;
pub mod compression;
pub mod config;
pub mod digest;
pub mod ingest;
pub mod replay;
pub mod sync;
