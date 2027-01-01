//! Credentials that stay in the customer's own secret store.
//!
//! A credential column holds a reference, `secret://<store>/<path>#<field>`
//! ([`reference`]), in place of a sealed value. The operator declares the stores
//! ([`declared`]); each kind of store is one [`backend::Backend`] under [`kinds`],
//! and nothing outside it knows how a store is asked or what it answers.
//!
//! A value read from a store lives in memory only: never in the database, the
//! configuration body, its copy on disk, a log or an audit row.

pub mod backend;
pub mod cells;
pub mod credential;
pub mod declared;
pub mod http;
pub mod kinds;
pub mod reference;
