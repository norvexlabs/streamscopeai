//! Notifications sent out of the console: to a Slack or Mattermost channel, or
//! to a webhook.
//!
//! [`crate::alerts`] hands a new notification to the channels that take it
//! ([`queue::enqueue`]); [`worker`] sends what waits, all that waits for a
//! channel in one message ([`message`]), over the guarded client ([`send`]).

pub mod message;
pub mod queue;
pub mod send;
pub mod worker;
