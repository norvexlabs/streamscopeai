//! A session as a model reads it, within the room that model has.
//!
//! A caller names the reader and its room, and gets the text and the share of
//! the session it holds. What is kept, cut or left out is decided here, the
//! same whoever asks. No I/O: the caller reads the session and asks the model.

mod decision;
mod llm;
mod select;

pub(super) use llm::one_line;

use super::SessionMeta;
use crate::conversation::ConversationEvent;

/// Who reads the session, and the room it has, in bytes.
pub(super) enum Reader<'a> {
    /// An expert's language model: a described session, its most telling events
    /// first when they do not all fit.
    Llm { about: &'a SessionMeta, budget: usize },
    /// A decision model: the form it was trained on, its middle left out when
    /// it does not fit.
    Decision { limit: usize },
}

#[derive(Debug, PartialEq)]
pub(super) struct SessionText {
    pub text: String,
    /// The share of the session's bytes that `text` holds, 1 when it is whole.
    pub share_read: f32,
}

/// The session `events` tell, as `reader` reads it. `gaps` is how many parts of
/// it are not in the record. `None` when there is nothing to ask this reader: a
/// decision model is asked only about a session somebody asked something in.
pub(super) fn read(events: &[ConversationEvent], gaps: usize, reader: &Reader<'_>) -> Option<SessionText> {
    match reader {
        Reader::Llm { about, budget } => Some(llm::render(about, events, gaps, *budget)),
        Reader::Decision { limit } => decision::render(events, *limit),
    }
}

/// `kept` of `whole` as a share: 1 only when nothing is missing.
#[expect(clippy::cast_precision_loss)]
fn share(kept: usize, whole: usize) -> f32 {
    if kept >= whole { 1.0 } else { ((kept as f64 / whole as f64) as f32).min(1.0 - f32::EPSILON) }
}
