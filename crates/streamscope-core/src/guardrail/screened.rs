//! What the inbound guardrail has screened, and what it did to it.
//!
//! A client resends its whole conversation on every request, so the inbound
//! hop screens only what it has not screened before: a conversation item is
//! recorded here once every check read it to a settled verdict, under the
//! tenant, the settings that decide an inbound verdict ([`fingerprint`]), the
//! client protocol and the item's exact text (`RequestContent::screen_keys`).
//! A verdict of no finding is a fact about its text, held for every
//! conversation of the tenant; one with a finding — an edit, an observe flag —
//! or an incomplete scan is held for the conversation it was found in alone,
//! so the same text in another conversation is screened, and reported, there
//! again. The record keeps what
//! every later request carrying the item must carry again ([`Screened`]): the
//! texts an enforce check wrote into it (a placeholder, a mask) — the client
//! keeps its own original, so an edited item it sends back is edited again
//! from the record, never sent as the client has it — and the badges that say
//! so, or that its scan was incomplete. An item with neither (no finding, or
//! one an observe check only recorded) goes out as sent. An item a detector
//! failed on is not recorded.
//!
//! An item read beside its request (observe holds no request) is a [`Claim`]
//! until its verdict is on the request's row: to every other request it is an
//! item screened, so none reads or reports it again. A claim whose row never
//! came, or whose reading failed, is forgotten, and the next request reads the
//! item; one that came meanwhile says nothing of it. INVARIANT: an item
//! so read is recorded only when a row carries what was found in it.
//!
//! The record is this process's own, bounded in bytes of memory — each entry
//! weighed with what it costs in the cache, not only its text — (the least
//! recently used entry goes first) and forgotten after a day: what it does not
//! hold is screened again — a missing entry costs a scan, never a skipped one.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::GuardrailSettings;
use crate::audit::badge::AuditBadge;

/// How many bytes of memory the record holds, every entry weighed by
/// [`weight`].
const CAPACITY_BYTES: u64 = 64 * 1024 * 1024;

/// What an entry costs the cache beside its key and texts: the cache's own
/// bookkeeping (its entry, value and order records, the shared key) and the
/// record's allocation — about 340 bytes measured under load, rounded up.
const ENTRY_OVERHEAD_BYTES: usize = 384;

/// An entry's weight against [`CAPACITY_BYTES`]: what its key and texts
/// occupy (their allocations, not their lengths: the texts' list and each
/// text) and [`ENTRY_OVERHEAD_BYTES`].
fn weight(key: &String, screened: &Screened) -> u32 {
    let texts: usize = screened.texts.capacity() * std::mem::size_of::<(usize, String)>()
        + screened.texts.iter().map(|(_, t)| t.capacity()).sum::<usize>();
    let badges = screened.badges.capacity() * std::mem::size_of::<AuditBadge>();
    u32::try_from(key.capacity() + texts + badges + ENTRY_OVERHEAD_BYTES).unwrap_or(u32::MAX)
}

/// How long an entry is kept, read or not: a verdict outlives no detector
/// change behind the same settings (a model upgraded at the same endpoint) by
/// more than this.
const LIFETIME: Duration = Duration::from_secs(24 * 3600);

/// What the guardrail did to a screened item, for every later request carrying
/// it to do again.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Screened {
    /// Its messages' texts, by their place among the item's messages, as an
    /// enforce check wrote them; none when it goes out as sent.
    pub texts: Vec<(usize, String)>,
    /// The badges those texts carry, and an incomplete scan's.
    pub badges: Vec<AuditBadge>,
    /// Whether a check found something in it — reported in the conversation
    /// it was found in, so the record holds it for that conversation alone,
    /// even when nothing about it is done again (an observe finding).
    pub found: bool,
    /// Why an enforce check withheld one of its messages, when one did: what
    /// the user wrote before a document or a tool's result.
    pub withheld: Option<super::Withheld>,
    /// Whether what was withheld is what the user wrote.
    pub own: bool,
}

static SCREENED: LazyLock<moka::sync::Cache<String, Arc<Screened>>> = LazyLock::new(|| {
    // Least recently used goes first: a new conversation's items are always
    // taken in, never refused for being seen once.
    moka::sync::Cache::builder()
        .eviction_policy(moka::policy::EvictionPolicy::lru())
        .max_capacity(CAPACITY_BYTES)
        .weigher(|key: &String, screened: &Arc<Screened>| weight(key, screened))
        .time_to_live(LIFETIME)
        .build()
});

/// The settings that decide an inbound verdict, as one key part: a check
/// turned on or off, its mode, its detector, threshold or entities — any of
/// them changed screens everything again. Settings that decide nothing about
/// an inbound verdict (a detection notice, response scanning, the detector's
/// timeout, the web surface's spotlighting and window cap) are not part of it.
/// The model the endpoint last answered with is: another model behind the same
/// URL reads everything again.
pub fn fingerprint(settings: &GuardrailSettings) -> String {
    digest(&("read", deciding(settings), model(settings)))
}

/// The same settings without the model: what a [`Claim`] is held under. The
/// first answer anyone gets names the model, or changes it, and an item being
/// read meanwhile stays claimed.
pub fn claims(settings: &GuardrailSettings) -> String {
    digest(&("claim", deciding(settings)))
}

fn deciding(settings: &GuardrailSettings) -> GuardrailSettings {
    let mut inbound = settings.clone();
    inbound.notify_on_detection = false;
    inbound.timeout_ms = 0;
    inbound.pii.scan_response = false;
    // The other surfaces' own knobs.
    inbound.scan_mcp_results = false;
    inbound.spotlight = false;
    inbound.max_windows_content = 0;
    inbound
}

fn digest(parts: &impl serde::Serialize) -> String {
    let json = serde_json::to_vec(parts).unwrap_or_default();
    hex::encode(&Sha256::digest(&json)[..16])
}

fn model(settings: &GuardrailSettings) -> Option<String> {
    settings.classifier_url.as_deref().and_then(super::check::model_of)
}

/// Whether the settings' classifier has named its model in this process.
pub fn model_known(settings: &GuardrailSettings) -> bool {
    model(settings).is_some()
}

/// One entry's key: the conversation's for a verdict held for it alone, none
/// for one held for the tenant. The protocol is part of it: the same bytes
/// read as different text on two protocols (a part one protocol reads as text,
/// another does not), so a verdict holds for the protocol it was read on alone.
fn entry(tenant: uuid::Uuid, fingerprint: &str, protocol: &str, item_key: &str, conversation: Option<uuid::Uuid>) -> String {
    match conversation {
        Some(c) => format!("{tenant}|{fingerprint}|{protocol}|{item_key}|{c}"),
        None => format!("{tenant}|{fingerprint}|{protocol}|{item_key}"),
    }
}

/// [`entry`] as the cache holds it: no spare capacity.
fn held_entry(tenant: uuid::Uuid, fingerprint: &str, protocol: &str, item_key: &str, conversation: Option<uuid::Uuid>) -> String {
    let mut key = entry(tenant, fingerprint, protocol, item_key, conversation);
    key.shrink_to_fit();
    key
}

/// What was done to this item, screened under these settings for this tenant
/// on this client protocol: in this conversation, or as a fact of its text.
pub fn get(
    tenant: uuid::Uuid,
    fingerprint: &str,
    protocol: &str,
    item_key: &str,
    conversation: Option<uuid::Uuid>,
) -> Option<Arc<Screened>> {
    if conversation.is_some()
        && let Some(found) = SCREENED.get(&entry(tenant, fingerprint, protocol, item_key, conversation))
    {
        return Some(found);
    }
    SCREENED.get(&entry(tenant, fingerprint, protocol, item_key, None))
}

/// Records what was done to an item: as a fact of its text when nothing was
/// found in it, else for this conversation — not at all without one.
/// Answers the entry when what was found is only told: what was written in its
/// place is written again, with its badge, on every later request.
pub fn record(
    tenant: uuid::Uuid,
    fingerprint: &str,
    protocol: &str,
    item_key: &str,
    conversation: Option<uuid::Uuid>,
    screened: Screened,
) -> Option<Reported> {
    let found = screened != Screened::default();
    let held_for = if found { Some(conversation?) } else { None };
    let key = held_entry(tenant, fingerprint, protocol, item_key, held_for);
    let reported = (found && screened.texts.is_empty() && screened.withheld.is_none()).then(|| Reported(key.clone()));
    SCREENED.insert(key, Arc::new(screened));
    reported
}

/// An item recorded with its finding, which changed nothing in it, on the word
/// of the request that is to report it.
#[derive(Debug)]
pub struct Reported(String);

impl Reported {
    /// Its request left no turn to show the finding on: the item is screened,
    /// and reported, again.
    pub fn forget(&self) {
        SCREENED.invalidate(&self.0);
    }
}

/// An item one request is reading, held as screened for its conversation until
/// [`Self::settle`] records its verdict, or until it is released
/// ([`Self::release`], a drop) and the item is read again.
#[derive(Debug)]
pub struct Claim {
    tenant: uuid::Uuid,
    protocol: &'static str,
    item_key: String,
    conversation: uuid::Uuid,
    /// The entry, and what this claim put there.
    key: String,
    held: Arc<Screened>,
}

/// Claims an item for the request about to read it, under its settings'
/// [`claims`]; `so_far` is what the request already did to it, for the next one
/// to do again. `None` when another request has it. A verdict is recorded
/// before its claim goes, so a request that claims an item looks for one again.
pub fn claim(
    tenant: uuid::Uuid,
    claims: &str,
    protocol: &'static str,
    item_key: &str,
    conversation: uuid::Uuid,
    so_far: Screened,
) -> Option<Claim> {
    let key = held_entry(tenant, claims, protocol, item_key, Some(conversation));
    let held = Arc::new(so_far);
    SCREENED.entry_by_ref(&key).or_insert(held.clone()).is_fresh().then(|| Claim {
        tenant,
        protocol,
        item_key: item_key.to_string(),
        conversation,
        key,
        held,
    })
}

impl Claim {
    /// Records the item's verdict, under the settings' `fingerprint` once it
    /// was read. `None`: it was not read, and is forgotten.
    pub fn settle(&self, fingerprint: &str, verdict: Option<Screened>) {
        if let Some(verdict) = verdict {
            // Before the claim goes: no request finds the item unread between.
            record(self.tenant, fingerprint, self.protocol, &self.item_key, Some(self.conversation), verdict);
        }
        self.release();
    }

    /// Gives the item up: the next request reads it.
    pub fn release(&self) {
        use moka::ops::compute::Op;
        // Only what this claim put there: the item may be another's by now.
        SCREENED.entry_by_ref(&self.key).and_compute_with(|entry| match entry {
            Some(entry) if Arc::ptr_eq(entry.value(), &self.held) => Op::Remove,
            _ => Op::Nop,
        });
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_claim_is_screened_to_others_and_gone_with_its_request() {
        let (tenant, conversation) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let claimed = |masked: &Screened| claim(tenant, "c", "anthropic", "k", conversation, masked.clone());
        let held = || get(tenant, "c", "anthropic", "k", Some(conversation));
        let read = || get(tenant, "f", "anthropic", "k", Some(conversation));
        let masked = Screened { texts: vec![(0, "[REDACTED]".into())], ..Default::default() };

        let first = claimed(&masked).expect("free");
        assert!(claimed(&masked).is_none(), "one request reads it");
        assert_eq!(held().as_deref(), Some(&masked), "the next request writes the mask again");
        assert!(get(tenant, "c", "anthropic", "k", Some(uuid::Uuid::new_v4())).is_none(), "another conversation reads it");
        drop(first);
        assert!(held().is_none(), "no row came: it is read again");

        // Its verdict takes its place.
        let found = Screened { found: true, ..masked.clone() };
        claimed(&masked).expect("free").settle("f", Some(found.clone()));
        assert!(held().is_none());
        assert_eq!(read().as_deref(), Some(&found));
        SCREENED.invalidate(&held_entry(tenant, "f", "anthropic", "k", Some(conversation)));

        // Clean text is a fact for the whole tenant; what was not read is not.
        claimed(&Screened::default()).expect("free").settle("f", Some(Screened::default()));
        assert_eq!(get(tenant, "f", "anthropic", "k", None).as_deref(), Some(&Screened::default()));
        SCREENED.invalidate(&held_entry(tenant, "f", "anthropic", "k", None));
        claimed(&masked).expect("free").settle("f", None);
        assert!(held().is_none() && read().is_none());

        // What a failed request reported is reported again.
        assert!(record(tenant, "f4", "anthropic", "k", Some(conversation), found.clone()).is_none(), "a mask is kept");
        let told = Screened { found: true, ..Default::default() };
        let reported = record(tenant, "f4", "anthropic", "k", Some(conversation), told).expect("a finding");
        let under = |f: &str| get(tenant, f, "anthropic", "k", Some(conversation)).is_some();
        assert!(under("f4"));
        reported.forget();
        assert!(!under("f4"));
        assert!(record(tenant, "f4", "anthropic", "k", Some(conversation), Screened::default()).is_none());

        // An old claim leaves a newer one alone.
        let old = claimed(&masked).expect("free");
        SCREENED.invalidate(&old.key);
        let new = claimed(&masked).expect("free");
        drop(old);
        assert!(held().is_some());
        drop(new);
        assert!(held().is_none());
    }

    #[test]
    fn another_model_behind_the_same_url_is_another_check() {
        let url = "http://fingerprint-model.test:8000";
        let settings = GuardrailSettings { classifier_url: Some(format!("{url}/")), ..Default::default() };
        let serve = |model: &str| {
            crate::guardrail::check::answered_with(url, model.to_string());
            (fingerprint(&settings), claims(&settings))
        };
        let (small, claims) = serve("small@1");
        assert_eq!(small, serve("small@1").0, "the same model keeps what was read");
        assert_ne!(small, serve("small@2").0, "a new revision reads again");
        assert_ne!(small, serve("base@1").0);
        assert_eq!(claims, serve("base@1").1, "what is being read stays claimed");
    }

    #[test]
    fn an_entry_weighs_what_it_occupies_not_only_its_text() {
        let key = held_entry(uuid::Uuid::nil(), "f", "anthropic", "k", Some(uuid::Uuid::nil()));
        assert_eq!(key.capacity(), key.len(), "a held key keeps no spare capacity");
        let plain = weight(&key, &Screened::default()) as usize;
        assert_eq!(plain, key.capacity() + ENTRY_OVERHEAD_BYTES);
        // Every byte an edit keeps counts, at its allocation.
        let mut text = String::with_capacity(1000);
        text.push_str("[REDACTED]");
        let edited = Screened { texts: vec![(0, text)], badges: Vec::new(), found: true, ..Default::default() };
        assert_eq!(weight(&key, &edited) as usize, plain + edited.texts.capacity() * std::mem::size_of::<(usize, String)>() + 1000);
    }
}
