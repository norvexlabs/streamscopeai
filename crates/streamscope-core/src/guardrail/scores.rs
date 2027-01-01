//! One reading for one text, however often it crosses the gateway.
//!
//! The same text comes by more than once: a tool's result goes to the client as
//! the answer to its MCP call, then comes back in the client's next model
//! request. [`read_once`] stands before every call to a detector made for a
//! user's request: a text the same detector has read whole for the tenant is
//! not sent again, and one another scan is reading at this moment is waited
//! for. What is shared is the reading alone. What was *done* about an item of a
//! conversation is [`super::screened`]'s, and neither answers for the other.
//!
//! INVARIANT: only the exact text matches. A client that adds a line to a
//! result, or cuts it, sends another text, and all of it is read: leaving out a
//! part read before would let an instruction written across the join pass.
//!
//! Only a verdict over a whole text is kept. A text left unread, or read in
//! part, is read again by whoever holds it next.
//!
//! What is asked is part of what was read: a text has one reading for each
//! question, and only those it does not have are asked. An answer that was
//! remembered names the call that gave it ([`Decision`]).
//!
//! A finding is reported where it is found first. A text flagged as a tool's
//! result is on the row of the call that brought it; [`ScanResult::repeat`]
//! says so to the model request of the same user that carries it again. Many
//! clients send a result back inside something of their own, or cut: such a
//! text is another text, and is read — but it repeats a result when it holds
//! that result's beginning and is hardly longer ([`ToolText::is_in`]); a
//! longer one brings something else, and is a finding. In observe a result
//! leaves before its verdict, so its reading is announced ([`ToolReading`])
//! and waited for. What repeats is a finding of the same kind: a text one
//! detector flagged is still a first finding for another check.
//! All that decides only what is *counted*, never what is read
//! or withheld.
//!
//! The record is this process's own and bounded; what it does not hold is read
//! again — a missing entry costs a reading, never skips one.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::watch;

use super::checks::CheckKind;
use super::classifier::{ByModel, ClassifierConfig, GuardrailCategory, GuardrailError, Round, ScanResult, Verdict, Who};
use super::question::{Decision, Item, Reader};
use super::scan::GuardrailSurface;
use crate::config::TenantId;
use crate::ids::UserId;

/// How many readings are kept, a few hundred bytes each.
const MOST_READINGS: u64 = 50_000;

/// How many users' tool results are kept — those flagged, and those being read
/// — how many of each, and how much of a text: its beginning, which a client
/// that cuts a long result keeps.
const MOST_USERS: u64 = 2_000;
const MOST_RESULTS_OF_A_USER: usize = 32;
const BEGINNING_BYTES: usize = 1024;

/// A shorter text is met inside others by chance: it is only itself.
const LEAST_BEGINNING_BYTES: usize = 24;

/// How much a client writes around a result: a status line, a JSON block, a
/// note that says it was cut and where the rest is.
const MOST_AROUND_BYTES: usize = 512;

/// How long a reading is kept: as [`super::screened`]'s, a model changed behind
/// an endpoint that does not name it is met by then.
const LIFETIME: Duration = Duration::from_secs(24 * 3600);

type Key = [u8; 32];

#[derive(Clone)]
enum Reading {
    /// By a reading only a row waits for ([`Reader::unhurried`]), or not.
    Underway { unhurried: bool },
    Whole(Verdict, Option<Decision>),
    /// Not read, or not to its end.
    Unread,
}

type Slot = Arc<watch::Sender<Reading>>;

static READINGS: LazyLock<moka::sync::Cache<Key, Slot>> = LazyLock::new(|| kept(MOST_READINGS));

/// A tool's result: how it began and how long it was, plain and as a JSON
/// string (its two quotes left out), and whether each check that reads it
/// flagged it (`None` while it is read).
struct ToolText {
    begun: String,
    bytes: usize,
    quoted_bytes: usize,
    flagged: watch::Sender<Flagged>,
}

type Flagged = Vec<(CheckKind, Option<bool>)>;

fn is_flagged(by: &[(CheckKind, Option<bool>)], kind: CheckKind) -> bool {
    by.contains(&(kind, Some(true)))
}

impl ToolText {
    /// The checks that flagged it.
    fn found(&self) -> Vec<CheckKind> {
        self.flagged.borrow().iter().filter(|(_, flagged)| *flagged == Some(true)).map(|(kind, _)| *kind).collect()
    }

    /// Whether `other` is the same text, read to its end.
    fn is_read_as(&self, other: &Self) -> bool {
        self.begun == other.begun && self.bytes == other.bytes && self.flagged.borrow().iter().all(|(_, flagged)| flagged.is_some())
    }

    /// Whether `text` is this result sent back, wrapped or cut.
    fn is_in(&self, text: &str) -> bool {
        if self.begun.len() < LEAST_BEGINNING_BYTES {
            return text.trim() == self.begun;
        }
        (text.len() <= self.bytes + MOST_AROUND_BYTES && text.contains(&self.begun))
            || (text.len() <= self.quoted_bytes + MOST_AROUND_BYTES
                && serde_json::to_string(&self.begun).is_ok_and(|quoted| text.contains(&quoted[1..quoted.len() - 1])))
    }
}

type ToolTexts = Arc<Mutex<VecDeque<Arc<ToolText>>>>;

static TOOL_TEXTS: LazyLock<moka::sync::Cache<(TenantId, UserId), ToolTexts>> = LazyLock::new(|| kept(MOST_USERS));

fn lock(texts: &ToolTexts) -> std::sync::MutexGuard<'_, VecDeque<Arc<ToolText>>> {
    texts.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A tool's result being read for a user, by one check or several. Dropped, what
/// is not settled — the reading was given up — is no finding, and no one waits
/// for it.
pub struct ToolReading {
    of_user: ToolTexts,
    text: Arc<ToolText>,
}

impl ToolReading {
    /// `kinds`: what it is read for.
    pub fn announce(reader: &Reader, text: &str, kinds: impl IntoIterator<Item = CheckKind>) -> Self {
        let trimmed = text.trim();
        let held = Arc::new(ToolText {
            begun: trimmed[..trimmed.floor_char_boundary(BEGINNING_BYTES)].to_string(),
            bytes: text.len(),
            quoted_bytes: serde_json::to_string(text).map_or(text.len(), |quoted| quoted.len() - 2),
            flagged: watch::Sender::new(kinds.into_iter().map(|kind| (kind, None)).collect()),
        });
        let of_user = TOOL_TEXTS.get_with(reader.person(), ToolTexts::default);
        {
            let mut texts = lock(&of_user);
            if texts.len() == MOST_RESULTS_OF_A_USER {
                texts.pop_front();
            }
            texts.push_back(held.clone());
        }
        Self { of_user, text: held }
    }

    /// One check has read it: `flagged` says a row holds its finding, the
    /// call's own or an earlier one.
    pub fn settle(&self, kind: CheckKind, flagged: bool) {
        self.text.flagged.send_modify(|by| by.iter_mut().filter(|(k, _)| *k == kind).for_each(|(_, f)| *f = Some(flagged)));
    }
}

impl Drop for ToolReading {
    fn drop(&mut self) {
        let mut texts = lock(&self.of_user);
        let found = self.text.found();
        // One entry for a result however often it comes, none for a clean one.
        let replaces = |t: &Arc<ToolText>| !found.is_empty() && !Arc::ptr_eq(t, &self.text) && t.is_read_as(&self.text);
        let before: Vec<CheckKind> = texts.iter().filter(|t| replaces(t)).flat_map(|t| t.found()).collect();
        texts.retain(|t| if Arc::ptr_eq(t, &self.text) { !found.is_empty() } else { !replaces(t) });
        drop(texts);
        self.text.flagged.send_modify(|by| {
            for kind in before {
                by.retain(|(k, _)| *k != kind);
                by.push((kind, Some(true)));
            }
            by.iter_mut().for_each(|(_, flagged)| *flagged = Some(flagged.unwrap_or(false)));
        });
    }
}

/// A record of this process: bounded, the least recently used going first, each
/// entry for [`LIFETIME`].
pub(super) fn kept<K, V>(most: u64) -> moka::sync::Cache<K, V>
where
    K: std::hash::Hash + Eq + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    moka::sync::Cache::builder()
        .eviction_policy(moka::policy::EvictionPolicy::lru())
        .max_capacity(most)
        .time_to_live(LIFETIME)
        .build()
}

/// What makes two readings of one text the same: the tenant, and everything
/// that decides the verdict of who reads. For a decision model that is the alias
/// and what serves it now; the question and its limit are each text's
/// ([`key`]).
fn reads(tenant: TenantId, who: &Who) -> Sha256 {
    match who {
        Who::Classifier(cfg) => detector(tenant, cfg),
        Who::Model(ByModel { alias, judge, .. }) => {
            let mut h = Sha256::new();
            let served = judge.as_ref().zip(alias.as_deref()).map(|(judge, alias)| judge.served_by(alias));
            for part in ["model", &tenant.to_string(), alias.as_deref().unwrap_or_default(), &served.unwrap_or_default()] {
                h.update((part.len() as u64).to_le_bytes());
                h.update(part);
            }
            h
        }
    }
}

/// Everything that decides a detector's verdict — which detector it is and at which
/// revision, its protocol, address, threshold and credential (a hosted
/// detector's policy may hang on it), the model asked for, and the one its
/// address last answered with.
fn detector(tenant: TenantId, cfg: &ClassifierConfig) -> Sha256 {
    let mut h = Sha256::new();
    let mut part = |bytes: &[u8]| {
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    };
    part(tenant.uuid().as_bytes());
    part(cfg.detector.as_bytes());
    part(&cfg.revision.to_le_bytes());
    part(format!("{:?}", cfg.protocol).as_bytes());
    part(cfg.url.as_bytes());
    part(&cfg.threshold.to_le_bytes());
    part(cfg.credential.get().map(|c| c.fingerprint).unwrap_or_default().as_slice());
    // Asked for no model, and for one with no name, are not the same.
    part(&[u8::from(cfg.model.is_some())]);
    part(cfg.model.as_deref().unwrap_or_default().as_bytes());
    part(super::check::model_of(&cfg.url, cfg.model.as_deref()).unwrap_or_default().as_bytes());
    h
}

/// One reading: the text, and what is asked about it. A decision model is asked
/// something about every text and no detector is, so the two parts of a question,
/// of a fixed length, are never read as a text's.
fn key(reads: &Sha256, item: &Item<'_>) -> Key {
    let mut h = reads.clone();
    if let Some(question) = item.question {
        h.update(question.wording().decides());
    }
    h.chain_update(item.text.as_bytes()).finalize().into()
}

/// Whether `text` is a tool's result this user's call was flagged for by the
/// same `kind` of check, sent back. One still being read is waited for until `deadline`,
/// by a reading that only a row waits for: what a check withholds is read before its
/// client has it, so a request would wait here for what only records.
async fn is_reported(reader: &Reader, text: &str, kind: CheckKind, deadline: tokio::time::Instant) -> bool {
    let Some(of_user) = TOOL_TEXTS.get(&reader.person()) else { return false };
    let held: Vec<Arc<ToolText>> = lock(&of_user).iter().filter(|t| t.is_in(text)).cloned().collect();
    if held.iter().any(|t| is_flagged(&t.flagged.borrow(), kind)) {
        return true;
    }
    if reader.is_waited_for() {
        return false;
    }
    for t in held {
        let mut reading = t.flagged.subscribe();
        let settled = reading.wait_for(|by| !by.contains(&(kind, None)));
        if let Ok(Ok(by)) = tokio::time::timeout_at(deadline, settled).await
            && is_flagged(&by, kind)
        {
            return true;
        }
    }
    false
}

/// The readings this scan does itself. Dropped before they are settled — the
/// request was cancelled — they are given back as unread, so no one waits for
/// a reading nobody does.
struct Own(Vec<(Key, Slot)>);

impl Own {
    fn settle(&mut self, at: usize, reading: Reading) {
        let (key, slot) = &self.0[at];
        // A hurried scan may have put its own reading in this one's place.
        let kept = READINGS.get(key);
        let is_kept = kept.as_ref().is_some_and(|kept| Arc::ptr_eq(kept, slot));
        match (&reading, kept) {
            // The other one answered here meanwhile, and its answer stays.
            (Reading::Unread, _) if matches!(*slot.borrow(), Reading::Whole(..)) => return,
            (Reading::Unread, _) if is_kept => READINGS.invalidate(key),
            (Reading::Whole(..), None) => READINGS.insert(*key, slot.clone()),
            // Who waits for the hurried one has this answer, should that one have none.
            (Reading::Whole(..), Some(other)) if !is_kept => {
                other.send_if_modified(|held| {
                    let open = matches!(held, Reading::Underway { .. });
                    if open {
                        *held = reading.clone();
                    }
                    open
                });
            }
            _ => {}
        }
        slot.send_replace(reading);
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        for at in 0..self.0.len() {
            if matches!(*self.0[at].1.borrow(), Reading::Underway { .. }) {
                self.settle(at, Reading::Unread);
            }
        }
    }
}

/// Where a text's verdict comes from: this scan's own reading (its place in
/// what is sent), or another's.
enum From {
    Sent(usize),
    Other(Slot),
}

/// Scan `items` through `read`, sending it only those not read before: each
/// text once for each question, in order. What another scan is reading is waited for until this
/// scan's deadline, and read here when that one could not, or may take longer than
/// this scan has.
pub(super) async fn read_once<'a, F>(
    who: &Who,
    items: &[Item<'a>],
    surface: GuardrailSurface,
    reader: &Reader,
    read: impl Fn(Vec<Item<'a>>) -> F,
) -> Result<Round, GuardrailError>
where
    F: Future<Output = Result<Round, GuardrailError>>,
{
    let before = reads(reader.tenant, who);
    let mut own = Own(Vec::new());
    let mut sent: Vec<Item<'a>> = Vec::new();
    let mut placed: HashMap<Key, usize> = HashMap::new();
    let mut from: Vec<From> = Vec::with_capacity(items.len());
    for item in items {
        let key = key(&before, item);
        if let Some(at) = placed.get(&key) {
            from.push(From::Sent(*at));
            continue;
        }
        let mine = || Arc::new(watch::Sender::new(Reading::Underway { unhurried: reader.is_unhurried() }));
        let entry = READINGS.entry(key).or_insert_with(mine);
        let mut fresh = entry.is_fresh();
        let mut slot = entry.into_value();
        // INVARIANT: what a request waits for never waits for a reading that only
        // a row waits for.
        if !fresh && !reader.is_unhurried() && matches!(*slot.borrow(), Reading::Underway { unhurried: true }) {
            slot = mine();
            READINGS.insert(key, slot.clone());
            fresh = true;
        }
        if fresh {
            placed.insert(key, sent.len());
            from.push(From::Sent(sent.len()));
            sent.push(*item);
            own.0.push((key, slot));
        } else {
            from.push(From::Other(slot));
        }
    }

    let mut round = if sent.is_empty() { Round::default() } else { read(sent.clone()).await? };
    let after = reads(reader.tenant, who);
    let changed = before.clone().finalize() != after.clone().finalize();
    for (at, result) in round.results.iter().enumerate() {
        own.settle(at, if result.fully_scanned { Reading::Whole(result.verdict.clone(), result.decision.clone()) } else { Reading::Unread });
    }
    if changed {
        // The detector named its model, or another one: what it read is that
        // model's.
        for (i, item) in items.iter().enumerate() {
            if let From::Sent(at) = &from[i]
                && round.results.get(*at).is_some_and(|r| r.fully_scanned)
            {
                READINGS.invalidate(&own.0[*at].0);
                READINGS.insert(key(&after, item), own.0[*at].1.clone());
            }
        }
    }

    // What another scan read, or left to be read here.
    let mut left: Vec<usize> = Vec::new();
    let mut others: HashMap<usize, (ScanResult, Option<GuardrailError>)> = HashMap::new();
    for (i, from) in from.iter().enumerate() {
        let From::Other(slot) = from else { continue };
        let mut waited = slot.subscribe();
        let reading = tokio::time::timeout_at(who.deadline(), waited.wait_for(|r| !matches!(r, Reading::Underway { .. }))).await;
        match reading {
            Ok(Ok(reading)) => match &*reading {
                Reading::Whole(verdict, decision) => {
                    let result = ScanResult { verdict: verdict.clone(), fully_scanned: true, repeat: false, decision: decision.clone() };
                    others.insert(i, (result, None));
                }
                Reading::Underway { .. } | Reading::Unread => left.push(i),
            },
            Ok(Err(_)) => left.push(i),
            Err(_) => {
                let late = who.late();
                round.failure.get_or_insert_with(|| late.clone());
                others.insert(i, (unread(), Some(late)));
            }
        }
    }
    if !left.is_empty() {
        match read(left.iter().map(|i| items[*i]).collect()).await {
            Ok(again) => {
                if round.failure.is_none() {
                    round.failure = again.failure;
                }
                let mut causes = again.cut_short.into_iter();
                for (i, result) in left.into_iter().zip(again.results) {
                    others.insert(i, (result, causes.next().flatten()));
                }
            }
            Err(e) => {
                round.failure.get_or_insert_with(|| e.clone());
                for i in left {
                    others.insert(i, (unread(), Some(e.clone())));
                }
            }
        }
    }

    let mut results = Vec::with_capacity(items.len());
    let mut cut_short = Vec::with_capacity(items.len());
    for (i, from) in from.iter().enumerate() {
        let (mut result, cause) = match from {
            From::Sent(at) => (
                round.results.get(*at).cloned().unwrap_or_else(unread),
                round.cut_short.get(*at).cloned().flatten(),
            ),
            From::Other(_) => others.remove(&i).unwrap_or_else(|| (unread(), None)),
        };
        if result.verdict.flagged && surface.carries_tool_results() {
            result.repeat = is_reported(reader, items[i].text, items[i].kind, who.deadline()).await;
        }
        results.push(result);
        cut_short.push(cause);
    }
    Ok(Round { results, failure: round.failure, cut_short })
}

fn unread() -> ScanResult {
    ScanResult { verdict: Verdict::clean(GuardrailCategory::PromptInjection), fully_scanned: false, repeat: false, decision: None }
}

/// A reading a test holds, and answers when it wants: a scan of the same text
/// under the same settings waits for it, and nothing is sent.
#[cfg(test)]
pub(crate) struct HeldReading(Slot, GuardrailCategory);

#[cfg(test)]
impl HeldReading {
    pub(crate) fn of(tenant: TenantId, settings: &super::settings::GuardrailSettings, text: &str) -> Self {
        Self::with(tenant, &settings.a_detector().expect("a detector"), text)
    }

    /// A text that one detector of several reads.
    pub(crate) fn with(tenant: TenantId, cfg: &ClassifierConfig, text: &str) -> Self {
        let slot: Slot = Arc::new(watch::Sender::new(Reading::Underway { unhurried: false }));
        READINGS.insert(key(&detector(tenant, cfg), &Item { text, kind: CheckKind::Classifier(cfg.detector), question: None }), slot.clone());
        Self(slot, GuardrailCategory::PromptInjection)
    }

    /// What the question of `check` is asked about a text, for `reader`.
    pub(crate) fn of_check(reader: &Reader, check: &super::DetectorCheck, text: &str) -> Self {
        let slot: Slot = Arc::new(watch::Sender::new(Reading::Underway { unhurried: false }));
        let reads = reads(reader.tenant, &check.who(reader, tokio::time::Instant::now()));
        READINGS.insert(key(&reads, &Item { text, kind: check.kind(), question: Some(check.question().expect("a question's check")) }), slot.clone());
        Self(slot, GuardrailCategory::Policy)
    }

    /// The detector at `url` answers, naming its model.
    pub(crate) fn names_its_model(url: &str, model: &str) {
        super::check::answered_with(url, None, model.to_string());
    }

    /// How many scans wait for it.
    pub(crate) fn waited_for(&self) -> usize {
        self.0.receiver_count()
    }

    pub(crate) fn answer(&self, flagged: bool) {
        let confidence = if flagged { 0.99 } else { 0.01 };
        self.0.send_replace(Reading::Whole(Verdict { category: self.1, confidence, flagged }, None));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use uuid::Uuid;

    use super::*;
    use crate::guardrail::question::{testing::Scripted, Question, StoredQuestion};
    use crate::guardrail::settings::fixture;

    fn cfg(url: &str) -> ClassifierConfig {
        fixture::at(&format!("http://{url}.test")).config()
    }

    fn someone() -> Reader {
        Reader::new(TenantId::from_credential(Uuid::new_v4()), UserId::new(Uuid::new_v4()))
    }

    /// A detector that flags a text holding `attack`, reads nothing of one
    /// holding `late`, and notes what it was sent.
    #[derive(Default)]
    struct Classifier {
        seen: Mutex<Vec<String>>,
        slow: Option<Duration>,
    }

    impl Classifier {
        async fn read(&self, items: Vec<Item<'_>>) -> Result<Round, GuardrailError> {
            let texts: Vec<&str> = items.iter().map(|item| item.text).collect();
            self.seen.lock().unwrap().extend(texts.iter().map(|t| t.to_string()));
            if let Some(slow) = self.slow {
                tokio::time::sleep(slow).await;
            }
            let results = texts
                .iter()
                .map(|t| ScanResult {
                    verdict: Verdict {
                        category: GuardrailCategory::PromptInjection,
                        confidence: if t.contains("attack") { 0.99 } else { 0.01 },
                        flagged: t.contains("attack"),
                    },
                    fully_scanned: !t.contains("late"),
                    repeat: false,
                    decision: None,
                })
                .collect();
            let cut_short = texts.iter().map(|t| t.contains("late").then_some(GuardrailError::OutOfTime)).collect();
            Ok(Round { results, failure: None, cut_short })
        }

        async fn scan(&self, cfg: &ClassifierConfig, texts: &[&str], surface: GuardrailSurface, reader: &Reader) -> Round {
            self.scan_items(&Who::Classifier(cfg.clone()), &plain(texts), surface, reader).await
        }

        /// As a scan does it: a tool's result is announced, then settled.
        async fn scan_items(&self, who: &Who, items: &[Item<'_>], surface: GuardrailSurface, reader: &Reader) -> Round {
            let announce = |item: &Item<'_>| surface.is_tool_result().then(|| ToolReading::announce(reader, item.text, [item.kind]));
            let announced: Vec<Option<ToolReading>> = items.iter().map(announce).collect();
            let round = read_once(who, items, surface, reader, |t| self.read(t)).await.unwrap();
            for ((reading, item), result) in announced.iter().zip(items).zip(&round.results) {
                if let Some(reading) = reading {
                    reading.settle(item.kind, result.verdict.flagged);
                }
            }
            round
        }

        fn seen(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    fn plain<'a>(texts: &[&'a str]) -> Vec<Item<'a>> {
        texts.iter().map(|text| Item { text, kind: fixture::INJECTION, question: None }).collect()
    }

    fn question(id: u128, instructions: &str, flag_from: f32) -> Question {
        Question::open(&StoredQuestion { id: Uuid::from_u128(id), instructions: instructions.into(), criteria: serde_json::json!({ "problem_from": flag_from }), ..fixture::question(id) })
    }

    fn about<'a>(text: &'a str, questions: &[&'a Question]) -> Vec<Item<'a>> {
        questions.iter().map(|question| Item { text, kind: question.kind(), question: Some(question) }).collect()
    }

    /// The model `alias`, asked by `judge`.
    fn by(judge: &Arc<Scripted>, alias: &str) -> Who {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        Who::Model(ByModel { alias: Some(alias.into()), judge: Some(judge.clone()), within: Duration::from_secs(5), deadline })
    }

    use GuardrailSurface::{Inbound, McpResult};

    #[tokio::test]
    async fn only_the_questions_a_text_was_not_asked_are_sent() {
        let (judge, me, d) = (Scripted::new(|_, _, _| Ok(0.0)), &someone(), Classifier::default());
        let who = by(&judge, "decider");
        let (one, two, three) = (question(1, "Is it one?", 0.5), question(2, "Is it two?", 0.5), question(3, "Is it three?", 0.5));
        d.scan_items(&who, &about("fine", &[&one, &two, &three]), Inbound, me).await;
        assert_eq!(d.seen(), 3);
        let four = question(4, "Is it four?", 0.5);
        d.scan_items(&who, &about("fine", &[&one, &two, &three, &four]), Inbound, me).await;
        assert_eq!(d.seen(), 4, "only the new one");
        // Another wording, and another limit, are other questions; the same one
        // of another question is not.
        d.scan_items(&who, &about("fine", &[&question(1, "Is it one, really?", 0.5)]), Inbound, me).await;
        d.scan_items(&who, &about("fine", &[&question(1, "Is it one?", 0.6)]), Inbound, me).await;
        assert_eq!(d.seen(), 6);
        d.scan_items(&who, &about("fine", &[&question(9, "Is it one?", 0.5)]), Inbound, me).await;
        assert_eq!(d.seen(), 6);
        // Another model, and another one behind the same alias, read again.
        d.scan_items(&by(&judge, "other"), &about("fine", &[&one]), Inbound, me).await;
        *judge.serves.lock().unwrap() = "two".to_string();
        d.scan_items(&who, &about("fine", &[&one]), Inbound, me).await;
        assert_eq!(d.seen(), 8);
        d.scan_items(&who, &about("fine", &[&one]), Inbound, &someone()).await;
        assert_eq!(d.seen(), 9, "another tenant's answer is no one else's");
    }

    #[tokio::test]
    async fn a_remembered_answer_names_the_call_that_gave_it() {
        let (judge, me) = (Scripted::new(|_, _, _| Ok(0.9)), &someone());
        let (who, one) = (by(&judge, "decider"), question(1, "Is it one?", 0.5));
        let read = async || {
            let items = about("fine", &[&one]);
            let ask = |items: Vec<_>| {
                let judge = judge.clone();
                async move { Ok(crate::guardrail::decision::check(Some(&*judge), Some("decider"), &items, Duration::from_secs(5), tokio::time::Instant::now() + Duration::from_secs(5)).await) }
            };
            read_once(&who, &items, Inbound, me, ask).await.unwrap().results.remove(0)
        };
        let (first, again) = (read().await, read().await);
        assert_eq!(judge.asked().len(), 1);
        assert!(again.verdict.flagged && first.decision.as_ref().unwrap().row.is_some());
        assert_eq!(first.decision, again.decision);
    }

    #[tokio::test]
    async fn a_repeat_is_of_one_kind() {
        let (judge, me, d) = (Scripted::new(|_, _, _| Ok(0.0)), &someone(), Classifier::default());
        let who = by(&judge, "kinds");
        let (billing, tone) = (question(1, "Is it billing?", 0.5), question(2, "Is it rude?", 0.5));
        let text = "an attack in a result of some length";
        d.scan_items(&who, &about(text, &[&billing]), McpResult, me).await;
        let sent = d.scan_items(&who, &about(text, &[&billing, &tone]), Inbound, me).await;
        assert_eq!(sent.results.iter().map(|r| (r.verdict.flagged, r.repeat)).collect::<Vec<_>>(), [(true, true), (true, false)]);
        // Found by the second one too, the entry holds both.
        d.scan_items(&who, &about(text, &[&tone]), McpResult, me).await;
        let sent = d.scan_items(&who, &about(text, &[&billing, &tone]), Inbound, me).await;
        assert!(sent.results.iter().all(|r| r.repeat));
        let held = lock(&TOOL_TEXTS.get(&me.person()).unwrap()).len();
        assert_eq!(held, 1);
    }

    #[tokio::test]
    async fn a_tool_result_is_read_once_and_reported_once() {
        let (cfg, me, d) = (cfg("once"), &someone(), Classifier::default());
        let first = d.scan(&cfg, &["an attack", "fine"], McpResult, me).await;
        assert!(first.results[0].verdict.flagged && !first.results[0].repeat);
        let again = d.scan(&cfg, &["fine", "an attack"], Inbound, me).await;
        assert_eq!(d.seen(), 2, "nothing was read twice");
        assert!(again.results[1].verdict.flagged, "the finding still acts");
        assert!(again.results[1].repeat, "and is known to be on the call's row");
        assert!(!again.results[0].repeat && again.results[0].fully_scanned);
        // A second call that brings the same text is a finding of its own.
        assert!(!d.scan(&cfg, &["an attack"], McpResult, me).await.results[0].repeat);
        // One byte more is another text, and a short one is only itself.
        let longer = d.scan(&cfg, &["an attack!"], Inbound, me).await;
        assert_eq!(d.seen(), 3);
        assert!(!longer.results[0].repeat);
    }

    #[tokio::test]
    async fn a_result_a_client_wraps_or_cuts_is_read_and_not_reported_again() {
        let (cfg, me, d) = (cfg("wrapped"), &someone(), Classifier::default());
        let result = format!("an attack \"in quotes\"\non two lines {}", "and more ".repeat(400));
        d.scan(&cfg, &[&result], McpResult, me).await;
        let quoted = serde_json::to_string(&result).unwrap();
        let sent = [
            format!("Wall time: 0.4 seconds\nOutput:\n{result}"),
            format!("{}\n[300 characters omitted]", &result[..1500]),
            format!("[{{\"type\":\"text\",\"text\":{quoted}}}]"),
        ];
        for text in &sent {
            let out = d.scan(&cfg, &[text], Inbound, me).await;
            assert!(out.results[0].verdict.flagged && out.results[0].repeat, "{}", &text[..40]);
        }
        assert_eq!(d.seen(), 1 + sent.len(), "what a client changed is read");
        // Another attack, or another user's, is a finding.
        assert!(!d.scan(&cfg, &["another attack, of some length"], Inbound, me).await.results[0].repeat);
        let colleague = &Reader::new(me.tenant, UserId::new(Uuid::new_v4()));
        assert!(!d.scan(&cfg, &[&sent[0]], Inbound, colleague).await.results[0].repeat);
    }

    #[tokio::test]
    async fn a_longer_text_around_a_reported_one_is_a_finding() {
        let (cfg, me, d) = (cfg("longer"), &someone(), Classifier::default());
        let result = "an attack said in a few common words";
        d.scan(&cfg, &[result], McpResult, me).await;
        let around = |bytes: usize| format!("{result}{}", "x".repeat(bytes));
        assert!(d.scan(&cfg, &[&around(MOST_AROUND_BYTES)], Inbound, me).await.results[0].repeat);
        assert!(!d.scan(&cfg, &[&around(MOST_AROUND_BYTES + 1)], Inbound, me).await.results[0].repeat);
        // A clean result leaves nothing to repeat.
        d.scan(&cfg, &["a clean result, of some length"], McpResult, me).await;
        assert!(!d.scan(&cfg, &["a clean result, of some length: attack"], Inbound, me).await.results[0].repeat);
    }

    #[tokio::test]
    async fn a_changed_result_waits_for_the_one_being_read() {
        let (cfg, me) = (cfg("changed-underway"), &someone());
        let slow = Classifier { slow: Some(Duration::from_millis(120)), ..Default::default() };
        let quick = Classifier::default();
        let result = "an attack in a result of some length";
        let wrapped = format!("Output:\n{result}");
        let whole = [result];
        let (_, model) = tokio::join!(slow.scan(&cfg, &whole, McpResult, me), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            // A request does not wait for what only a row waits for; the row does.
            let start = tokio::time::Instant::now();
            let request = quick.scan(&cfg, &[&wrapped], Inbound, me).await;
            assert!(request.results[0].verdict.flagged && !request.results[0].repeat);
            assert!(start.elapsed() < Duration::from_millis(80));
            quick.scan(&cfg, &[&wrapped], Inbound, &me.beside()).await
        });
        assert!(model.results[0].repeat, "read first, and still the call's finding");
        // One given up is no finding, and keeps no one.
        let other = "another attack in a result of some length";
        drop(ToolReading::announce(me, other, [crate::guardrail::settings::fixture::INJECTION]));
        assert!(!quick.scan(&cfg, &[other], Inbound, &me.unhurried()).await.results[0].repeat);
    }

    #[tokio::test]
    async fn what_another_scan_is_reading_is_waited_for() {
        let (cfg, me) = (cfg("underway"), &someone());
        let d = Classifier { slow: Some(Duration::from_millis(80)), ..Default::default() };
        let (tool, model) = tokio::join!(d.scan(&cfg, &["an attack"], McpResult, me), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            d.scan(&cfg, &["an attack"], Inbound, &me.unhurried()).await
        });
        assert_eq!(d.seen(), 1);
        assert!(tool.results[0].verdict.flagged && model.results[0].verdict.flagged);
        assert!(model.results[0].repeat);
    }

    #[tokio::test]
    async fn a_finding_is_the_users_and_a_reading_the_tenants() {
        let (cfg, me, d) = (cfg("whose"), &someone(), Classifier::default());
        d.scan(&cfg, &["an attack"], McpResult, me).await;
        let colleague = &Reader::new(me.tenant, UserId::new(Uuid::new_v4()));
        let theirs = d.scan(&cfg, &["an attack"], Inbound, colleague).await;
        assert_eq!(d.seen(), 1, "the tenant's reading is shared");
        assert!(!theirs.results[0].repeat, "their own request reports it");
        d.scan(&cfg, &["an attack"], Inbound, &someone()).await;
        assert_eq!(d.seen(), 2, "another tenant shares nothing");
    }

    #[tokio::test]
    async fn another_detector_or_threshold_reads_again() {
        let (first, me, d) = (cfg("which"), &someone(), Classifier::default());
        d.scan(&first, &["fine"], McpResult, me).await;
        d.scan(&cfg("which-other"), &["fine"], Inbound, me).await;
        d.scan(&ClassifierConfig { threshold: 0.5, ..first.clone() }, &["fine"], Inbound, me).await;
        assert_eq!(d.seen(), 3);
        crate::guardrail::check::answered_with(&first.url, None, "large@2".to_string());
        d.scan(&first, &["fine"], Inbound, me).await;
        assert_eq!(d.seen(), 4, "another model behind the same address");
        // The same address: another detector, a changed one, another model asked for.
        let others = [
            ClassifierConfig { detector: Uuid::new_v4(), ..first.clone() },
            ClassifierConfig { revision: first.revision + 1, ..first.clone() },
            ClassifierConfig { model: Some("small".into()), ..first.clone() },
        ];
        for (i, other) in others.iter().enumerate() {
            d.scan(other, &["fine"], Inbound, me).await;
            assert_eq!(d.seen(), 5 + i, "{i}");
        }
        for same in others.iter().chain([&first]) {
            d.scan(same, &["fine"], Inbound, me).await;
        }
        assert_eq!(d.seen(), 7, "each has read it");
    }

    #[tokio::test]
    async fn a_model_named_by_the_first_answer_keeps_what_it_read() {
        let (cfg, me, d) = (cfg("first-answer"), &someone(), Classifier::default());
        let announced = ToolReading::announce(me, "an attack", [crate::guardrail::settings::fixture::INJECTION]);
        read_once(&Who::Classifier(cfg.clone()), &plain(&["an attack"]), McpResult, me, async |t| {
            crate::guardrail::check::answered_with(&cfg.url, None, "small@1".to_string());
            d.read(t).await
        })
        .await
        .unwrap();
        announced.settle(fixture::INJECTION, true);
        drop(announced);
        let again = d.scan(&cfg, &["an attack"], Inbound, me).await;
        assert_eq!(d.seen(), 1);
        assert!(again.results[0].repeat);
    }

    #[tokio::test]
    async fn an_unread_text_is_read_again_and_is_no_finding() {
        let (cfg, me, d) = (cfg("unread"), &someone(), Classifier::default());
        let first = d.scan(&cfg, &["late attack", "late"], McpResult, me).await;
        assert!(!first.results[1].fully_scanned && first.cut_short[1].is_some());
        d.scan(&cfg, &["late"], Inbound, me).await;
        assert_eq!(d.seen(), 3);
    }

    #[tokio::test]
    async fn a_tools_description_is_no_result_sent_back() {
        let (cfg, me, d) = (cfg("described"), &someone(), Classifier::default());
        let text = "an attack in a result of some length";
        d.scan(&cfg, &[text], McpResult, me).await;
        let described = d.scan(&cfg, &[text], GuardrailSurface::ToolDescription, me).await;
        assert_eq!(d.seen(), 1);
        assert!(described.results[0].verdict.flagged && !described.results[0].repeat);
        assert!(d.scan(&cfg, &[text], Inbound, me).await.results[0].repeat, "a message is");
    }

    #[tokio::test]
    async fn a_text_sent_twice_in_one_scan_is_read_once() {
        let (cfg, me, d) = (cfg("twice"), &someone(), Classifier::default());
        let out = d.scan(&cfg, &["an attack", "x", "an attack"], Inbound, me).await;
        assert_eq!(d.seen(), 2);
        assert!(out.results[0].verdict.flagged && out.results[2].verdict.flagged && !out.results[1].verdict.flagged);
    }

    #[tokio::test]
    async fn a_reading_given_up_is_done_by_who_waited() {
        let (cfg, me) = (cfg("given-up"), &someone());
        let slow = Classifier { slow: Some(Duration::from_secs(30)), ..Default::default() };
        let quick = Classifier::default();
        let (gone, out) = tokio::join!(
            tokio::time::timeout(Duration::from_millis(60), slow.scan(&cfg, &["an attack"], McpResult, me)),
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                quick.scan(&cfg, &["an attack"], Inbound, me).await
            }
        );
        assert!(gone.is_err());
        assert_eq!(quick.seen(), 1);
        assert!(out.results[0].verdict.flagged && !out.results[0].repeat, "nobody reported it");
    }

    /// An observing check has many seconds: the enforcing one beside it does not
    /// lose its own short time waiting for it.
    #[tokio::test]
    async fn a_request_does_not_wait_for_what_only_a_row_waits_for() {
        let (cfg, me) = (cfg("unhurried"), &someone());
        let slow = Classifier { slow: Some(Duration::from_millis(150)), ..Default::default() };
        let quick = Classifier::default();
        let unhurried = me.unhurried();
        let start = tokio::time::Instant::now();
        let (row, ()) = tokio::join!(slow.scan(&cfg, &["an attack"], GuardrailSurface::ToolDescription, &unhurried), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let out = quick.scan(&cfg, &["an attack"], Inbound, me).await;
            assert!(out.results[0].verdict.flagged && start.elapsed() < Duration::from_millis(120));
            // What it read is there at once for the next, hurried or not.
            quick.scan(&cfg, &["an attack"], Inbound, me).await;
            quick.scan(&cfg, &["an attack"], GuardrailSurface::ToolDescription, &unhurried).await;
            assert_eq!(quick.seen(), 1);
        });
        assert!(row.results[0].verdict.flagged);
        // One that fails in the slow one's place leaves the slow one's answer to all.
        let (_, late) = tokio::join!(slow.scan(&cfg, &["a second text"], GuardrailSurface::ToolDescription, &unhurried), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            read_once(&Who::Classifier(cfg.clone()), &plain(&["a second text"]), Inbound, me, async |_| Err(GuardrailError::Timeout(1))).await
        });
        assert!(late.is_err());
        let failing = Classifier::default();
        failing.scan(&cfg, &["a second text"], Inbound, me).await;
        assert_eq!((slow.seen(), failing.seen()), (2, 0), "the slow one read it");
        // So does one that gives up after the slow one has answered.
        let (_, late) = tokio::join!(slow.scan(&cfg, &["a third text"], GuardrailSurface::ToolDescription, &unhurried), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            read_once(&Who::Classifier(cfg.clone()), &plain(&["a third text"]), Inbound, me, async |_| {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Err(GuardrailError::Timeout(1))
            })
            .await
        });
        assert!(late.is_err());
        failing.scan(&cfg, &["a third text"], Inbound, me).await;
        assert_eq!((slow.seen(), failing.seen()), (3, 0), "its answer is kept");
    }

    #[tokio::test]
    async fn waiting_ends_with_the_scans_own_time() {
        let (cfg, me) = (cfg("own-time"), &someone());
        let slow = Classifier { slow: Some(Duration::from_millis(400)), ..Default::default() };
        let short = ClassifierConfig { deadline: tokio::time::Instant::now() + Duration::from_millis(80), ..cfg.clone() };
        let (_, out) = tokio::join!(slow.scan(&cfg, &["fine"], McpResult, me), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            slow.scan(&short, &["fine"], Inbound, me).await
        });
        assert!(!out.results[0].fully_scanned);
        assert_eq!(out.cut_short[0].as_ref().map(GuardrailError::reason_token), Some("timeout"));
        assert!(out.failure.is_some());
        assert_eq!(slow.seen(), 1);
    }

    #[tokio::test]
    async fn a_detector_that_fails_leaves_nothing_behind() {
        let (cfg, me, calls) = (cfg("fails"), &someone(), AtomicUsize::new(0));
        for _ in 0..2 {
            let out = read_once(&Who::Classifier(cfg.clone()), &plain(&["fine"]), McpResult, me, async |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                Err(GuardrailError::Settings)
            })
            .await;
            assert!(out.is_err());
        }
        assert_eq!(calls.into_inner(), 2);
    }
}
