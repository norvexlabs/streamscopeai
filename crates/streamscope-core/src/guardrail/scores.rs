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
//! What a decision model is asked is part of what was read: a text has one
//! reading for each question, and only those it does not have are asked.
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
//! question flagged is still a first finding for another check.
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
use uuid::Uuid;

use super::checks::CheckKind;
use super::classifier::{ClassifierConfig, GuardrailCategory, GuardrailError, Round, ScanResult, Verdict};
use super::question::Item;
use super::scan::GuardrailSurface;
use super::settings::ClassifierProtocol;

/// Whose request a text is read for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reader {
    pub tenant: Uuid,
    pub user: Uuid,
}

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
    Underway,
    Whole(Verdict),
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

static TOOL_TEXTS: LazyLock<moka::sync::Cache<(Uuid, Uuid), ToolTexts>> = LazyLock::new(|| kept(MOST_USERS));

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
    pub fn announce(reader: Reader, text: &str, kinds: impl IntoIterator<Item = CheckKind>) -> Self {
        let trimmed = text.trim();
        let held = Arc::new(ToolText {
            begun: trimmed[..trimmed.floor_char_boundary(BEGINNING_BYTES)].to_string(),
            bytes: text.len(),
            quoted_bytes: serde_json::to_string(text).map_or(text.len(), |quoted| quoted.len() - 2),
            flagged: watch::Sender::new(kinds.into_iter().map(|kind| (kind, None)).collect()),
        });
        let of_user = TOOL_TEXTS.get_with((reader.tenant, reader.user), ToolTexts::default);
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
/// that decides the detector's verdict — which detector it is and at which
/// revision, its protocol, address, threshold and credential (a hosted
/// detector's policy may hang on it), the model asked for, and the one its
/// address last answered with. A decision model's threshold is each question's
/// ([`key`]).
fn detector(tenant: Uuid, cfg: &ClassifierConfig) -> Sha256 {
    let mut h = Sha256::new();
    let mut part = |bytes: &[u8]| {
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    };
    part(tenant.as_bytes());
    part(cfg.detector.as_bytes());
    part(&cfg.revision.to_le_bytes());
    part(format!("{:?}", cfg.protocol).as_bytes());
    part(cfg.url.as_bytes());
    if cfg.protocol != ClassifierProtocol::Decision {
        part(&cfg.threshold.to_le_bytes());
    }
    part(cfg.credential.get().map(|c| c.fingerprint).unwrap_or_default().as_slice());
    // Asked for no model, and for one with no name, are not the same.
    part(&[u8::from(cfg.model.is_some())]);
    part(cfg.model.as_deref().unwrap_or_default().as_bytes());
    part(super::check::model_of(&cfg.url, cfg.model.as_deref()).unwrap_or_default().as_bytes());
    h
}

/// One reading: the text, and what is asked about it. A decision model is asked
/// something about every text and no other detector is, so the two parts of a
/// question, of a fixed length, are never read as a text's.
fn key(detector: &Sha256, item: &Item<'_>) -> Key {
    let mut h = detector.clone();
    if let Some(asked) = item.asked {
        h.update(asked.question.digest());
        h.update(asked.flag_from.to_le_bytes());
    }
    h.chain_update(item.text.as_bytes()).finalize().into()
}

/// Whether `text` is a tool's result this user's call was flagged for by the
/// same `kind` of check, sent back. One still being read is waited for until `deadline`.
async fn is_reported(reader: Reader, text: &str, kind: CheckKind, deadline: tokio::time::Instant) -> bool {
    let Some(of_user) = TOOL_TEXTS.get(&(reader.tenant, reader.user)) else { return false };
    let held: Vec<Arc<ToolText>> = lock(&of_user).iter().filter(|t| t.is_in(text)).cloned().collect();
    if held.iter().any(|t| is_flagged(&t.flagged.borrow(), kind)) {
        return true;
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
        if matches!(reading, Reading::Unread) {
            READINGS.invalidate(key);
        }
        slot.send_replace(reading);
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        for at in 0..self.0.len() {
            if matches!(*self.0[at].1.borrow(), Reading::Underway) {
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
/// scan's deadline, and read here when that one could not.
pub(super) async fn read_once<'a, F>(
    cfg: &ClassifierConfig,
    items: &[Item<'a>],
    surface: GuardrailSurface,
    reader: Reader,
    read: impl Fn(Vec<Item<'a>>) -> F,
) -> Result<Round, GuardrailError>
where
    F: Future<Output = Result<Round, GuardrailError>>,
{
    let before = detector(reader.tenant, cfg);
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
        let entry = READINGS.entry(key).or_insert_with(|| Arc::new(watch::Sender::new(Reading::Underway)));
        let fresh = entry.is_fresh();
        let slot = entry.into_value();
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
    let after = detector(reader.tenant, cfg);
    let changed = before.clone().finalize() != after.clone().finalize();
    for (at, result) in round.results.iter().enumerate() {
        own.settle(at, if result.fully_scanned { Reading::Whole(result.verdict.clone()) } else { Reading::Unread });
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
        let reading = tokio::time::timeout_at(cfg.deadline, waited.wait_for(|r| !matches!(r, Reading::Underway))).await;
        match reading {
            Ok(Ok(reading)) => match &*reading {
                Reading::Whole(verdict) => {
                    others.insert(i, (ScanResult { verdict: verdict.clone(), fully_scanned: true, repeat: false }, None));
                }
                Reading::Underway | Reading::Unread => left.push(i),
            },
            Ok(Err(_)) => left.push(i),
            Err(_) => {
                let late = GuardrailError::Timeout(cfg.timeout_ms);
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
            result.repeat = is_reported(reader, items[i].text, items[i].kind(), cfg.deadline).await;
        }
        results.push(result);
        cut_short.push(cause);
    }
    Ok(Round { results, failure: round.failure, cut_short })
}

fn unread() -> ScanResult {
    ScanResult { verdict: Verdict::clean(GuardrailCategory::PromptInjection), fully_scanned: false, repeat: false }
}

/// A reading a test holds, and answers when it wants: a scan of the same text
/// under the same settings waits for it, and nothing is sent.
#[cfg(test)]
pub(crate) struct HeldReading(Slot, GuardrailCategory);

#[cfg(test)]
impl HeldReading {
    pub(crate) fn of(tenant: Uuid, settings: &super::settings::GuardrailSettings, text: &str) -> Self {
        Self::with(tenant, &settings.a_detector().expect("a detector"), text)
    }

    /// A text that one detector of several reads.
    pub(crate) fn with(tenant: Uuid, cfg: &ClassifierConfig, text: &str) -> Self {
        let slot: Slot = Arc::new(watch::Sender::new(Reading::Underway));
        READINGS.insert(key(&detector(tenant, cfg), &Item { text, asked: None }), slot.clone());
        Self(slot, GuardrailCategory::PromptInjection)
    }

    /// What `check` asks a decision model about a text.
    pub(crate) fn of_check(tenant: Uuid, check: &super::InjectionCheck, text: &str) -> Self {
        let asked = check.asked().expect("a decision model's check");
        let slot: Slot = Arc::new(watch::Sender::new(Reading::Underway));
        READINGS.insert(key(&detector(tenant, &check.classifier()), &Item { text, asked: Some(&asked) }), slot.clone());
        Self(slot, asked.question.category())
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
        self.0.send_replace(Reading::Whole(Verdict { category: self.1, confidence, flagged }));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::decision::StoredQuestion;
    use crate::guardrail::question::{Asked, Question};
    use crate::guardrail::settings::fixture;

    fn cfg(url: &str) -> ClassifierConfig {
        fixture::at(&format!("http://{url}.test")).config(0.9)
    }

    fn someone() -> Reader {
        Reader { tenant: Uuid::new_v4(), user: Uuid::new_v4() }
    }

    /// A detector that flags a text holding `attack`, reads nothing of one
    /// holding `late`, and notes what it was sent.
    #[derive(Default)]
    struct Detector {
        seen: Mutex<Vec<String>>,
        slow: Option<Duration>,
    }

    impl Detector {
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
                })
                .collect();
            let cut_short = texts.iter().map(|t| t.contains("late").then_some(GuardrailError::RoundBudget)).collect();
            Ok(Round { results, failure: None, cut_short })
        }

        async fn scan(&self, cfg: &ClassifierConfig, texts: &[&str], surface: GuardrailSurface, reader: Reader) -> Round {
            self.scan_items(cfg, &plain(texts), surface, reader).await
        }

        /// As a scan does it: a tool's result is announced, then settled.
        async fn scan_items(&self, cfg: &ClassifierConfig, items: &[Item<'_>], surface: GuardrailSurface, reader: Reader) -> Round {
            let announce = |item: &Item<'_>| surface.is_tool_result().then(|| ToolReading::announce(reader, item.text, [item.kind()]));
            let announced: Vec<Option<ToolReading>> = items.iter().map(announce).collect();
            let round = read_once(cfg, items, surface, reader, |t| self.read(t)).await.unwrap();
            for ((reading, item), result) in announced.iter().zip(items).zip(&round.results) {
                if let Some(reading) = reading {
                    reading.settle(item.kind(), result.verdict.flagged);
                }
            }
            round
        }

        fn seen(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    fn plain<'a>(texts: &[&'a str]) -> Vec<Item<'a>> {
        texts.iter().map(|text| Item { text, asked: None }).collect()
    }

    fn asked(id: u128, instructions: &str, flag_from: f32) -> Asked {
        let stored = StoredQuestion {
            id: Uuid::from_u128(id),
            name: format!("Question {id}"),
            kind: "noul".into(),
            instructions: instructions.into(),
            criteria: None,
            counts: None,
        };
        Asked { question: Arc::new(Question::open(&stored)), flag_from }
    }

    fn about<'a>(text: &'a str, asked: &'a [&'a Asked]) -> Vec<Item<'a>> {
        asked.iter().map(|asked| Item { text, asked: Some(asked) }).collect()
    }

    use GuardrailSurface::{Inbound, McpResult};

    #[tokio::test]
    async fn only_the_questions_a_text_was_not_asked_are_sent() {
        let (cfg, me, d) = (ClassifierConfig { protocol: ClassifierProtocol::Decision, ..cfg("questions") }, someone(), Detector::default());
        let (one, two, three) = (asked(1, "Is it one?", 0.5), asked(2, "Is it two?", 0.5), asked(3, "Is it three?", 0.5));
        d.scan_items(&cfg, &about("fine", &[&one, &two, &three]), Inbound, me).await;
        assert_eq!(d.seen(), 3);
        let four = asked(4, "Is it four?", 0.5);
        d.scan_items(&cfg, &about("fine", &[&one, &two, &three, &four]), Inbound, me).await;
        assert_eq!(d.seen(), 4, "only the new one");
        // Another wording, and another threshold, are other questions; another
        // name is not, nor is the profile's sensitivity.
        d.scan_items(&cfg, &about("fine", &[&asked(1, "Is it one, really?", 0.5)]), Inbound, me).await;
        d.scan_items(&cfg, &about("fine", &[&asked(1, "Is it one?", 0.6)]), Inbound, me).await;
        assert_eq!(d.seen(), 6);
        d.scan_items(&ClassifierConfig { threshold: 0.1, ..cfg.clone() }, &about("fine", &[&asked(9, "Is it one?", 0.5)]), Inbound, me).await;
        assert_eq!(d.seen(), 6);
    }

    #[tokio::test]
    async fn a_repeat_is_of_one_kind() {
        let (cfg, me, d) = (ClassifierConfig { protocol: ClassifierProtocol::Decision, ..cfg("kinds") }, someone(), Detector::default());
        let (billing, injection) = (asked(1, "Is it billing?", 0.5), Asked { question: Question::injection(), flag_from: 0.5 });
        let text = "an attack in a result of some length";
        d.scan_items(&cfg, &about(text, &[&billing]), McpResult, me).await;
        let sent = d.scan_items(&cfg, &about(text, &[&billing, &injection]), Inbound, me).await;
        assert_eq!(sent.results.iter().map(|r| (r.verdict.flagged, r.repeat)).collect::<Vec<_>>(), [(true, true), (true, false)]);
        // Found by the second one too, the entry holds both.
        d.scan_items(&cfg, &about(text, &[&injection]), McpResult, me).await;
        let sent = d.scan_items(&cfg, &about(text, &[&billing, &injection]), Inbound, me).await;
        assert!(sent.results.iter().all(|r| r.repeat));
        let held = lock(&TOOL_TEXTS.get(&(me.tenant, me.user)).unwrap()).len();
        assert_eq!(held, 1);
    }

    #[tokio::test]
    async fn a_tool_result_is_read_once_and_reported_once() {
        let (cfg, me, d) = (cfg("once"), someone(), Detector::default());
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
        let (cfg, me, d) = (cfg("wrapped"), someone(), Detector::default());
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
        let colleague = Reader { user: Uuid::new_v4(), ..me };
        assert!(!d.scan(&cfg, &[&sent[0]], Inbound, colleague).await.results[0].repeat);
    }

    #[tokio::test]
    async fn a_longer_text_around_a_reported_one_is_a_finding() {
        let (cfg, me, d) = (cfg("longer"), someone(), Detector::default());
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
        let (cfg, me) = (cfg("changed-underway"), someone());
        let slow = Detector { slow: Some(Duration::from_millis(120)), ..Default::default() };
        let quick = Detector::default();
        let result = "an attack in a result of some length";
        let wrapped = format!("Output:\n{result}");
        let whole = [result];
        let (_, model) = tokio::join!(slow.scan(&cfg, &whole, McpResult, me), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            quick.scan(&cfg, &[&wrapped], Inbound, me).await
        });
        assert!(model.results[0].repeat, "read first, and still the call's finding");
        // One given up is no finding, and keeps no one.
        let other = "another attack in a result of some length";
        drop(ToolReading::announce(me, other, [CheckKind::Injection]));
        assert!(!quick.scan(&cfg, &[other], Inbound, me).await.results[0].repeat);
    }

    #[tokio::test]
    async fn what_another_scan_is_reading_is_waited_for() {
        let (cfg, me) = (cfg("underway"), someone());
        let d = Detector { slow: Some(Duration::from_millis(80)), ..Default::default() };
        let (tool, model) = tokio::join!(d.scan(&cfg, &["an attack"], McpResult, me), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            d.scan(&cfg, &["an attack"], Inbound, me).await
        });
        assert_eq!(d.seen(), 1);
        assert!(tool.results[0].verdict.flagged && model.results[0].verdict.flagged);
        assert!(model.results[0].repeat);
    }

    #[tokio::test]
    async fn a_finding_is_the_users_and_a_reading_the_tenants() {
        let (cfg, me, d) = (cfg("whose"), someone(), Detector::default());
        d.scan(&cfg, &["an attack"], McpResult, me).await;
        let colleague = Reader { user: Uuid::new_v4(), ..me };
        let theirs = d.scan(&cfg, &["an attack"], Inbound, colleague).await;
        assert_eq!(d.seen(), 1, "the tenant's reading is shared");
        assert!(!theirs.results[0].repeat, "their own request reports it");
        d.scan(&cfg, &["an attack"], Inbound, someone()).await;
        assert_eq!(d.seen(), 2, "another tenant shares nothing");
    }

    #[tokio::test]
    async fn another_detector_or_threshold_reads_again() {
        let (first, me, d) = (cfg("which"), someone(), Detector::default());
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
        let (cfg, me, d) = (cfg("first-answer"), someone(), Detector::default());
        let announced = ToolReading::announce(me, "an attack", [CheckKind::Injection]);
        read_once(&cfg, &plain(&["an attack"]), McpResult, me, async |t| {
            crate::guardrail::check::answered_with(&cfg.url, None, "small@1".to_string());
            d.read(t).await
        })
        .await
        .unwrap();
        announced.settle(CheckKind::Injection, true);
        drop(announced);
        let again = d.scan(&cfg, &["an attack"], Inbound, me).await;
        assert_eq!(d.seen(), 1);
        assert!(again.results[0].repeat);
    }

    #[tokio::test]
    async fn an_unread_text_is_read_again_and_is_no_finding() {
        let (cfg, me, d) = (cfg("unread"), someone(), Detector::default());
        let first = d.scan(&cfg, &["late attack", "late"], McpResult, me).await;
        assert!(!first.results[1].fully_scanned && first.cut_short[1].is_some());
        d.scan(&cfg, &["late"], Inbound, me).await;
        assert_eq!(d.seen(), 3);
    }

    #[tokio::test]
    async fn a_tools_description_is_no_result_sent_back() {
        let (cfg, me, d) = (cfg("described"), someone(), Detector::default());
        let text = "an attack in a result of some length";
        d.scan(&cfg, &[text], McpResult, me).await;
        let described = d.scan(&cfg, &[text], GuardrailSurface::ToolDescription, me).await;
        assert_eq!(d.seen(), 1);
        assert!(described.results[0].verdict.flagged && !described.results[0].repeat);
        assert!(d.scan(&cfg, &[text], Inbound, me).await.results[0].repeat, "a message is");
    }

    #[tokio::test]
    async fn a_text_sent_twice_in_one_scan_is_read_once() {
        let (cfg, me, d) = (cfg("twice"), someone(), Detector::default());
        let out = d.scan(&cfg, &["an attack", "x", "an attack"], Inbound, me).await;
        assert_eq!(d.seen(), 2);
        assert!(out.results[0].verdict.flagged && out.results[2].verdict.flagged && !out.results[1].verdict.flagged);
    }

    #[tokio::test]
    async fn a_reading_given_up_is_done_by_who_waited() {
        let (cfg, me) = (cfg("given-up"), someone());
        let slow = Detector { slow: Some(Duration::from_secs(30)), ..Default::default() };
        let quick = Detector::default();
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

    #[tokio::test]
    async fn waiting_ends_with_the_scans_own_time() {
        let (cfg, me) = (cfg("own-time"), someone());
        let slow = Detector { slow: Some(Duration::from_millis(400)), ..Default::default() };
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
        let (cfg, me, calls) = (cfg("fails"), someone(), AtomicUsize::new(0));
        for _ in 0..2 {
            let out = read_once(&cfg, &plain(&["fine"]), McpResult, me, async |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                Err(GuardrailError::Settings)
            })
            .await;
            assert!(out.is_err());
        }
        assert_eq!(calls.into_inner(), 2);
    }
}
