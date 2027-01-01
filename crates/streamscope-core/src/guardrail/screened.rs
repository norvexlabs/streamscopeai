//! What the inbound guardrail has screened, and what it did to it.
//!
//! A client resends its whole conversation on every request, so the inbound
//! hop screens only what it has not screened before: a conversation item is
//! recorded here once every check read it to a settled verdict, under the
//! tenant, the settings that decide an inbound verdict ([`Deciding`]), the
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

use super::checks::{Checkpoint, PiiRules};
use super::settings::By;
use super::{ClassifierProtocol, DetectorResult, GuardrailSettings, DetectorCheck, Reader};
use crate::audit::badge::AuditBadge;
use crate::config::TenantId;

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
    let words = |r: &DetectorResult| r.detector.capacity() + [&r.question, &r.model_alias, &r.model].into_iter().flatten().map(String::capacity).sum::<usize>();
    let results = screened.results.capacity() * std::mem::size_of::<DetectorResult>() + screened.results.iter().map(words).sum::<usize>();
    u32::try_from(key.capacity() + texts + badges + results + ENTRY_OVERHEAD_BYTES).unwrap_or(u32::MAX)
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
    /// The badges those texts carry, and an incomplete scan's: a classifier's, or
    /// personal information's.
    pub badges: Vec<AuditBadge>,
    /// What the detectors one of them was withheld or masked for said of it, as
    /// every later request carrying it says again.
    pub results: Vec<DetectorResult>,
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

/// What decides an inbound verdict, and nothing else: which texts of a request
/// are read, what is done with each finding, and by what. Any of it changed
/// screens everything again; a notice, the detector's timeout, or a check of
/// any other text (an MCP answer, a page, a tool's description, a response) is not in it, and changes
/// nothing about what was read.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Deciding {
    user: Vec<Treated>,
    tools: Vec<Treated>,
    pii: Option<Masking>,
}

/// What a check does with what it finds, and with what was not read, and who
/// reads for it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
struct Treated {
    enforces: bool,
    withholds_unread: bool,
    /// How serious its finding is, and whether anyone is told: a later request
    /// says it again as it was found.
    level: crate::audit::FindingLevel,
    notify: bool,
    by: ReadBy,
}

/// Who reads, by what its verdict on a text depends on.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
enum ReadBy {
    Classifier(ByClassifier),
    Question(ByQuestion),
}

/// Its name and its timeout are not in it, so neither is its revision.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
struct ByClassifier {
    detector: uuid::Uuid,
    protocol: ClassifierProtocol,
    url: String,
    /// The model asked for.
    model: Option<String>,
    threshold: f32,
    max_windows: u32,
    unreadable: bool,
    /// Whose account it is read with; `None` with no credential.
    credential: Option<[u8; 32]>,
}

/// Its name is not in it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
struct ByQuestion {
    /// Which question, though two may ask the same: each has its own findings.
    detector: super::CheckKind,
    /// What it asks and from where each answer is a problem, by its digest.
    question: [u8; 32],
    model: Option<String>,
    /// What serves the model now.
    served: Option<String>,
    unreadable: bool,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
struct Masking {
    enforces: bool,
    level: crate::audit::FindingLevel,
    notify: bool,
    rules: PiiRules,
}

impl Deciding {
    /// `reader` says what serves the questions' models.
    pub fn of(settings: &GuardrailSettings, reader: &Reader) -> Self {
        let checks = settings.request_checks();
        let by = |check: &DetectorCheck| match check.by() {
            By::Question(question) => ReadBy::Question(ByQuestion {
                detector: question.kind(),
                question: question.wording().decides(),
                model: question.model().map(str::to_string),
                served: reader.judge().zip(question.model()).map(|(judge, model)| judge.served_by(model)),
                unreadable: !question.is_readable(),
            }),
            By::Classifier(classifier) => {
                let cfg = classifier.config();
                ReadBy::Classifier(ByClassifier {
                    detector: cfg.detector,
                    credential: cfg.credential.get().ok().map(|c| c.fingerprint),
                    protocol: cfg.protocol,
                    url: cfg.url,
                    model: cfg.model,
                    threshold: cfg.threshold,
                    max_windows: cfg.max_windows,
                    unreadable: cfg.unreadable,
                })
            }
        };
        let treated = |check: &DetectorCheck| Treated {
            enforces: check.enforces(),
            withholds_unread: check.withholds_unread(),
            level: check.level(),
            notify: check.notify(),
            by: by(check),
        };
        Self {
            user: checks.reads(Checkpoint::UserMessages).iter().map(treated).collect(),
            tools: checks.reads(Checkpoint::ClientToolResults).iter().map(treated).collect(),
            pii: checks.pii().map(|pii| Masking { enforces: pii.enforces(), level: pii.level(), notify: pii.notify(), rules: pii.rules().clone() }),
        }
    }

    /// The key part a verdict is recorded under. The model each detector last
    /// answered with is in it: another model behind the same URL reads
    /// everything again.
    pub fn fingerprint(&self) -> String {
        digest(&("read", self, self.models().collect::<Vec<_>>()))
    }

    /// The same without the model: what a [`Claim`] is held under. The first
    /// answer anyone gets names the model, or changes it, and an item being
    /// read meanwhile stays claimed.
    pub fn claims(&self) -> String {
        digest(&("claim", self))
    }

    /// Whether every detector has named its model in this process.
    pub fn model_known(&self) -> bool {
        self.models().all(|model| model.is_some())
    }

    fn models(&self) -> impl Iterator<Item = Option<String>> + '_ {
        self.user.iter().chain(&self.tools).filter_map(|t| match &t.by {
            ReadBy::Classifier(by) => Some(super::check::model_of(&by.url, by.model.as_deref())),
            ReadBy::Question(_) => None,
        })
    }
}

fn digest(parts: &impl serde::Serialize) -> String {
    let json = serde_json::to_vec(parts).unwrap_or_default();
    hex::encode(&Sha256::digest(&json)[..16])
}

/// One entry's key: the conversation's for a verdict held for it alone, none
/// for one held for the tenant. The protocol is part of it: the same bytes
/// read as different text on two protocols (a part one protocol reads as text,
/// another does not), so a verdict holds for the protocol it was read on alone.
fn entry(tenant: TenantId, fingerprint: &str, protocol: &str, item_key: &str, conversation: Option<uuid::Uuid>) -> String {
    match conversation {
        Some(c) => format!("{tenant}|{fingerprint}|{protocol}|{item_key}|{c}"),
        None => format!("{tenant}|{fingerprint}|{protocol}|{item_key}"),
    }
}

/// [`entry`] as the cache holds it: no spare capacity.
fn held_entry(tenant: TenantId, fingerprint: &str, protocol: &str, item_key: &str, conversation: Option<uuid::Uuid>) -> String {
    let mut key = entry(tenant, fingerprint, protocol, item_key, conversation);
    key.shrink_to_fit();
    key
}

/// What was done to this item, screened under these settings for this tenant
/// on this client protocol: in this conversation, or as a fact of its text.
pub fn get(
    tenant: TenantId,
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
    tenant: TenantId,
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
    tenant: TenantId,
    protocol: &'static str,
    item_key: String,
    conversation: uuid::Uuid,
    /// The entry, and what this claim put there.
    key: String,
    held: Arc<Screened>,
}

/// Claims an item for the request about to read it, under its settings'
/// [`Deciding::claims`]; `so_far` is what the request already did to it, for the next one
/// to do again. `None` when another request has it. A verdict is recorded
/// before its claim goes, so a request that claims an item looks for one again.
pub fn claim(
    tenant: TenantId,
    claims: &str,
    protocol: &'static str,
    item_key: &str,
    conversation: uuid::Uuid,
    so_far: Screened,
) -> Option<Claim> {
    let key = held_entry(tenant, claims, protocol, item_key, Some(conversation));
    let held = Arc::new(so_far);
    // `or_insert` looks, then inserts: of two requests at once, both would have it.
    SCREENED.entry_by_ref(&key).or_insert_with(|| held.clone()).is_fresh().then(|| Claim {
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
    use crate::ids::UserId;
    use crate::guardrail::checks::{CheckKind, CheckMode};
    use crate::guardrail::settings::fixture;
    use crate::guardrail::detector::{Classifier, Detectors};
    use crate::guardrail::{GuardrailFailMode, VendorCredential};

    fn nobody() -> Reader {
        Reader::new(TenantId::from_credential(uuid::Uuid::nil()), UserId::new(uuid::Uuid::nil()))
    }

    /// Asked together, over and over: a look and an insert that are two steps
    /// let two in only now and then.
    #[test]
    fn one_request_of_many_at_once_has_the_claim() {
        const AT_ONCE: usize = 8;
        let (tenant, conversation) = (TenantId::from_credential(uuid::Uuid::new_v4()), uuid::Uuid::new_v4());
        for round in 0..500 {
            let start = std::sync::Barrier::new(AT_ONCE);
            let ask = || {
                start.wait();
                claim(tenant, "c", "anthropic", &format!("at once {round}"), conversation, Screened::default())
            };
            let had: Vec<Claim> = std::thread::scope(|scope| {
                let asked: Vec<_> = (0..AT_ONCE).map(|_| scope.spawn(ask)).collect();
                asked.into_iter().filter_map(|t| t.join().unwrap()).collect()
            });
            assert_eq!(had.len(), 1, "round {round}");
        }
    }

    #[test]
    fn a_claim_is_screened_to_others_and_gone_with_its_request() {
        let (tenant, conversation) = (TenantId::from_credential(uuid::Uuid::new_v4()), uuid::Uuid::new_v4());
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
        let deciding = Deciding::of(&fixture::only(&fixture::at(&format!("{url}/")), &[(
            fixture::INJECTION,
            Checkpoint::UserMessages,
            CheckMode::Observe,
            GuardrailFailMode::Open,
        )]), &nobody());
        let serve = |model: &str| {
            crate::guardrail::check::answered_with(url, None, model.to_string());
            (deciding.fingerprint(), deciding.claims())
        };
        let (small, claims) = serve("small@1");
        assert_eq!(small, serve("small@1").0, "the same model keeps what was read");
        assert_ne!(small, serve("small@2").0, "a new revision reads again");
        assert_ne!(small, serve("base@1").0);
        assert_eq!(claims, serve("base@1").1, "what is being read stays claimed");
    }

    #[test]
    fn only_what_decides_changes_the_fingerprint() {
        use crate::guardrail::settings::fixture::INJECTION;
        use CheckKind::Pii;
        use CheckMode::{Enforce, Observe, Off};
        use GuardrailFailMode::{Closed, Open};
        let base = [
            (INJECTION, Checkpoint::UserMessages, Enforce, Open),
            (INJECTION, Checkpoint::ClientToolResults, Observe, Open),
            (Pii, Checkpoint::UserMessages, Observe, Open),
        ];
        let detector = fixture::at("http://deciding.test:8000");
        let keys = |settings: &GuardrailSettings| {
            let deciding = Deciding::of(settings, &nobody());
            (deciding.fingerprint(), deciding.claims())
        };
        let same = keys(&fixture::only(&detector, &base));
        let with = |change: &dyn Fn(&mut Vec<fixture::On>)| {
            let mut on = base.to_vec();
            change(&mut on);
            keys(&fixture::only(&detector, &on))
        };

        // Nothing of a request is read differently.
        for other in [
            with(&|on| on.push((INJECTION, Checkpoint::McpResults, Enforce, Closed))),
            with(&|on| on.push((INJECTION, Checkpoint::WebPages, Enforce, Closed))),
            with(&|on| on.push((INJECTION, Checkpoint::AgentContent, Observe, Open))),
            with(&|on| on.push((INJECTION, Checkpoint::ToolDescriptions, Enforce, Closed))),
            with(&|on| on.push((Pii, Checkpoint::ModelResponses, Enforce, Open))),
            with(&|on| on.push((Pii, Checkpoint::AgentContent, Enforce, Open))),
            // It only records.
            with(&|on| on[1].3 = Closed),
        ] {
            assert_eq!(other, same);
        }
        let detector_with = |change: &dyn Fn(&mut Classifier)| {
            let mut detector = detector.clone();
            change(&mut detector);
            keys(&fixture::only(&detector, &base))
        };
        for other in [
            detector_with(&|d| d.timeout_ms = 77),
            detector_with(&|d| d.name = "renamed".into()),
            detector_with(&|d| d.revision = 2),
            detector_with(&|d| d.max_windows_content = 3),
        ] {
            assert_eq!(other, same);
        }

        // Each of these reads something, or does something with it, otherwise.
        let policy = |change: &dyn Fn(&mut crate::guardrail::checks::ProfilePolicy)| {
            // The classifier's own id: `only` gives it to the checks it makes.
            let on = base.map(|(kind, at, mode, on_error)| (if kind == INJECTION { CheckKind::Classifier(detector.id) } else { kind }, at, mode, on_error));
            let mut policy = fixture::policy(&on);
            change(&mut policy);
            keys(&GuardrailSettings::resolve(&policy, &Detectors::of(vec![detector.clone()], &[])))
        };
        let credential = VendorCredential::for_test(crate::guardrail::VendorSecret::ApiKey { key: "k".into(), project_id: None });
        let mut seen = vec![same];
        for (what, other) in [
            ("user off", with(&|on| on[0].2 = Off)),
            ("user observed", with(&|on| on[0].2 = Observe)),
            ("user withholds what is not read", with(&|on| on[0].3 = Closed)),
            ("tools off", with(&|on| on[1].2 = Off)),
            ("tools enforced", with(&|on| on[1].2 = Enforce)),
            ("pii off", with(&|on| on[2].2 = Off)),
            ("pii enforced", with(&|on| on[2].2 = Enforce)),
            ("limit", detector_with(&|d| d.problem_from = Some(0.11))),
            ("level", policy(&|p| p.change(CheckKind::Classifier(detector.id), Checkpoint::UserMessages, |c| c.level = crate::audit::FindingLevel::Minor))),
            ("notify", policy(&|p| p.change(CheckKind::Classifier(detector.id), Checkpoint::UserMessages, |c| c.notify = true))),
            ("pii level", policy(&|p| p.change(Pii, Checkpoint::UserMessages, |c| c.level = crate::audit::FindingLevel::Major))),
            ("pii threshold", policy(&|p| p.pii.threshold = 0.11)),
            ("pii entities", policy(&|p| p.pii.entities.truncate(1))),
            ("pii placeholder", policy(&|p| p.pii.redaction_placeholder = "x".into())),
            ("another detector", detector_with(&|d| d.id = uuid::Uuid::from_u128(9))),
            ("url", detector_with(&|d| d.url = "http://other-deciding.test".into())),
            ("protocol", detector_with(&|d| d.protocol = ClassifierProtocol::OpenaiModerations)),
            ("model asked for", detector_with(&|d| d.model = Some("small".into()))),
            ("windows", detector_with(&|d| d.max_windows = 1)),
            ("unreadable", detector_with(&|d| d.unreadable = true)),
            ("credential", detector_with(&|d| d.credential = credential.clone())),
        ] {
            assert!(!seen.iter().any(|(read, claimed)| *read == other.0 || *claimed == other.1), "{what}");
            seen.push(other);
        }
    }

    #[test]
    fn a_question_that_reads_a_request_decides_what_was_read() {
        use crate::guardrail::question::testing::Scripted;
        use CheckMode::{Enforce, Observe};
        let judge = Scripted::new(|_, _, _| Ok(0.0));
        let reader = judge.reader(TenantId::from_credential(uuid::Uuid::nil()), UserId::new(uuid::Uuid::nil()));
        let detector = fixture::at("http://deciding-questions.test");
        let on = |n: u128, at, mode| (CheckKind::Question(uuid::Uuid::from_u128(n)), at, mode, GuardrailFailMode::Open);
        let keys = |on: &[fixture::On]| {
            let deciding = Deciding::of(&fixture::only(&detector, on), &reader);
            assert!(deciding.model_known(), "no detector reads");
            deciding.fingerprint()
        };
        let alone = [on(1, Checkpoint::UserMessages, Observe)];
        let one = keys(&alone);
        assert_eq!(one, keys(&[alone[0], on(1, Checkpoint::McpResults, Enforce)]));
        for other in [
            vec![],
            vec![on(1, Checkpoint::UserMessages, Enforce)],
            vec![on(1, Checkpoint::ClientToolResults, Observe)],
            // Another question has another wording.
            vec![on(2, Checkpoint::UserMessages, Observe)],
            vec![alone[0], on(2, Checkpoint::UserMessages, Observe)],
        ] {
            assert_ne!(keys(&other), one, "{other:?}");
        }
        *judge.serves.lock().unwrap() = "another".to_string();
        assert_ne!(keys(&alone), one, "another model behind the alias");
    }

    #[test]
    fn an_entry_weighs_what_it_occupies_not_only_its_text() {
        let key = held_entry(TenantId::from_credential(uuid::Uuid::nil()), "f", "anthropic", "k", Some(uuid::Uuid::nil()));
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
