//! Whose task a call is about, asked of the admin service.
//!
//! An agent has one caller, the gateway: it answers about any task to whoever names
//! it. So a call reaches the agent only about the caller's own tasks, and an id the
//! agent makes is recorded as the caller's before the caller sees it.
//!
//! Invariant to preserve: no answer, no way in. Where the admin service cannot say,
//! the call is refused, and what the agent already answered is not given. That comes
//! after the agent's work, so a call that names nothing first asks whether anyone can
//! say, and an answer's ids are asked about more than once.

use std::collections::HashSet;
use std::sync::Arc;

use futures::FutureExt as _;
use futures::future::BoxFuture;
use serde_json::Value;
use streamscope_core::a2a::errors::A2aErrorCode;
use streamscope_core::a2a::ownership::{Given, Named, PageOwner, Refusal, agent_key, answers, given_in};
use streamscope_core::config::TenantId;
use streamscope_core::config::a2a::A2aUpstreamAgent;
use streamscope_core::ids::{A2aAccount, A2aAgentId, WorkspaceId};
use streamscope_core::proxy::outcome::Reason;
use streamscope_edge_api::a2a_owner::{OWNER_MAX_IDS, OwnedId, OwnedKind, OwnerRequest, OwnerResponse};
use uuid::Uuid;

use crate::admin_service::AdminService;

/// Who can say whose an id is.
pub trait KnowsOwners: Send + Sync {
    /// For each id asked about, in order, whether it is the caller's; why not, for
    /// the log, where no one can say.
    fn ask(&self, request: OwnerRequest) -> BoxFuture<'static, Result<Vec<bool>, String>>;
}

impl KnowsOwners for AdminService {
    fn ask(&self, request: OwnerRequest) -> BoxFuture<'static, Result<Vec<bool>, String>> {
        let admin = self.clone();
        async move { AdminService::ask::<OwnerResponse>(&admin, "a2a-owner", &request).await.map(|r| r.owned) }.boxed()
    }
}

/// Why a call, or what an agent answered it, goes no further.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// The call cannot be read one way only.
    Unreadable(&'static str),
    /// It asks the agent to call an address back.
    PushConfig,
    /// A task that is not the caller's, or that there is not: one answer for both.
    NoSuchTask,
    /// A conversation of someone else.
    Context,
    /// The agent answered about what is someone else's.
    Answer,
    /// Its answer does not say one way what it is about.
    Garbled,
    /// The agent's list of tasks cannot be read.
    Unlisted,
    /// No one could say whose it is. The agent was asked for nothing it would do twice.
    Unknown,
    /// The agent answered, and no one could record whose the answer is.
    Unrecorded,
}

/// How long to wait before each further try to record an answer's ids.
const RECORD_AGAIN_AFTER: [std::time::Duration; 2] =
    [std::time::Duration::from_millis(300), std::time::Duration::from_secs(1)];


impl Denied {
    pub fn code(self) -> A2aErrorCode {
        match self {
            Self::Unreadable(_) | Self::Context => A2aErrorCode::InvalidParams,
            Self::PushConfig => A2aErrorCode::PushNotificationNotSupported,
            Self::NoSuchTask => A2aErrorCode::TaskNotFound,
            Self::Answer | Self::Garbled | Self::Unlisted => A2aErrorCode::InvalidAgentResponse,
            Self::Unknown | Self::Unrecorded => A2aErrorCode::InternalError,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Unreadable(why) => why,
            Self::PushConfig => "push notifications are not supported through this gateway",
            Self::NoSuchTask => "task not found",
            Self::Context => "the contextId cannot be used: leave it out to start a new conversation",
            Self::Answer => "the agent answered about a task or a conversation that is not the caller's",
            Self::Garbled => "the agent's answer could not be read: it does not say one way which task it is about",
            Self::Unlisted => "the agent's list of tasks could not be read",
            Self::Unknown => "the gateway could not check whose task this is; try again in a moment",
            Self::Unrecorded => {
                "the agent did what was asked, but the gateway could not record whose task it is, so its answer is not given: \
                 check before you send it again"
            }
        }
    }

    pub fn reason(self) -> Reason {
        match self {
            Self::Unreadable(_) | Self::PushConfig | Self::NoSuchTask | Self::Context => Reason::BadRequest,
            Self::Answer | Self::Garbled | Self::Unlisted => Reason::UpstreamError,
            Self::Unknown | Self::Unrecorded => Reason::Internal,
        }
    }
}

impl From<Refusal> for Denied {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Params(why) => Self::Unreadable(why),
            Refusal::PushConfig => Self::PushConfig,
        }
    }
}

/// One call's view of what is its caller's.
#[derive(Clone)]
pub struct Ownership {
    owners: Arc<dyn KnowsOwners>,
    pub tenant_id: TenantId,
    pub agent_id: A2aAgentId,
    agent_key: String,
    pub workspace_id: WorkspaceId,
    pub account_id: A2aAccount,
    /// The one task a stream was opened on: no event of it is about another.
    pub follows: Option<String>,
    /// What was found to be the caller's during this call, by the hash of its id.
    own: HashSet<(OwnedKind, String)>,
}

impl Ownership {
    pub fn new(owners: Arc<dyn KnowsOwners>, user: &streamscope_core::auth::UserContext, agent: &A2aUpstreamAgent) -> Self {
        Self {
            owners,
            tenant_id: user.tenant(),
            agent_id: A2aAgentId::new(agent.id),
            agent_key: hex::encode(agent_key(&agent.agent_url, &agent.agent_card)),
            workspace_id: user.workspace(),
            // A service account keeps its tasks when its key is replaced.
            account_id: A2aAccount::new(if user.service_principal { user.user_id } else { user.mcp_account() }),
            follows: None,
            own: HashSet::new(),
        }
    }

    /// Who a sealed page token is for.
    pub fn owner(&self) -> PageOwner {
        PageOwner { tenant: self.tenant_id, agent: self.agent_id, workspace: self.workspace_id, account: self.account_id }
    }

    /// Whether the caller may send a call that names these. A conversation nobody
    /// has becomes the caller's when `starts`: a client may choose its id.
    pub async fn enter(&mut self, named: &Named, starts: bool) -> Result<(), Denied> {
        let tasks = named.tasks.iter().map(|id| id_of(OwnedKind::Task, id, false));
        let context = named.context.iter().map(|id| OwnedId { named: true, ..id_of(OwnedKind::Context, id, starts) });
        let ids: Vec<OwnedId> = tasks.chain(context).collect();
        if starts && ids.is_empty() {
            // Its answer will have ids to record: not sent where no one could.
            self.ask(Vec::new()).await?;
        }
        self.settle(ids).await?;
        if !named.tasks.iter().all(|id| self.has(OwnedKind::Task, id)) {
            return Err(Denied::NoSuchTask);
        }
        if !named.context.iter().all(|id| self.has(OwnedKind::Context, id)) {
            return Err(Denied::Context);
        }
        Ok(())
    }

    /// Take what an answer is about as the caller's: the envelope as the agent sent it,
    /// or one event of a stream. `asked` is the one task a call was about.
    pub async fn receive(&mut self, envelope: &Value, asked: Option<&str>) -> Result<(), Denied> {
        let given = given_in(envelope).map_err(|_| Denied::Garbled)?;
        let answered = answers(envelope);
        let Given { task, context } = given.unwrap_or_default();
        if let Some(asked) = asked
            && (answered || task.is_some())
            && !same_id(task.as_deref(), asked)
        {
            return Err(Denied::Answer);
        }
        if let Some(follows) = &self.follows
            && (answered || task.is_some() || context.is_some())
            && !same_id(task.as_deref(), follows)
        {
            return Err(Denied::Answer);
        }
        let ids = [(OwnedKind::Task, &task), (OwnedKind::Context, &context)];
        let claims = ids.iter().filter_map(|(kind, id)| Some(id_of(*kind, id.as_deref()?, true))).collect();
        self.record(claims).await?;
        if ids.iter().all(|(kind, id)| id.as_ref().is_none_or(|id| self.has(*kind, id))) { Ok(()) } else { Err(Denied::Answer) }
    }

    /// Which of these tasks are the caller's: their own, in a conversation of theirs.
    pub async fn own_tasks(&mut self, tasks: &[Given]) -> Result<Vec<bool>, Denied> {
        let mut seen = HashSet::new();
        let ids = tasks.iter().flat_map(|t| [(OwnedKind::Task, &t.task), (OwnedKind::Context, &t.context)]);
        let asked: Vec<OwnedId> = ids
            .filter_map(|(kind, id)| Some(id_of(kind, id.as_deref()?, false)))
            .filter(|i| seen.insert(i.clone()))
            .collect();
        for some in asked.chunks(OWNER_MAX_IDS) {
            self.settle(some.to_vec()).await?;
        }
        // One of the caller's made before the agent named its conversation: `GetTask` would
        // claim it too.
        for given in tasks {
            if let (Some(task), Some(context)) = (&given.task, &given.context)
                && self.has(OwnedKind::Task, task)
                && !self.has(OwnedKind::Context, context)
            {
                self.settle(vec![id_of(OwnedKind::Context, context, true)]).await?;
            }
        }
        Ok(tasks
            .iter()
            .map(|t| {
                t.task.as_ref().is_some_and(|id| self.has(OwnedKind::Task, id))
                    && t.context.as_ref().is_none_or(|id| self.has(OwnedKind::Context, id))
            })
            .collect())
    }

    fn has(&self, kind: OwnedKind, id: &str) -> bool {
        self.own.contains(&(kind, id_key(id)))
    }

    /// [`Self::settle`] for what the agent already did: tried again before it is given up.
    async fn record(&mut self, ids: Vec<OwnedId>) -> Result<(), Denied> {
        for wait in RECORD_AGAIN_AFTER {
            match self.settle(ids.clone()).await {
                Err(Denied::Unknown) => tokio::time::sleep(wait).await,
                settled => return settled,
            }
        }
        self.settle(ids).await.map_err(|_| Denied::Unrecorded)
    }

    async fn settle(&mut self, mut ids: Vec<OwnedId>) -> Result<(), Denied> {
        ids.retain(|i| !self.own.contains(&(i.kind, i.id_key.clone())));
        if ids.is_empty() { Ok(()) } else { self.ask(ids).await }
    }

    async fn ask(&mut self, ids: Vec<OwnedId>) -> Result<(), Denied> {
        let request = OwnerRequest {
            tenant_id: self.tenant_id.uuid(),
            agent_id: self.agent_id.uuid(),
            agent_key: self.agent_key.clone(),
            workspace_id: self.workspace_id.uuid(),
            account_id: self.account_id.uuid(),
            ids: ids.clone(),
        };
        let owned = self.owners.ask(request).await.and_then(|owned| {
            if owned.len() == ids.len() { Ok(owned) } else { Err("an answer about other ids".to_string()) }
        });
        match owned {
            Ok(owned) => {
                self.own.extend(ids.into_iter().zip(owned).filter(|(_, mine)| *mine).map(|(i, _)| (i.kind, i.id_key)));
                Ok(())
            }
            Err(e) => {
                tracing::warn!(tenant_id = %self.tenant_id, "a2a: the admin service did not say whose a task is: {e}");
                Err(Denied::Unknown)
            }
        }
    }
}

/// One key for the spellings an agent may read as one id: a UUID in any of its forms, and
/// blanks around an id. Another spelling of someone's conversation is not a new one.
fn id_key(id: &str) -> String {
    use sha2::Digest as _;
    let id = id.trim();
    let uuid = Uuid::parse_str(id).map(|u| u.to_string());
    hex::encode(sha2::Sha256::digest(uuid.as_deref().unwrap_or(id).as_bytes()))
}

fn same_id(a: Option<&str>, b: &str) -> bool {
    a.is_some_and(|a| id_key(a) == id_key(b))
}

fn id_of(kind: OwnedKind, id: &str, claim: bool) -> OwnedId {
    OwnedId { kind, id_key: id_key(id), claim, named: false }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// The admin service's table, in memory.
    #[derive(Default)]
    pub(crate) struct Table {
        rows: Mutex<HashMap<(OwnedKind, String), Uuid>>,
        pub(crate) asked: Mutex<Vec<Vec<OwnedId>>>,
        pub(crate) down: std::sync::atomic::AtomicBool,
        /// How many questions go unanswered before one is.
        pub(crate) misses: std::sync::atomic::AtomicUsize,
    }

    impl KnowsOwners for Table {
        fn ask(&self, request: OwnerRequest) -> BoxFuture<'static, Result<Vec<bool>, String>> {
            self.asked.lock().unwrap().push(request.ids.clone());
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return futures::future::ready(Err("down".to_string())).boxed();
            }
            let missed = |n: usize| n.checked_sub(1);
            use std::sync::atomic::Ordering::SeqCst;
            if self.misses.try_update(SeqCst, SeqCst, missed).is_ok() {
                return futures::future::ready(Err("missed".to_string())).boxed();
            }
            let mut rows = self.rows.lock().unwrap();
            // All or none, as the admin service does.
            let free = |i: &OwnedId| match rows.get(&(i.kind, i.id_key.clone())) {
                Some(owner) => *owner == request.account_id,
                None => i.claim,
            };
            let takes = request.ids.iter().all(free);
            let owned = request
                .ids
                .into_iter()
                .map(|i| {
                    let key = (i.kind, i.id_key);
                    if i.claim && takes {
                        rows.entry(key.clone()).or_insert(request.account_id);
                    }
                    rows.get(&key) == Some(&request.account_id)
                })
                .collect();
            futures::future::ready(Ok(owned)).boxed()
        }
    }

    pub(crate) fn caller(owners: &Arc<Table>, account: u128) -> Ownership {
        Ownership {
            owners: owners.clone(),
            tenant_id: TenantId::from_credential(Uuid::from_u128(1)),
            agent_id: A2aAgentId::new(Uuid::from_u128(2)),
            agent_key: "00".repeat(32),
            workspace_id: WorkspaceId::new(Uuid::from_u128(3)),
            account_id: A2aAccount::new(Uuid::from_u128(account)),
            follows: None,
            own: HashSet::new(),
        }
    }

    fn given(task: &str, context: Option<&str>) -> Given {
        Given { task: Some(task.to_string()), context: context.map(str::to_string) }
    }

    fn named(task: Option<&str>, context: Option<&str>) -> Named {
        Named { tasks: task.iter().map(|t| t.to_string()).collect(), context: context.map(str::to_string) }
    }

    #[tokio::test]
    async fn a_task_is_reached_by_who_started_it_alone() {
        let table = Arc::new(Table::default());
        caller(&table, 10).receive(&json!({"task": {"id": "t", "contextId": "c"}}), None).await.unwrap();
        assert_eq!(caller(&table, 10).enter(&named(Some("t"), Some("c")), true).await, Ok(()));
        for (task, context, why) in [
            (Some("t"), None, Denied::NoSuchTask),
            (None, Some("c"), Denied::Context),
            (Some("never"), None, Denied::NoSuchTask),
        ] {
            assert_eq!(caller(&table, 11).enter(&named(task, context), true).await, Err(why));
        }
        // A conversation of one's own choice, and not one a list only asks about.
        assert_eq!(caller(&table, 11).enter(&named(None, Some("new")), false).await, Err(Denied::Context));
        assert_eq!(caller(&table, 11).enter(&named(None, Some("new")), true).await, Ok(()));
        assert_eq!(caller(&table, 10).enter(&named(None, Some("new")), true).await, Err(Denied::Context));
    }

    #[tokio::test]
    async fn an_answer_about_someone_elses_is_not_given() {
        let table = Arc::new(Table::default());
        caller(&table, 10).receive(&json!({"task": {"id": "t", "contextId": "c"}}), None).await.unwrap();
        for result in [
            json!({"task": {"id": "t"}}),
            json!({"message": {"parts": [], "contextId": "c"}}),
            json!({"statusUpdate": {"taskId": "t", "contextId": "mine"}}),
            json!({"id": "t", "status": {}}),
            json!({"error": {"code": 1}, "result": {"taskId": "t", "status": {}}}),
            json!({"jsonrpc": "2.0", "id": 1, "result": {"message": {"task_id": "t", "parts": []}}}),
        ] {
            assert_eq!(caller(&table, 11).receive(&result, None).await, Err(Denied::Answer), "{result}");
        }
        for garbled in [json!({"tasks": [{"id": "x"}]}), json!({"result": [{"taskId": "t"}]}), json!([{"task": {"id": "x"}}])] {
            assert_eq!(caller(&table, 10).receive(&garbled, None).await, Err(Denied::Garbled), "{garbled}");
        }
        // Another task than the one asked for, though it is the caller's.
        let mut own = caller(&table, 10);
        own.receive(&json!({"task": {"id": "u"}}), None).await.unwrap();
        assert_eq!(own.receive(&json!({"id": "u"}), Some("t")).await, Err(Denied::Answer));
        assert_eq!(own.receive(&json!({"result": {"status": {}}}), Some("t")).await, Err(Denied::Answer), "names none");
        assert_eq!(own.receive(&json!({"id": "t"}), Some("t")).await, Ok(()));
        let error = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32001}});
        assert_eq!(own.receive(&error, Some("t")).await, Ok(()), "a refusal of the agent's");
    }

    #[tokio::test(start_paused = true)]
    async fn where_no_one_can_say_nothing_passes() {
        let table = Arc::new(Table::default());
        table.down.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut call = caller(&table, 10);
        assert_eq!(call.enter(&named(Some("t"), None), true).await, Err(Denied::Unknown));
        assert_eq!(call.receive(&json!({"task": {"id": "t"}}), None).await, Err(Denied::Unrecorded));
        assert_eq!(call.own_tasks(&[given("t", None)]).await, Err(Denied::Unknown));
        // Its answer could not be recorded, so a new conversation is not started.
        assert_eq!(call.enter(&Named::default(), true).await, Err(Denied::Unknown));
        // What names nothing asks nothing.
        assert_eq!(call.enter(&Named::default(), false).await, Ok(()));
        assert_eq!(call.receive(&json!({"message": {"parts": []}}), None).await, Ok(()));
    }

    /// The agent has done its work by then: one missed answer does not lose it.
    #[tokio::test(start_paused = true)]
    async fn an_answer_is_recorded_after_a_missed_try() {
        let table = Arc::new(Table::default());
        for (misses, recorded) in [(RECORD_AGAIN_AFTER.len(), Ok(())), (RECORD_AGAIN_AFTER.len() + 1, Err(Denied::Unrecorded))] {
            table.misses.store(misses, std::sync::atomic::Ordering::SeqCst);
            let task = json!({"task": {"id": format!("t-{misses}")}});
            assert_eq!(caller(&table, 10).receive(&task, None).await, recorded, "{misses}");
        }
        table.misses.store(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(caller(&table, 10).enter(&named(Some("t"), None), true).await, Err(Denied::Unknown), "nothing done yet");
    }

    /// A task an agent makes in someone else's conversation is not given, and is not
    /// the caller's afterwards: not by its id, nor in a list.
    #[tokio::test]
    async fn a_task_in_someone_elses_conversation_is_no_ones_to_read() {
        let table = Arc::new(Table::default());
        caller(&table, 10).receive(&json!({"task": {"id": "t", "contextId": "c"}}), None).await.unwrap();
        let mut other = caller(&table, 11);
        assert_eq!(other.receive(&json!({"task": {"id": "u", "contextId": "c"}}), None).await, Err(Denied::Answer));
        assert_eq!(caller(&table, 11).enter(&named(Some("u"), None), true).await, Err(Denied::NoSuchTask));
        // One made before its conversation was named.
        other.receive(&json!({"task": {"id": "v"}}), None).await.unwrap();
        let list = [given("v", Some("c")), given("v", None), given("v", Some("fresh")), given("t", Some("c"))];
        assert_eq!(caller(&table, 11).own_tasks(&list).await, Ok(vec![false, true, true, false]));
        assert_eq!(caller(&table, 10).own_tasks(&list).await, Ok(vec![false, false, false, true]));
        // Nobody's, in the caller's conversation: it may be older than what is known here.
        assert_eq!(caller(&table, 10).own_tasks(&[given("old", Some("c"))]).await, Ok(vec![false]));
        assert_eq!(caller(&table, 10).enter(&named(Some("old"), None), true).await, Err(Denied::NoSuchTask));
    }

    #[tokio::test]
    async fn another_spelling_of_an_id_is_the_same_id() {
        let table = Arc::new(Table::default());
        let context = "3f2a9c1e-7b5d-4c1a-9e8f-0a1b2c3d4e5f";
        caller(&table, 10).receive(&json!({"task": {"id": context, "contextId": context}}), None).await.unwrap();
        for spelling in [context.to_uppercase(), context.replace('-', ""), format!(" {context}"), format!("{{{context}}}")] {
            let other = caller(&table, 11).enter(&named(None, Some(&spelling)), true).await;
            assert_eq!(other, Err(Denied::Context), "{spelling:?}");
            let mut own = caller(&table, 10);
            assert_eq!(own.enter(&named(Some(&spelling), Some(&spelling)), true).await, Ok(()), "{spelling:?}");
            own.receive(&json!({"id": context, "status": {}}), Some(&spelling)).await.unwrap();
        }
        // No UUID: an agent may have both, one person's each.
        for (one, two) in [("aB3", "Ab3"), ("a", "b")] {
            assert_ne!(id_key(one), id_key(two));
        }
    }

    #[tokio::test]
    async fn a_stream_opened_on_a_task_takes_no_other() {
        let table = Arc::new(Table::default());
        let mut call = caller(&table, 10);
        call.follows = Some("t".to_string());
        let event = |ids: Value| json!({"id": 1, "result": {"statusUpdate": ids}});
        for other in [json!({"taskId": "old"}), json!({"taskId": "old", "contextId": "c"}), json!({"contextId": "c"})] {
            assert_eq!(call.receive(&event(other.clone()), None).await, Err(Denied::Answer), "{other}");
        }
        let unnamed = json!({"id": 1, "result": {"status": {"message": {"parts": []}}}});
        assert_eq!(call.receive(&unnamed, None).await, Err(Denied::Answer));
        let bare = json!({"statusUpdate": {"status": {"message": {"parts": []}}}});
        assert_eq!(call.receive(&bare, None).await, Err(Denied::Answer));
        assert!(table.asked.lock().unwrap().is_empty(), "nothing was claimed");
        assert_eq!(call.receive(&event(json!({"taskId": "t", "contextId": "c"})), None).await, Ok(()));
        assert_eq!(call.receive(&json!({"id": 1, "error": {"code": 1, "message": "no"}}), None).await, Ok(()));
    }

    #[tokio::test]
    async fn an_id_is_asked_about_once_in_a_call_and_a_list_in_bounded_parts() {
        let table = Arc::new(Table::default());
        let mut call = caller(&table, 10);
        for _ in 0..3 {
            call.receive(&json!({"statusUpdate": {"taskId": "t", "contextId": "c"}}), None).await.unwrap();
        }
        assert_eq!(table.asked.lock().unwrap().len(), 1);
        let mut ids: Vec<Given> = (0..OWNER_MAX_IDS).map(|i| given(&format!("other-{i}"), None)).collect();
        ids.extend([given("t", None), Given::default(), given("last", None)]);
        let own = call.own_tasks(&ids).await.unwrap();
        assert_eq!(own.iter().filter(|mine| **mine).count(), 1);
        assert!(own[OWNER_MAX_IDS]);
        assert!(table.asked.lock().unwrap().iter().all(|ids| ids.len() <= OWNER_MAX_IDS));
    }

    /// An answer that is not one per id says nothing of any: it is no refusal.
    #[tokio::test]
    async fn an_answer_about_other_ids_is_no_answer() {
        struct Says(Vec<bool>);
        impl KnowsOwners for Says {
            fn ask(&self, _: OwnerRequest) -> BoxFuture<'static, Result<Vec<bool>, String>> {
                futures::future::ready(Ok(self.0.clone())).boxed()
            }
        }
        for (says, entered) in [
            (vec![], Err(Denied::Unknown)),
            (vec![true, true], Err(Denied::Unknown)),
            (vec![false], Err(Denied::NoSuchTask)),
            (vec![true], Ok(())),
        ] {
            let mut own = Ownership { owners: Arc::new(Says(says.clone())), ..caller(&Arc::default(), 10) };
            assert_eq!(own.enter(&named(Some("t"), None), true).await, entered, "{says:?}");
        }
    }
}
