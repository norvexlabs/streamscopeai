//! The door of a model or MCP request: a gateway key, or the access token an app
//! forwards for the person using it.
//!
//! A person this gateway's configuration does not list is asked about: the token
//! goes to the admin service, which verifies it again, adds the person or says
//! why not, and the request is served from that answer. Whatever the answer, the
//! configuration stays the only memory of who may come in: until it lists the
//! person (a sync interval) each of their requests asks again, so nothing here
//! can be out of date.
//!
//! Two things keep one person's burst from becoming the admin service's: the
//! requests carrying one token wait for one answer, and a refusal is repeated
//! for [`REFUSAL_TTL`]. Both are keyed by the token itself, so a new token — the
//! missing role granted meanwhile, say — is judged at once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use futures::FutureExt as _;
use futures::future::{BoxFuture, Shared};

use super::AppState;
use crate::auth::apps::{self, AppMember, Door};
use crate::auth::{self, TenantRequestCtx};
use crate::error::{AppError, AuthError};

/// How long a refusal answers for the token it was given to.
pub const REFUSAL_TTL: Duration = Duration::from_secs(60);

/// The most refusals remembered. Every one is of a token the provider signed
/// for this app; past this many, forgetting them all only costs a question each.
const MAX_REFUSALS: usize = 10_000;

/// What the admin service said of a token's person.
#[derive(Debug, Clone)]
pub enum Admission {
    /// Into this app, as this member of its workspace.
    Admitted { app_id: uuid::Uuid, member: AppMember },
    /// Why not, in words for the person and their administrator.
    Refused(String),
}

/// Asks the admin service about a token's person; `None` when it did not answer.
pub trait AskAdmission: Send + Sync {
    fn ask(&self, token: String) -> BoxFuture<'static, Option<Admission>>;
}

type TokenDigest = [u8; 32];
type Answer = Shared<BoxFuture<'static, Option<Admission>>>;

#[derive(Default)]
struct Waiting {
    asked: HashMap<TokenDigest, Answer>,
    refused: HashMap<TokenDigest, (Instant, String)>,
}

/// The questions in flight and the refusals still standing.
pub struct AppDoor {
    admin: Arc<dyn AskAdmission>,
    waiting: Arc<Mutex<Waiting>>,
}

fn lock(waiting: &Mutex<Waiting>) -> MutexGuard<'_, Waiting> {
    waiting.lock().unwrap_or_else(|e| e.into_inner())
}

impl AppDoor {
    pub fn new(admin: Arc<dyn AskAdmission>) -> Self {
        Self { admin, waiting: Arc::default() }
    }

    async fn ask(&self, token: &str) -> Option<Admission> {
        let digest = crate::auth::virtual_key::key_digest(token);
        let answer = {
            let mut waiting = lock(&self.waiting);
            if let Some((at, why)) = waiting.refused.get(&digest)
                && at.elapsed() < REFUSAL_TTL
            {
                return Some(Admission::Refused(why.clone()));
            }
            match waiting.asked.get(&digest) {
                Some(answer) => answer.clone(),
                None => {
                    // Its own task: the caller that asked first may hang up, and
                    // the others still wait. It cannot end before it is listed,
                    // as ending takes the lock held here.
                    let question = self.admin.ask(token.to_string());
                    let shared = self.waiting.clone();
                    let task = tokio::spawn(async move {
                        let answer = std::panic::AssertUnwindSafe(question).catch_unwind().await.ok().flatten();
                        let mut waiting = lock(&shared);
                        waiting.asked.remove(&digest);
                        if let Some(Admission::Refused(why)) = &answer {
                            waiting.refused.retain(|_, (at, _)| at.elapsed() < REFUSAL_TTL);
                            if waiting.refused.len() >= MAX_REFUSALS {
                                waiting.refused.clear();
                            }
                            waiting.refused.insert(digest, (Instant::now(), why.clone()));
                        }
                        answer
                    });
                    let answer = task.map(|r| r.ok().flatten()).boxed().shared();
                    waiting.asked.insert(digest, answer.clone());
                    answer
                }
            }
        };
        answer.await
    }
}

/// Which gateway keys a route takes beside an app's token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mount {
    /// `/v1/*`: the gateway's own keys.
    Proxy,
    /// A route that forwards no upstream credential (`GET /v1/models`,
    /// `count_tokens`): keys of either format (the `/fwd` wrappers inject their
    /// already-validated `vk-` path key in `x-api-key`).
    Any,
}

impl AppState {
    /// Authenticate the credential of a model or media request: an app's token
    /// when it came in `Authorization: Bearer` and has a JWT's shape
    /// ([`apps::carries_an_app_token`]), else a key `mount` takes.
    pub async fn authenticate_request(
        &self,
        headers: &HeaderMap,
        credential: &str,
        mount: Mount,
    ) -> Result<TenantRequestCtx, AppError> {
        if apps::carries_an_app_token(headers, credential) {
            return self.authenticate_app(credential).await;
        }
        let registry = self.tenant_registry.load();
        match mount {
            Mount::Proxy => auth::authenticate_proxy(credential, &registry),
            Mount::Any => auth::authenticate(credential, &registry),
        }
    }

    /// Authenticate an app's token, asking the admin service about a person this
    /// configuration does not settle. Without its answer the person gets a 503
    /// and may try again; everybody the configuration lists is served.
    pub async fn authenticate_app(&self, token: &str) -> Result<TenantRequestCtx, AppError> {
        let door = apps::judge(token, &self.tenant_registry.load())?;
        let asked = match door {
            Door::Served(ctx) => return Ok(ctx),
            Door::Ask(asked) => asked,
        };
        match self.app_door.ask(token).await {
            Some(Admission::Admitted { app_id, member }) if app_id == asked.app_id() => asked.admitted(&member),
            Some(Admission::Refused(why)) => Err(AppError::Auth(AuthError::Forbidden(why))),
            // No answer, or one about another app: this configuration is not the
            // admin service's, and will be within a sync interval.
            Some(Admission::Admitted { .. }) | None => Err(AppError::Auth(AuthError::ServiceUnavailable(
                "this person is new here and cannot be added right now: try again shortly".to_string(),
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Admin {
        asked: AtomicUsize,
        answer: Option<Admission>,
    }

    impl AskAdmission for Admin {
        fn ask(&self, _token: String) -> BoxFuture<'static, Option<Admission>> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            let answer = self.answer.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                answer
            }
            .boxed()
        }
    }

    fn door(answer: Option<Admission>) -> (Arc<Admin>, AppDoor) {
        let admin = Arc::new(Admin { asked: AtomicUsize::new(0), answer });
        (admin.clone(), AppDoor::new(admin))
    }

    fn dana() -> Admission {
        Admission::Admitted { app_id: uuid::Uuid::nil(), member: AppMember {
            link: apps::PersonLink::Subject("dana".into()),
            user_id: uuid::Uuid::nil(),
            email: None,
            display_name: None,
            user_rate_override: None,
        } }
    }

    #[tokio::test]
    async fn one_tokens_burst_is_one_question_and_another_token_is_another() {
        let (admin, door) = door(Some(dana()));
        let answers = futures::future::join_all((0..50).map(|_| door.ask("one"))).await;
        assert!(answers.iter().all(|a| matches!(a, Some(Admission::Admitted { .. }))));
        assert_eq!(admin.asked.load(Ordering::SeqCst), 1);
        door.ask("two").await;
        assert_eq!(admin.asked.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn only_a_refusal_is_remembered_and_only_for_its_own_token() {
        let (admin, admitted) = door(Some(dana()));
        admitted.ask("one").await;
        admitted.ask("one").await;
        assert_eq!(admin.asked.load(Ordering::SeqCst), 2, "an admission is not a memory of who may come in");

        let (admin, silent) = door(None);
        assert!(silent.ask("one").await.is_none());
        assert!(silent.ask("one").await.is_none());
        assert_eq!(admin.asked.load(Ordering::SeqCst), 2, "no answer is not a refusal");

        let (admin, refusing) = door(Some(Admission::Refused("no".into())));
        refusing.ask("one").await;
        assert!(matches!(refusing.ask("one").await, Some(Admission::Refused(why)) if why == "no"));
        assert_eq!(admin.asked.load(Ordering::SeqCst), 1);
        refusing.ask("new token").await;
        assert_eq!(admin.asked.load(Ordering::SeqCst), 2);
        // Past its time it is asked again.
        for (at, _) in lock(&refusing.waiting).refused.values_mut() {
            *at = Instant::now().checked_sub(REFUSAL_TTL).unwrap();
        }
        refusing.ask("one").await;
        assert_eq!(admin.asked.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn the_others_are_answered_when_the_first_caller_hangs_up() {
        let (admin, door) = door(Some(dana()));
        let door = Arc::new(door);
        let first = tokio::spawn({
            let door = door.clone();
            async move { door.ask("one").await }
        });
        tokio::time::sleep(Duration::from_millis(5)).await;
        first.abort();
        assert!(matches!(door.ask("one").await, Some(Admission::Admitted { .. })));
        assert_eq!(admin.asked.load(Ordering::SeqCst), 1);
        assert!(lock(&door.waiting).asked.is_empty());
    }
}
