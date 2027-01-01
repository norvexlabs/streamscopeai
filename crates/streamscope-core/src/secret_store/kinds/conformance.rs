//! The cases that every kind passes, against a server that answers as its vendor
//! says. A kind's test writes the wire; this decides what each answer must mean.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::IntoResponse;

use crate::secret_store::backend::{Backend, Content, Outcome, Unusable, Why};
use crate::secret_store::declared::{Made, Secrets, Settings};
use crate::secret_store::reference::SecretPath;

/// The secret the declared store signs in with.
pub const SECRET: &str = "sign-in-secret";

/// What the mock answers for a path, by the last part of it (its flat name's too).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    Value,
    Absent,
    Deleted,
    Denied,
    Throttled,
    Down,
    Redirect,
}

#[derive(Default)]
struct Inner {
    /// Sign-ins so far; the last one's access is the one accepted.
    signed_in: AtomicU32,
    /// Everything given before is refused.
    ended: AtomicU32,
    /// How often the value changed.
    changes: AtomicU32,
    /// Something in front of the store answers in its place.
    hidden: std::sync::Mutex<Option<&'static str>>,
    /// What an access may do, for a server that says it; `None`: as one is made by default.
    policies: std::sync::OnceLock<Vec<&'static str>>,
}

/// What the mock server of a kind keeps.
#[derive(Clone, Default)]
pub struct Mock(Arc<Inner>);

impl Mock {
    /// The case that a path names: it ends with `value`, `absent`, `deleted`, `denied`,
    /// `throttled`, `down` or `redirect`.
    pub fn case(&self, path: &str) -> Case {
        [
            ("value", Case::Value),
            ("absent", Case::Absent),
            ("deleted", Case::Deleted),
            ("denied", Case::Denied),
            ("throttled", Case::Throttled),
            ("down", Case::Down),
            ("redirect", Case::Redirect),
        ]
        .into_iter()
        .find_map(|(end, case)| path.ends_with(end).then_some(case))
        .unwrap_or_else(|| panic!("the mock was asked for {path}"))
    }

    /// The value now, and the number of its version.
    pub fn value(&self) -> String {
        format!("value-{}", self.version())
    }

    pub fn version(&self) -> u32 {
        self.0.changes.load(Ordering::SeqCst) + 1
    }

    /// A new access, for a server where one signs in.
    pub fn sign_in(&self) -> String {
        format!("access-{}", self.0.signed_in.fetch_add(1, Ordering::SeqCst) + 1)
    }

    pub fn policies(&self) -> Vec<&'static str> {
        self.0.policies.get().cloned().unwrap_or_else(|| vec!["default", "acme"])
    }

    pub fn with_policies(self, policies: &[&'static str]) -> Self {
        let _ = self.0.policies.set(policies.to_vec());
        self
    }

    /// Every access given so far ends.
    pub fn end_all(&self) {
        self.0.ended.store(self.0.signed_in.load(Ordering::SeqCst), Ordering::SeqCst);
    }

    /// Whether `access` was given and has not ended.
    pub fn accepts(&self, access: &str) -> bool {
        access
            .strip_prefix("access-")
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| n > self.0.ended.load(Ordering::SeqCst) && n <= self.0.signed_in.load(Ordering::SeqCst))
    }
}

/// `make` with settings written as YAML, or why it refuses them.
pub fn made(make: fn(&Settings) -> Result<Made, String>, settings: &str, secrets: &[(&str, &str)]) -> Result<Made, String> {
    make(&Settings {
        settings: yaml_serde::from_str(settings).expect("the test's settings"),
        secrets: Secrets::new(secrets.iter().map(|(k, v)| (k.to_string(), v.to_string()))),
    })
}

/// Serve `app` and give its address, for what is special to a kind.
pub async fn serve(app: axum::Router<Mock>, mock: Mock) -> String {
    crate::test_egress::install();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app.with_state(mock)).await });
    address
}

/// A file that holds `token`, as a platform mounts one.
pub fn token_file(token: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("token-{}", uuid::Uuid::new_v4()));
    std::fs::write(&path, format!("{token}\n")).unwrap();
    path
}

pub struct Run<M> {
    app: axum::Router<Mock>,
    make: M,
    path: Box<dyn Fn(&str) -> String>,
    field: Option<&'static str>,
    denied: Outcome,
    absent: Outcome,
    signs_in: bool,
    retry_after: bool,
}

/// The cases for the store that `make(address, secret)` declares, served by `app`.
pub fn run<M: Fn(&str, &str) -> Result<Made, String>>(app: axum::Router<Mock>, make: M) -> Run<M> {
    let path = Box::new(|case: &str| format!("acme/{case}"));
    Run { app, make, path, field: None, denied: Outcome::Denied, absent: Outcome::NotFound, signs_in: true, retry_after: true }
}

impl<M: Fn(&str, &str) -> Result<Made, String>> Run<M> {
    /// What stands before the case's name in a path: `acme/` unless said. A flat
    /// store has `acme-` or nothing.
    pub fn prefix(self, prefix: &'static str) -> Self {
        self.path(move |case| format!("{prefix}{case}"))
    }

    /// The path of a case, for a store whose names have a fixed form. It ends with the
    /// case's name.
    pub fn path(self, path: impl Fn(&str) -> String + 'static) -> Self {
        Self { path: Box::new(path), ..self }
    }

    /// The field that holds the value. Without it, the item is one text.
    pub fn field(self, field: &'static str) -> Self {
        Self { field: Some(field), ..self }
    }

    /// What the vendor's answer for a secret one may not read must be.
    pub fn denied(self, denied: Outcome) -> Self {
        Self { denied, ..self }
    }

    /// What the vendor's answer for a secret that is not there must be.
    pub fn absent(self, absent: Outcome) -> Self {
        Self { absent, ..self }
    }

    /// The store has a fixed credential and no sign-in: none ends, and a wrong one is
    /// refused at the read.
    pub fn no_sign_in(self) -> Self {
        Self { signs_in: false, ..self }
    }

    /// The vendor never says how long to wait.
    pub fn no_retry_after(self) -> Self {
        Self { retry_after: false, ..self }
    }

    pub async fn check(self) {
        let mock = Mock::default();
        let in_front = axum::middleware::from_fn_with_state(mock.clone(), async |State(mock): State<Mock>, request: Request, next: Next| {
            let hidden = *mock.0.hidden.lock().unwrap();
            if let Some(page) = hidden {
                return (StatusCode::NOT_FOUND, page).into_response();
            }
            next.run(request).await
        });
        let address = serve(self.app.clone().layer(in_front), mock.clone()).await;
        let store = (self.make)(&address, SECRET).unwrap_or_else(|e| panic!("the declaration is refused: {e}")).backend;
        let read = async |store: &dyn Backend, case: &str| {
            let path = SecretPath::parse(&(self.path)(case)).unwrap();
            store.check_path(&path).unwrap();
            store.read(&path, false).await
        };
        let value = |outcome: &Outcome| match outcome {
            Outcome::Value { content, .. } => content.credential(self.field).unwrap_or_else(|e| panic!("{e:?}")).to_string(),
            other => panic!("expected a value: {other:?}"),
        };

        let first = read(&*store, "value").await;
        assert_eq!(value(&first), "value-1");
        if let Outcome::Value { content, .. } = &first {
            let absent = content.credential(Some("not-a-field"));
            assert!(matches!(absent, Err(Unusable::NoSuchField | Unusable::NoFields)), "{absent:?}");
            if self.field.is_some() && !matches!(content, Content::Text(_)) {
                assert_eq!(content.credential(None), Err(Unusable::FieldNeeded));
            }
        }
        // Rotated in the store: the next read has it, and its version when there is one.
        mock.0.changes.store(1, Ordering::SeqCst);
        let second = read(&*store, "value").await;
        assert_eq!(value(&second), "value-2");
        if let (Outcome::Value { version: Some(a), .. }, Outcome::Value { version: Some(b), .. }) = (&first, &second) {
            assert_ne!(a, b, "the version");
        }

        assert_eq!(read(&*store, "absent").await, self.absent, "absent");
        assert!(
            matches!(read(&*store, "deleted").await, Outcome::NotFound | Outcome::NotFoundOrDenied),
            "a deleted secret stops its value"
        );
        assert_eq!(read(&*store, "denied").await, self.denied, "denied");
        for (case, why) in [("throttled", Why::Throttled), ("down", Why::Failing), ("redirect", Why::Failing)] {
            let outcome = read(&*store, case).await;
            let Outcome::Unavailable(unavailable) = &outcome else { panic!("{case}: {outcome:?}") };
            assert_eq!(unavailable.why, why, "{case}: {unavailable:?}");
            if case == "throttled" && self.retry_after {
                assert_eq!(unavailable.retry_after, Some(Duration::from_secs(7)));
            }
            assert!(!format!("{unavailable:?}").contains(SECRET) && !unavailable.detail.contains("access-"), "{unavailable:?}");
        }

        // What a proxy that does not find the store says ends no value.
        for page in ["<html>404 page not found</html>", r#"{"message":"no Route matched with those values"}"#, r#"{"error":"not found"}"#, "{}"] {
            *mock.0.hidden.lock().unwrap() = Some(page);
            let outcome = read(&*store, "value").await;
            assert!(matches!(&outcome, Outcome::Unavailable(_)), "{page}: {outcome:?}");
        }
        *mock.0.hidden.lock().unwrap() = None;

        let wrong = (self.make)(&address, "another-secret").unwrap().backend;
        let refused = read(&*wrong, "value").await;
        assert!(matches!(&refused, Outcome::Unavailable(u) if u.why == Why::SignInRefused), "a wrong sign-in: {refused:?}");
        if self.signs_in {
            // Every access given so far ends: one new sign-in, and the read succeeds.
            // They are older than what a store with an unclear refusal asks for.
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(61)).await;
            tokio::time::resume();
            let before = mock.0.signed_in.load(Ordering::SeqCst);
            mock.0.ended.store(before, Ordering::SeqCst);
            assert_eq!(value(&read(&*store, "value").await), "value-2");
            assert_eq!(mock.0.signed_in.load(Ordering::SeqCst), before + 1, "it signs in once");
            // And no more than once for each read before.
            assert_eq!(value(&read(&*store, "value").await), "value-2");
            assert_eq!(mock.0.signed_in.load(Ordering::SeqCst), before + 1);
        }

        // Nobody there.
        let gone = (self.make)("http://127.0.0.1:1", SECRET).unwrap().backend;
        let outcome = read(&*gone, "value").await;
        assert!(matches!(&outcome, Outcome::Unavailable(u) if u.why == Why::Unreachable), "{outcome:?}");
    }
}
