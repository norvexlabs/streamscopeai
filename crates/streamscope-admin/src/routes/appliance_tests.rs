//! The daemon's wire, held at the lowest level that can see it: a fake of
//! the app socket's `/v1` API, in process, on a real unix socket. Each case
//! asserts what admin-api sends (method, path, bearer, body) and decodes a
//! reply shaped as the daemon's own structs encode it.

use super::*;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

const TOKEN: &str = "host-token-for-tests";

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    uri: String,
    auth: Option<String>,
    body: serde_json::Value,
}

type Replies = Vec<(&'static str, &'static str, u16, serde_json::Value)>;

struct Fake {
    host: Host,
    seen: Arc<Mutex<Vec<Seen>>>,
    socket: PathBuf,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

impl Fake {
    fn only(&self) -> Seen {
        let seen = self.seen.lock().expect("lock");
        assert_eq!(seen.len(), 1, "one request expected, got {seen:?}");
        seen[0].clone()
    }
}

/// Serve `replies` — `(method, path with query, status, body)` — on a fresh
/// socket. Anything else answers 404, as the daemon's mux does.
async fn fake(replies: Replies) -> Fake {
    static N: AtomicU32 = AtomicU32::new(0);
    let socket = std::env::temp_dir().join(format!(
        "ss-host-{}-{}.sock",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&socket);
    let listener = tokio::net::UnixListener::bind(&socket).expect("bind the fake socket");
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let log = seen.clone();
    let replies = Arc::new(replies);
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let log = log.clone();
        let replies = replies.clone();
        async move {
            let method = req.method().to_string();
            let uri = req.uri().to_string();
            let auth = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = axum::body::to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
            let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            log.lock().expect("lock").push(Seen { method: method.clone(), uri: uri.clone(), auth, body });
            let (status, reply) = replies
                .iter()
                .find(|(m, p, _, _)| *m == method && *p == uri)
                .map(|(_, _, s, b)| (*s, b.clone()))
                .unwrap_or((404, serde_json::json!({"error": "404 page not found"})));
            (StatusCode::from_u16(status).expect("status"), Json(reply))
        }
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Fake { host: Host::at(&socket, TOKEN), seen, socket }
}

fn assert_sent(seen: &Seen, method: &str, uri: &str, body: serde_json::Value) {
    assert_eq!(seen.method, method);
    assert_eq!(seen.uri, uri);
    assert_eq!(seen.auth.as_deref(), Some(format!("Bearer {TOKEN}").as_str()));
    assert_eq!(seen.body, body, "{method} {uri}");
}

fn v(version: &str, revision: i64) -> HostVersion {
    HostVersion { version: version.into(), revision }
}

#[tokio::test]
async fn status_decodes_the_daemons_status() {
    let f = fake(vec![(
        "GET",
        "/v1/status",
        200,
        serde_json::json!({
            "name": "streamscope", "os": {"version": "2026.10.50", "revision": 1},
            "installed": {"version": "2026.10.50", "revision": 1}, "channel": "stable",
            "installing": true, "install_failed": "the provision hook failed",
            "disk": {"path": "/usr/local", "total_bytes": 100, "available_bytes": 40, "used_bytes": 60},
            "disk_pressure": {"level": "none", "used_pct": 60.0, "soft_pct": 75, "hard_pct": 90,
                              "last_post": {"at": "2026-10-14T10:00:00Z", "level": "soft", "used_pct": 76.0, "result": "200", "ok": true}},
            "boot": "passive", "fallback": true, "on_trial": true,
            "failed_boot": {"release": {"version": "2026.10.51", "revision": 2}, "at": "2026-10-14T09:00:00.123Z",
                            "reason": "not ready", "kept": "barrier", "dir": "/usr/local/x"},
            "reboot_pending": false, "boot_id": "6f1c2d3e", "events": 41, "job": "idle"
        }),
    )])
    .await;
    let s = f.host.status().await.expect("status");
    assert_sent(&f.only(), "GET", "/v1/status", serde_json::Value::Null);
    assert_eq!(s.os, v("2026.10.50", 1));
    assert_eq!(s.installed, Some(v("2026.10.50", 1)));
    assert_eq!(s.channel.as_deref(), Some("stable"));
    assert_eq!(s.disk.as_ref().map(|d| d.used_bytes), Some(60));
    assert_eq!(s.disk_pressure.as_ref().map(|p| p.hard_pct), Some(90));
    assert!(s.fallback && s.on_trial && s.installing);
    assert_eq!(s.install_failed.as_deref(), Some("the provision hook failed"));
    let fb = s.failed_boot.expect("failed boot");
    assert_eq!(fb.release, v("2026.10.51", 2));
    assert_eq!(fb.kept.as_deref(), Some("barrier"));
    assert_eq!(s.job, "idle");
    assert_eq!(s.boot_id.as_deref(), Some("6f1c2d3e"));
    assert_eq!((s.events, s.events_error.as_deref()), (Some(41), None));
}

#[test]
fn a_daemon_reason_is_scrubbed_and_capped() {
    let r = daemon_reason("  lock: busy\0 ");
    assert!(r.starts_with("lock: busy") && !r.contains('\0'), "{r:?}");
    let long = "é".repeat(HOST_REASON_CAP);
    let cut = daemon_reason(&long);
    assert!(cut.len() <= HOST_REASON_CAP && cut.chars().all(|c| c == 'é'));
}

#[tokio::test]
async fn status_before_the_first_install_has_only_the_required_fields() {
    // The daemon omits every `omitempty` field and sends `installed: null`.
    let f = fake(vec![(
        "GET",
        "/v1/status",
        200,
        serde_json::json!({"name": "streamscope", "os": {"version": "1", "revision": 1},
                           "installed": null, "reboot_pending": false, "job": "idle"}),
    )])
    .await;
    let s = f.host.status().await.expect("status");
    assert!(s.installed.is_none() && s.disk.is_none() && s.failed_boot.is_none() && !s.fallback);
}

#[tokio::test]
async fn updates_ask_the_installs_own_channel() {
    let f = fake(vec![(
        "GET",
        "/v1/updates",
        200,
        serde_json::json!({"channel": "stable", "current": {"version": "1.0", "revision": 1},
                           "target": {"version": "1.1", "revision": 1}, "available": true, "changelog": "## 1.1"}),
    )])
    .await;
    let u = f.host.updates().await.expect("updates");
    assert_sent(&f.only(), "GET", "/v1/updates", serde_json::Value::Null);
    assert!(u.available && !u.left_by_rollback);
    assert_eq!(u.target, v("1.1", 1));
    assert_eq!(u.changelog, "## 1.1");
}

#[tokio::test]
async fn upgrade_sends_the_confirmed_release_and_no_channel() {
    let f = fake(vec![("POST", "/v1/upgrade", 202, serde_json::json!({"job": "upgrade", "target": "v1.1-1"}))]).await;
    // A field the body does not declare is ignored and never sent on: an
    // upgrade from the console always takes its backup.
    let stale = serde_json::json!({"confirm": {"version": "1.1", "revision": 1}, "reboot": false, "skip_backup": false});
    assert!(serde_json::from_value::<UpgradeRequest>(stale).is_ok());
    let req = UpgradeRequest { confirm: v("1.1", 1), reboot: false };
    let a = f.host.upgrade(&req).await.expect("upgrade");
    assert_eq!(a.target.as_deref(), Some("v1.1-1"));
    // A daemon target reaches the caller scrubbed; a blank one is not named.
    let dirty = fake(vec![("POST", "/v1/upgrade", 202, serde_json::json!({"job": "upgrade", "target": "  v1\u{0}x  "}))]).await;
    let d = dirty.host.upgrade(&req).await.expect("upgrade");
    let t = d.target.expect("a target");
    assert!(t.starts_with("v1") && !t.contains('\0') && !t.ends_with(' '), "{t:?}");
    assert_eq!(HostAccepted { target: None }.named(" to "), "");
    assert_eq!(HostAccepted { target: Some("v2".into()) }.named(" to "), " to v2");
    // A 202 naming no target, null included, is still a job that started.
    let null = fake(vec![("POST", "/v1/upgrade", 202, serde_json::json!({"job": "upgrade", "target": null}))]).await;
    assert_eq!(null.host.upgrade(&req).await.expect("upgrade").target, None);
    assert_sent(
        &f.only(),
        "POST",
        "/v1/upgrade",
        serde_json::json!({"confirm": {"version": "1.1", "revision": 1}, "reboot": false}),
    );
}

#[tokio::test]
async fn job_passes_the_lines_already_held() {
    let f = fake(vec![(
        "GET",
        "/v1/job?since=7",
        200,
        serde_json::json!({"started": "2026-10-14T09:00:00.000000001Z", "kind": "upgrade", "state": "failed", "target": "v1.1-1", "error": "kairos-agent upgrade: exit 1",
                           "log": ["line 8"], "log_total": 8}),
    )])
    .await;
    let j = f.host.job(7).await.expect("job");
    assert_sent(&f.only(), "GET", "/v1/job?since=7", serde_json::Value::Null);
    // The daemon's text reaches the caller scrubbed; blank is absent.
    let long = "x".repeat(HOST_REASON_CAP + 10);
    let f2 = fake(vec![("GET", "/v1/job?since=0", 200, serde_json::json!({
        "state": "failed", "error": long, "result": "   ", "log": [], "log_total": 0}))]).await;
    let j2 = f2.host.job(0).await.expect("job");
    assert_eq!(j2.error.as_deref().map(str::len), Some(HOST_REASON_CAP));
    assert_eq!(j2.result, None);
    assert_eq!((j.state.as_str(), j.log_total, j.log.len()), ("failed", 8, 1));
    assert_eq!(j.error.as_deref(), Some("kairos-agent upgrade: exit 1"));
    assert!(j.started.is_some());
}

#[tokio::test]
async fn an_idle_job_carries_only_its_state() {
    let f = fake(vec![("GET", "/v1/job?since=0", 200, serde_json::json!({"state": "idle", "log": [], "log_total": 0}))]).await;
    let j = f.host.job(0).await.expect("job");
    assert!(j.kind.is_none() && j.target.is_none() && j.error.is_none() && j.started.is_none() && j.state == "idle");
}

#[tokio::test]
async fn rollback_reads_the_plan_then_confirms_its_target() {
    let f = fake(vec![
        ("GET", "/v1/rollback", 200, serde_json::json!({"from": {"version": "1.1", "revision": 1}, "to": {"version": "1.0", "revision": 1}})),
        ("POST", "/v1/rollback", 202, serde_json::json!({"job": "rollback", "target": "1.0 (revision 1)"})),
    ])
    .await;
    let plan = f.host.rollback_plan().await.expect("plan");
    assert_eq!((plan.from.clone(), plan.to.clone()), (v("1.1", 1), v("1.0", 1)));
    let a = f.host.rollback(&plan.to).await.expect("rollback");
    assert_eq!(a.target.as_deref(), Some("1.0 (revision 1)"));
    let seen = f.seen.lock().expect("lock").clone();
    assert_sent(&seen[0], "GET", "/v1/rollback", serde_json::Value::Null);
    assert_sent(&seen[1], "POST", "/v1/rollback", serde_json::json!({"confirm": {"version": "1.0", "revision": 1}}));
}

#[tokio::test]
async fn power_sends_the_drain() {
    let f = fake(vec![
        ("POST", "/v1/reboot", 202, serde_json::json!({"action": "reboot", "drain_secs": 5})),
        ("POST", "/v1/shutdown", 202, serde_json::json!({"action": "poweroff", "drain_secs": 30})),
    ])
    .await;
    f.host.reboot(&DrainBody { drain_secs: 5 }).await.expect("reboot");
    f.host.shutdown(&DrainBody { drain_secs: 30 }).await.expect("shutdown");
    let seen = f.seen.lock().expect("lock").clone();
    assert_sent(&seen[0], "POST", "/v1/reboot", serde_json::json!({"drain_secs": 5}));
    assert_sent(&seen[1], "POST", "/v1/shutdown", serde_json::json!({"drain_secs": 30}));
}

fn settings_reply() -> serde_json::Value {
    serde_json::json!({"configured": true, "destination": "b:bucket/x", "rclone_config_set": true,
                       "recipients": ["age1abc"], "retention_days": 30, "schedule": "daily",
                       "profile": "full", "profiles": ["config", "full"]})
}

fn update() -> BackupConfigUpdate {
    BackupConfigUpdate {
        destination: "b:bucket/x".into(),
        recipients: vec!["age1abc".into()],
        retention_days: 30,
        schedule: "daily".into(),
        profile: "full".into(),
    }
}

#[tokio::test]
async fn backup_config_reads_and_saves_the_settings() {
    let f = fake(vec![("GET", "/v1/backup/config", 200, settings_reply()), ("POST", "/v1/backup/config", 200, settings_reply())]).await;
    let c = f.host.backup_config().await.expect("config");
    assert!(c.configured && c.rclone_config_set && !c.locked && c.open, "a daemon that says neither keeps nothing");
    let kept = serde_json::from_value::<BackupConfig>({ let mut r = settings_reply(); r["open"] = false.into(); r }).expect("config");
    assert!(!kept.open);
    assert_eq!(c.profiles, ["config", "full"]);
    f.host.set_backup_config(&update()).await.expect("save");
    let seen = f.seen.lock().expect("lock").clone();
    assert_sent(&seen[0], "GET", "/v1/backup/config", serde_json::Value::Null);
    assert_sent(
        &seen[1],
        "POST",
        "/v1/backup/config",
        serde_json::json!({"destination": "b:bucket/x", "recipients": ["age1abc"],
                           "retention_days": 30, "schedule": "daily", "profile": "full"}),
    );
}

#[tokio::test]
async fn backups_kept_on_the_host_are_shown_as_kept_there() {
    let mut local = settings_reply();
    local["keep_local"] = serde_json::json!(7);
    local["rclone_config_set"] = serde_json::json!(false);
    local.as_object_mut().expect("object").remove("destination");
    let f = fake(vec![("GET", "/v1/backup/config", 200, local)]).await;
    let c = f.host.backup_config().await.expect("config");
    assert_eq!((c.keep_local, c.destination.as_deref(), c.rclone_config_set), (Some(7), None, false));
    let f = fake(vec![("GET", "/v1/backup/config", 200, settings_reply())]).await;
    let c = f.host.backup_config().await.expect("config");
    assert_eq!((c.keep_local, c.destination.as_deref()), (None, Some("b:bucket/x")));
}

#[tokio::test]
async fn settings_the_operator_locked_are_shown_locked_and_a_save_is_refused_with_the_reason() {
    let mut locked = settings_reply();
    locked["locked"] = serde_json::json!(true);
    let f = fake(vec![
        ("GET", "/v1/backup/config", 200, locked),
        ("POST", "/v1/backup/config", 403, serde_json::json!({"error": "the backup settings are locked: the operator changes them, backup config over SSH"})),
    ])
    .await;
    assert!(f.host.backup_config().await.expect("config").locked);
    let err = f.host.set_backup_config(&update()).await.expect_err("locked");
    assert_eq!((err.status, err.code), (StatusCode::FORBIDDEN, ApiErrorCode::ApplianceOperatorOnly));
    assert!(err.message.starts_with("the backup settings are locked"), "{}", err.message);
}

#[tokio::test]
async fn who_saved_the_rclone_config_is_shown_as_the_daemon_knows_it() {
    for (from, want) in [
        (Some("operator"), Some(RcloneConfigFrom::Operator)),
        (Some("unknown"), Some(RcloneConfigFrom::Unknown)),
        (Some("a_value_this_build_does_not_know"), Some(RcloneConfigFrom::Unknown)),
        (None, None),
    ] {
        let mut reply = settings_reply();
        if let Some(from) = from {
            reply["rclone_config_from"] = serde_json::json!(from);
        }
        let f = fake(vec![("GET", "/v1/backup/config", 200, reply)]).await;
        assert_eq!(f.host.backup_config().await.expect("config").rclone_config_from, want, "{from:?}");
    }
}

#[test]
fn a_body_carrying_an_rclone_config_is_refused_not_dropped() {
    let body = |extra: serde_json::Value| {
        let mut b = serde_json::json!({"destination": "b:bucket/x", "recipients": ["age1abc"],
                                       "retention_days": 30, "schedule": "daily", "profile": "full"});
        b.as_object_mut().expect("object").extend(extra.as_object().expect("object").clone());
        serde_json::from_value::<BackupConfigUpdate>(b)
    };
    // Positive control: the settings the console edits parse.
    assert!(body(serde_json::json!({})).is_ok());
    let err = body(serde_json::json!({"rclone_config": "[b]\ntype = sftp\nssh = touch /x\n"})).expect_err("refused");
    assert!(err.to_string().contains("rclone_config"), "{err}");
}

#[tokio::test]
async fn an_optional_body_is_none_only_when_empty_and_never_drops_one() {
    async fn read(content_type: Option<&str>, body: &'static str) -> Result<Option<BackupRunRequest>, StatusCode> {
        let mut req = Request::builder().method("POST").uri("/");
        if let Some(ct) = content_type {
            req = req.header("content-type", ct);
        }
        let req = req.body(Body::from(body)).expect("request");
        OptionalJson::<BackupRunRequest>::from_request(req, &()).await.map(|OptionalJson(b)| b).map_err(|r| r.status())
    }
    for (ct, body) in [(None, ""), (Some("application/json"), ""), (Some("application/json"), " \n"), (Some("application/json"), "null")] {
        assert_eq!(read(ct, body).await.expect("none").map(|b| b.profile), None, "{ct:?} {body:?}");
    }
    let some = read(Some("application/json"), r#"{"profile": "config"}"#).await.expect("some").expect("a body");
    assert_eq!(some.profile.as_deref(), Some("config"));
    // A proposal without a JSON Content-Type is refused, never read as none.
    for ct in [None, Some("text/plain")] {
        assert_eq!(read(ct, r#"{"profile": "config"}"#).await.expect_err("refused"), StatusCode::UNSUPPORTED_MEDIA_TYPE, "{ct:?}");
    }
    for body in [r#"{"profle": "config"}"#, r#"{"profile": "config""#] {
        let status = read(Some("application/json"), body).await.expect_err("refused");
        assert!(status == StatusCode::UNPROCESSABLE_ENTITY || status == StatusCode::BAD_REQUEST, "{body}: {status}");
    }
}

#[tokio::test]
async fn a_locked_test_of_proposed_settings_is_refused_with_the_reason() {
    let f = fake(vec![("POST", "/v1/backup/verify", 403, serde_json::json!({"error": "the backup settings are locked: verify the saved ones (a request without settings), or the operator verifies others over SSH"}))]).await;
    let err = f.host.verify_backup(Some(&update())).await.expect_err("locked");
    assert_eq!((err.status, err.code), (StatusCode::FORBIDDEN, ApiErrorCode::ApplianceOperatorOnly));
    assert!(err.message.starts_with("the backup settings are locked"), "{}", err.message);
}

#[tokio::test]
async fn verify_sends_the_proposed_settings() {
    let f = fake(vec![("POST", "/v1/backup/verify", 202, serde_json::json!({"job": "backup-verify", "target": "b:bucket/x"}))]).await;
    let a = f.host.verify_backup(Some(&update())).await.expect("verify");
    assert_eq!(a.target.as_deref(), Some("b:bucket/x"));
    let seen = f.only();
    assert_eq!((seen.method.as_str(), seen.uri.as_str()), ("POST", "/v1/backup/verify"));
    assert_eq!(seen.body["destination"], "b:bucket/x");
    assert_eq!(seen.body["recipients"], serde_json::json!(["age1abc"]));
}

#[tokio::test]
async fn verify_without_settings_tries_the_saved_ones() {
    let f = fake(vec![("POST", "/v1/backup/verify", 202, serde_json::json!({"job": "backup-verify", "target": "b:bucket/x"}))]).await;
    f.host.verify_backup(None).await.expect("verify");
    let seen = f.only();
    assert_eq!((seen.method.as_str(), seen.uri.as_str()), ("POST", "/v1/backup/verify"));
    // The daemon tries the saved settings only for a request setting none,
    // the one it accepts while they are locked.
    assert_eq!(seen.body, serde_json::json!({}));
}

#[tokio::test]
async fn backup_status_list_and_run() {
    let f = fake(vec![
        ("GET", "/v1/backup/status", 200, serde_json::json!({"settings": settings_reply(), "next": "Wed 2026-10-15 03:00:00 UTC",
            "running": false, "last": {"object": "streamscope-full-x.age", "profile": "full", "release": {"version": "1.0", "revision": 1},
            "started": "2026-10-14T03:00:00Z", "finished": "2026-10-14T03:01:00Z", "bytes": 1234, "prune_error": "denied", "error": "  "}})),
        ("GET", "/v1/backup/list", 200, serde_json::json!([{"name": "a.age", "size": 5, "time": "2026-10-13T03:00:00Z"},
            {"name": "b.age", "size": 6, "time": "2026-10-12T03:00:00Z", "local": true}])),
        ("POST", "/v1/backup", 202, serde_json::json!({"job": "backup", "target": "streamscope-config-y.age"})),
    ])
    .await;
    let st = f.host.backup_status().await.expect("status");
    let last = st.last.expect("last");
    // A blank error is absent: the daemon's text goes through daemon_text.
    assert_eq!((last.bytes, last.error, last.prune_error.as_deref()), (1234, None, Some("denied")));
    let list = f.host.backup_list().await.expect("list");
    // A backup kept on the host says so; one in the destination omits it.
    assert_eq!(list.iter().map(|b| (b.size, b.local)).collect::<Vec<_>>(), [(5, false), (6, true)]);
    let a = f.host.backup(&BackupRunRequest { profile: Some("config".into()) }).await.expect("run");
    assert_eq!(a.target.as_deref(), Some("streamscope-config-y.age"));
    f.host.backup(&BackupRunRequest { profile: None }).await.expect("run default");
    let seen = f.seen.lock().expect("lock").clone();
    assert_sent(&seen[2], "POST", "/v1/backup", serde_json::json!({"profile": "config"}));
    // No profile: the daemon takes the settings' one, so none is sent.
    assert_sent(&seen[3], "POST", "/v1/backup", serde_json::json!({}));
}

#[tokio::test]
async fn network_reads_and_renames_the_override() {
    let f = fake(vec![(
        "GET",
        "/v1/network",
        200,
        serde_json::json!({"live": {"interface": "eth0", "mac": "aa", "addresses": ["10.0.0.5/24", "2001:db8::5/64"], "gateway": "10.0.0.1",
                                    "gateways6": ["fe80::1"], "dns": ["1.1.1.1"]},
                           "source": "override", "override": {"mode": "static", "address": "10.0.0.5/24", "gateway": "10.0.0.1",
                                                              "ipv6": true, "address6": "2001:db8::5/64"},
                           "pending": {"previous": null, "deadline": "2026-10-14T10:00:00.5Z", "secs_left": 42}}),
    )])
    .await;
    let n = f.host.network().await.expect("network");
    assert_eq!(n.source, ApplianceNetworkSource::Override);
    assert_eq!(n.live.addresses, ["10.0.0.5/24", "2001:db8::5/64"]);
    assert_eq!(n.live.gateways6, ["fe80::1"]);
    let o = n.override_config.expect("override");
    assert_eq!((o.mode, o.address.as_deref()), (ApplianceNetworkMode::Static, Some("10.0.0.5/24")));
    assert_eq!((o.ipv6, o.address6.as_deref(), o.gateway6.as_deref()), (true, Some("2001:db8::5/64"), None));
    let p = n.pending.expect("pending");
    assert_eq!(p.secs_left, 42);
    assert!(p.previous.is_none());
}

#[tokio::test]
async fn network_reads_the_install_settings_and_what_the_daemon_leaves_out() {
    // The daemon omits a false `ipv6` and an empty `gateways6`: both read as
    // off and none, never as a failure to decode.
    let f = fake(vec![(
        "GET",
        "/v1/network",
        200,
        serde_json::json!({"live": {"addresses": ["10.0.0.5/24"], "dns": []}, "source": "install", "override": null,
                           "install": {"mode": "dhcp", "dns": ["10.0.0.1"]}}),
    )])
    .await;
    let n = f.host.network().await.expect("network");
    assert_eq!(n.source, ApplianceNetworkSource::Install);
    assert!(n.live.gateways6.is_empty() && n.override_config.is_none());
    let i = n.install_config.expect("install");
    assert_eq!((i.mode, i.ipv6, i.dns.as_slice()), (ApplianceNetworkMode::Dhcp, false, ["10.0.0.1".to_string()].as_slice()));
}

#[test]
fn a_network_change_without_ipv6_is_refused() {
    let err = serde_json::from_value::<ApplianceNetworkUpdate>(serde_json::json!({"mode": "dhcp", "dns": []}))
        .expect_err("ipv6 is required");
    assert!(err.to_string().contains("ipv6"), "{err}");
    let ok = serde_json::from_value::<ApplianceNetworkUpdate>(serde_json::json!({"mode": "dhcp", "ipv6": false, "dns": []}));
    assert!(ok.is_ok(), "{ok:?}");
}

#[tokio::test]
async fn network_changes_send_their_bodies() {
    let answer = serde_json::json!({"message": "applied", "override": {"mode": "dhcp", "dns": ["9.9.9.9"]}});
    let f = fake(vec![
        ("POST", "/v1/network", 200, answer.clone()),
        ("POST", "/v1/network/confirm", 200, serde_json::json!({"message": "confirmed", "override": null})),
        ("POST", "/v1/network/revert", 200, serde_json::json!({"message": "reverted", "override": null})),
        ("POST", "/v1/network/reset", 200, serde_json::json!({"message": null, "override": null})),
    ])
    .await;
    let dhcp = ApplianceNetworkUpdate {
        mode: ApplianceNetworkMode::Dhcp,
        address: None,
        gateway: None,
        ipv6: false,
        address6: None,
        gateway6: None,
        dns: vec!["9.9.9.9".into()],
        revert_secs: None,
    };
    let a = f.host.set_network(&dhcp).await.expect("set");
    assert_eq!(a.override_config.map(|o| o.dns), Some(vec!["9.9.9.9".to_string()]));
    let fixed = ApplianceNetworkUpdate {
        mode: ApplianceNetworkMode::Static,
        address: Some("10.0.0.6/24".into()),
        gateway: Some("10.0.0.1".into()),
        ipv6: true,
        address6: Some("2001:db8::6/64".into()),
        gateway6: Some("fe80::1".into()),
        dns: vec![],
        revert_secs: Some(120),
    };
    f.host.set_network(&fixed).await.expect("set static");
    assert_eq!(f.host.confirm_network().await.expect("confirm").message, "confirmed");
    assert_eq!(f.host.revert_network().await.expect("revert").message, "reverted");
    // A null message decodes, and says nothing of what happened.
    assert_eq!(f.host.reset_network().await.expect("reset").message, "the appliance answered without a message");
    let seen = f.seen.lock().expect("lock").clone();
    // An omitted field is omitted on the wire: the daemon decodes strictly.
    // `ipv6` is always stated: the daemon reads its absence as IPv6 off.
    assert_sent(&seen[0], "POST", "/v1/network", serde_json::json!({"mode": "dhcp", "ipv6": false, "dns": ["9.9.9.9"]}));
    assert_sent(
        &seen[1],
        "POST",
        "/v1/network",
        serde_json::json!({"mode": "static", "address": "10.0.0.6/24", "gateway": "10.0.0.1", "ipv6": true,
                           "address6": "2001:db8::6/64", "gateway6": "fe80::1", "dns": [], "revert_secs": 120}),
    );
    assert_sent(&seen[2], "POST", "/v1/network/confirm", serde_json::json!({}));
    assert_sent(&seen[3], "POST", "/v1/network/revert", serde_json::json!({}));
    assert_sent(&seen[4], "POST", "/v1/network/reset", serde_json::json!({}));
}

// -- refusals -----------------------------------------------------------

#[tokio::test]
async fn a_refusal_for_the_appliances_state_reaches_the_caller_with_its_reason() {
    let f = fake(vec![("POST", "/v1/upgrade", 409, serde_json::json!({"error": "an upgrade is running: wait for it to finish"}))]).await;
    let err = f
        .host
        .upgrade(&UpgradeRequest { confirm: v("1", 1), reboot: true })
        .await
        .expect_err("refused");
    assert_eq!((err.status, err.code), (StatusCode::CONFLICT, ApiErrorCode::ApplianceRefused));
    assert_eq!(err.message, "an upgrade is running: wait for it to finish");
}

#[tokio::test]
async fn a_refusal_of_the_operators_input_is_a_bad_request_with_its_reason() {
    let f = fake(vec![("POST", "/v1/network", 400, serde_json::json!({"error": "gateway 10.9.9.1 is not in 10.0.0.0/24"}))]).await;
    let req = ApplianceNetworkUpdate { mode: ApplianceNetworkMode::Static, address: None, gateway: None, ipv6: false, address6: None, gateway6: None, dns: vec![], revert_secs: None };
    let err = f.host.set_network(&req).await.expect_err("refused");
    assert_eq!((err.status, err.code), (StatusCode::BAD_REQUEST, ApiErrorCode::ApplianceRequestInvalid));
    assert!(err.message.contains("not in 10.0.0.0/24"), "{}", err.message);
}

#[tokio::test]
async fn a_daemon_502_is_its_own_failure_and_its_text_stays_out() {
    let f = fake(vec![("POST", "/v1/backup/verify", 502, serde_json::json!({"error": "writing b:x/verify.txt: 403 denied"}))]).await;
    let err = f.host.verify_backup(Some(&update())).await.expect_err("bad gateway");
    assert_eq!(err.code, ApiErrorCode::HostDaemonError);
    assert!(!err.message.contains("403"), "{}", err.message);
}

#[tokio::test]
async fn events_long_poll_from_the_cursor_and_decode_every_kind() {
    let f = fake(vec![(
        "GET",
        "/v1/events?after=7&wait=25",
        200,
        serde_json::json!({"events": [
            {"seq": 8, "at": "2026-10-14T09:00:00Z", "kind": "job.ended", "job": "2026-10-14T08:59:00.000000001Z",
             "job_kind": "backup-verify", "target": "b:x", "state": "failed", "error": "writing b:x/verify.txt: 403"},
            {"seq": 9, "at": "2026-10-14T09:00:30Z", "kind": "job.ended", "job": "2026-10-14T08:00:00Z",
             "job_kind": "upgrade", "state": "done", "reboot": {"action": "reboot", "drain_secs": 30}, "result": "written"},
            {"seq": 10, "at": "2026-10-14T09:01:00Z", "kind": "reboot.scheduled", "action": "reboot", "drain_secs": 30,
             "by": "2026-10-14T08:00:00Z", "boot_id": "b-1"},
            {"seq": 11, "at": "2026-10-14T09:03:00Z", "kind": "boot.judged", "boot_id": "b-2",
             "release": {"version": "1.1", "revision": 1}, "on_trial": true, "verdict": "went_back", "reason": "not ready"},
            {"seq": 12, "at": "2026-10-14T09:04:00Z", "kind": "something.new"}
        ], "last": 12, "truncated": false}),
    )])
    .await;
    let e = f.host.events(7, 25).await.expect("events");
    assert_sent(&f.only(), "GET", "/v1/events?after=7&wait=25", serde_json::Value::Null);
    assert_eq!((e.last, e.truncated, e.events.len()), (12, false, 5));
    assert_eq!(e.events[0].error.as_deref(), Some("writing b:x/verify.txt: 403"));
    assert!(e.events[0].reboot.is_none());
    let reboot = e.events[1].reboot.as_ref().expect("the reboot the upgrade scheduled");
    assert_eq!((reboot.action.as_str(), reboot.drain_secs), ("reboot", 30));
    assert_eq!(e.events[1].result.as_deref(), Some("written"));
    assert_eq!((e.events[2].drain_secs, e.events[2].by.is_some()), (Some(30), true));
    assert_eq!(e.events[3].verdict.as_deref(), Some("went_back"));
    // A kind this side does not know passes through.
    assert_eq!(e.events[4].kind, "something.new");
}

#[test]
fn the_next_number_passes_every_entry_and_follows_the_floor() {
    let answer = |events: serde_json::Value, last: u64, dropped: u64, truncated: bool| HostEvents {
        events: serde_json::from_value(events).expect("entries"),
        last,
        dropped,
        truncated,
    };
    // Past the last entry answered, the cap leaving the rest for later.
    assert_eq!(answer(serde_json::json!([{"seq": 8}, {"seq": 9}]), 400, 0, false).next_after(7), 9);
    // A last entry with no number is passed too, never asked again in a loop.
    assert_eq!(answer(serde_json::json!([{"kind": "x"}]), 12, 0, false).next_after(11), 12);
    // Behind a readable one, the highest readable number: a capped answer's
    // unseen entries are never skipped.
    assert_eq!(answer(serde_json::json!([{"seq": 12}, {"kind": "x"}]), 900, 0, false).next_after(11), 12);
    // One inside a capped answer does not skip what the cap left out.
    assert_eq!(answer(serde_json::json!([{"kind": "x"}, {"seq": 13}]), 500, 0, false).next_after(11), 13);
    // Nothing new: the same number.
    assert_eq!(answer(serde_json::json!([]), 11, 0, false).next_after(11), 11);
    // Truncated by rotation: from the floor.
    assert_eq!(answer(serde_json::json!([]), 3000, 1000, true).next_after(500), 1000);
    // The journal started again below the cursor: from its start.
    assert_eq!(answer(serde_json::json!([]), 5, 0, true).next_after(120), 0);
    // … also when the answer carries its entries: past them, not back to the old cursor.
    assert_eq!(answer(serde_json::json!([{"seq": 1}, {"seq": 5}]), 5, 0, true).next_after(120), 5);
}

#[tokio::test]
async fn a_field_shaped_otherwise_is_left_out_and_the_rest_of_the_entry_stays() {
    let f = fake(vec![(
        "GET",
        "/v1/events?after=0&wait=0",
        200,
        serde_json::json!({"events": [
            {"seq": 1, "at": "2026-10-14T09:00:00Z", "kind": "boot.started", "release": {"version": "1.1"}, "boot_id": "b"},
            {"seq": 2, "at": "2026-10-14T09:00:01Z", "kind": "job.ended", "job_kind": "upgrade", "state": "failed",
             "error": "kairos-agent: exit 1", "reboot": "a shape of its own"},
            {"kind": "headless"},
            {"seq": 3, "at": "not a time", "kind": "job.ended"}
        ], "last": 3, "truncated": false}),
    )])
    .await;
    let e = f.host.events(0, 0).await.expect("one odd entry does not fail the answer");
    // The headless one (no number) is dropped; the one with a number but an
    // unreadable time is said as `unreadable`.
    assert_eq!(e.events.len(), 3);
    assert_eq!((e.events[2].seq, e.events[2].kind.as_str()), (3, "unreadable"));
    // The field of another shape is left out; the rest of the entry stays.
    assert_eq!((e.events[0].seq, e.events[0].release.is_none(), e.events[0].boot_id.as_deref()), (1, true, Some("b")));
    assert!(e.events[1].reboot.is_none());
    assert_eq!((e.events[1].state.as_deref(), e.events[1].error.as_deref()), (Some("failed"), Some("kairos-agent: exit 1")));
    assert_eq!((e.last, e.next), (3, 3));
}

#[tokio::test]
async fn every_other_failure_is_sanitized() {
    let f = fake(vec![
        ("GET", "/v1/status", 401, serde_json::json!({"error": "needs the install's token"})),
        ("GET", "/v1/updates", 500, serde_json::json!({"error": "open /var/lib/secret: denied"})),
        ("GET", "/v1/rollback", 409, serde_json::json!({})),
        ("POST", "/v1/network", 400, serde_json::json!({"error": "  "})),
        ("GET", "/v1/network", 200, serde_json::json!({"live": "not an object"})),
    ])
    .await;
    // A refused credential is its own code; its text stays out too.
    let err = f.host.status().await.expect_err("401");
    assert_eq!((err.status, err.code), (StatusCode::BAD_GATEWAY, ApiErrorCode::HostDaemonRefused));
    assert!(!err.message.contains("install's token"), "{}", err.message);
    // A 403 is an action the daemon keeps for the operator: a refusal with
    // its reason, never the credential's error.
    let err = map_host_refusal("/v1/backup/config", StatusCode::FORBIDDEN, br#"{"error": "the backup settings are locked"}"#);
    assert_eq!((err.status, err.code), (StatusCode::FORBIDDEN, ApiErrorCode::ApplianceOperatorOnly));
    assert_eq!(err.message, "the backup settings are locked");
    assert_eq!(err.error_type, "invalid_request");
    let err = map_host_refusal("/v1/backup/config", StatusCode::FORBIDDEN, b"");
    assert_eq!((err.status, err.code), (StatusCode::FORBIDDEN, ApiErrorCode::ApplianceOperatorOnly));
    assert!(err.message.contains("operator"), "{}", err.message);
    let err = map_host_refusal("/v1/x", StatusCode::BAD_REQUEST, br#"{"error": "bad"}"#);
    assert_eq!(err.code, ApiErrorCode::ApplianceRequestInvalid);
    let err = f.host.updates().await.expect_err("500");
    assert_eq!((err.status, err.code), (StatusCode::BAD_GATEWAY, ApiErrorCode::HostDaemonError));
    assert!(!err.message.contains("secret"), "{}", err.message);
    // A refusal without a reason stays a refusal, its text ours.
    let err = f.host.rollback_plan().await.expect_err("409");
    assert_eq!((err.status, err.code), (StatusCode::CONFLICT, ApiErrorCode::ApplianceRefused));
    let req = ApplianceNetworkUpdate { mode: ApplianceNetworkMode::Dhcp, address: None, gateway: None, ipv6: false, address6: None, gateway6: None, dns: vec![], revert_secs: None };
    let err = f.host.set_network(&req).await.expect_err("400");
    assert_eq!((err.status, err.code), (StatusCode::BAD_REQUEST, ApiErrorCode::ApplianceRequestInvalid));
    // A 2xx that does not decode is the contract drifting, told apart.
    assert_eq!(f.host.network().await.expect_err("drift").code, ApiErrorCode::HostDaemonBadResponse);
}

#[tokio::test]
async fn a_daemon_that_is_not_there_is_a_sanitized_502() {
    let host = Host::at(std::env::temp_dir().join("ss-host-absent.sock"), TOKEN);
    let err = host.status().await.expect_err("no socket");
    // Told apart from a daemon that answered with an error.
    assert_eq!((err.status, err.code), (StatusCode::BAD_GATEWAY, ApiErrorCode::HostDaemonUnreachable));
}

#[test]
fn a_long_reason_is_cut_on_a_character_boundary() {
    let reason = "é".repeat(HOST_REASON_CAP);
    let body = serde_json::to_vec(&serde_json::json!({"error": reason})).expect("json");
    let err = map_host_refusal("/v1/x", StatusCode::CONFLICT, &body);
    assert!(err.message.len() <= HOST_REASON_CAP && !err.message.is_empty());
}
