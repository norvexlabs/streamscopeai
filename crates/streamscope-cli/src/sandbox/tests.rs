use super::*;

#[test]
fn choice_parsing() {
    assert_eq!(SandboxChoice::parse("auto").unwrap(), SandboxChoice::Auto);
    assert_eq!(SandboxChoice::parse("NATIVE").unwrap(), SandboxChoice::Native);
    assert_eq!(SandboxChoice::parse("learn").unwrap(), SandboxChoice::Learn);
    assert_eq!(SandboxChoice::parse("off").unwrap(), SandboxChoice::Off);
    assert_eq!(SandboxChoice::parse("Docker").unwrap(), SandboxChoice::Docker);
    assert!(SandboxChoice::parse("podman").is_err());
    assert!(SandboxChoice::parse("tier0").is_err());
    assert!(SandboxChoice::parse("bogus").is_err());
    assert!(SandboxChoice::parse("greywall").is_err());
}

/// The run's sandbox, as a table: flag / stored default / auto ×
/// declares-container × docker record × podman × the workspace's docker
/// tier × OS — both sides of each of `auto`'s conditions, and which
/// inputs each row reads.
#[test]
fn the_runs_sandbox_resolves_flag_then_default_then_auto() {
    use crate::state::DefaultSandbox as D;
    use SandboxChoice as C;
    let all = AutoFacts { linux: true, declares_container: true, docker_record: true, docker_tier: true };
    let no_podman = || Err::<(), String>("podman is not installed".into());
    struct Row {
        flag: Option<C>,
        stored: Option<D>,
        facts: AutoFacts,
        podman: bool,
        want: (C, ChoiceFrom, Option<AutoWhy>),
        reads_facts: bool,
        probes_podman: bool,
    }
    let row = |flag, stored, facts, podman, want, reads_facts, probes_podman| Row {
        flag,
        stored,
        facts,
        podman,
        want,
        reads_facts,
        probes_podman,
    };
    let rows = [
        // The flag wins over the default, and is never second-guessed.
        row(Some(C::Native), Some(D::Docker), all, true, (C::Native, ChoiceFrom::Flag, None), false, false),
        row(Some(C::Off), Some(D::Native), all, true, (C::Off, ChoiceFrom::Flag, None), false, false),
        row(Some(C::Learn), None, all, true, (C::Learn, ChoiceFrom::Flag, None), false, false),
        row(Some(C::Docker), None, AutoFacts { linux: false, ..all }, false, (C::Docker, ChoiceFrom::Flag, None), false, false),
        // `--sandbox auto` runs auto, even over a stored default.
        row(Some(C::Auto), Some(D::Native), all, true, (C::Docker, ChoiceFrom::Flag, Some(AutoWhy::Container)), true, true),
        // The stored default, then: docker kept where it cannot run (it refuses later).
        row(None, Some(D::Docker), AutoFacts { linux: false, ..all }, false, (C::Docker, ChoiceFrom::Default, None), false, false),
        row(None, Some(D::Docker), AutoFacts { docker_tier: false, ..all }, false, (C::Docker, ChoiceFrom::Default, None), false, false),
        row(None, Some(D::Native), all, true, (C::Native, ChoiceFrom::Default, None), false, false),
        // A stored auto is auto.
        row(None, Some(D::Auto), all, true, (C::Docker, ChoiceFrom::Auto, Some(AutoWhy::Container)), true, true),
        // Auto: docker when everything holds…
        row(None, None, all, true, (C::Docker, ChoiceFrom::Auto, Some(AutoWhy::Container)), true, true),
        // …and native when any one does not.
        row(None, None, AutoFacts { linux: false, ..all }, true, (C::Auto, ChoiceFrom::Auto, None), true, false),
        row(None, None, AutoFacts { declares_container: false, ..all }, true, (C::Auto, ChoiceFrom::Auto, None), true, false),
        row(None, None, AutoFacts { docker_tier: false, ..all }, true, (C::Auto, ChoiceFrom::Auto, Some(AutoWhy::WorkspaceOff)), true, false),
        row(None, None, AutoFacts { docker_record: false, ..all }, true, (C::Auto, ChoiceFrom::Auto, Some(AutoWhy::NotPrepared)), true, false),
        row(None, None, all, false, (C::Auto, ChoiceFrom::Auto, Some(AutoWhy::NoPodman("podman is not installed".into()))), true, true),
        // No container: nothing else matters, and no reason is given.
        row(None, None, AutoFacts { declares_container: false, docker_record: false, docker_tier: false, linux: true }, false, (C::Auto, ChoiceFrom::Auto, None), true, false),
    ];
    for (i, r) in rows.into_iter().enumerate() {
        let (read, probed) = (std::cell::Cell::new(false), std::cell::Cell::new(false));
        let got = resolve_choice(
            r.flag,
            r.stored,
            || {
                read.set(true);
                Ok(r.facts)
            },
            || {
                probed.set(true);
                if r.podman { Ok(()) } else { no_podman() }
            },
        )
        .unwrap();
        assert_eq!((got.choice, got.from, got.why), r.want, "row {i}");
        assert_eq!((read.get(), probed.get()), (r.reads_facts, r.probes_podman), "row {i}: what it read");
    }
    // Facts that cannot be read stop an auto run, never a named one.
    let broken = || Err(anyhow::anyhow!("sandbox.json does not read"));
    assert!(resolve_choice(None, None, broken, || Ok(())).is_err());
    assert!(resolve_choice(None, Some(D::Native), broken, || Ok(())).is_ok());
    assert!(resolve_choice(Some(C::Off), None, broken, || Ok(())).is_ok());
}

#[test]
fn autos_lines_name_the_reason_and_the_way_to_the_docker_sandbox() {
    assert_eq!(AutoWhy::Container.line("claude"), "docker sandbox — the project declares a container (sandbox.json)");
    assert_eq!(
        AutoWhy::NotPrepared.line("claude"),
        "the project declares a container — run `ssai sandbox prepare claude` once to use it"
    );
    assert!(AutoWhy::NoPodman("not installed".into()).line("claude").contains("(not installed)"));
    assert!(AutoWhy::WorkspaceOff.line("claude").contains("administrator"));
}

fn spec_env(env: &[(&str, &str)]) -> LaunchSpec {
    LaunchSpec {
        run_keys: None,
        passes: vec![],
        opencode_servers: None,
        claude: Default::default(),
        forward: Vec::new(),
        command: "opencode".into(),
        args: vec![],
        project_root: PathBuf::from("/p"),
        cwd: PathBuf::from("/p"),
        proxy_origins: vec![],
        destinations: Default::default(),
        network_label: String::new(),
        local_profile: None,
        rules: None,
        default_image: None,
        env: env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        ca_files: vec![],
        ca_bundle: None,
        home_files: vec![],
        client_files: vec![],
        private_root: false,
        opencode: None,
        tool_clients: Vec::new(),
    }
}

/// `--ui` is offered for a client whose profile declares a web UI
/// served by its engine (OpenCode), and refused, naming those, for one
/// that declares none; refused too with client arguments, and without a
/// sandbox or in a learn run.
#[test]
fn the_ui_runs_only_for_a_client_with_one_without_arguments_in_a_sandbox() {
    assert_eq!(profiles::ui_commands(), vec!["opencode"]);
    let none: &[String] = &[];
    assert!(ui_refusal("opencode", none, Tier::Native).is_ok());
    assert!(ui_refusal("opencode", none, Tier::Docker).is_ok());
    assert!(ui_refusal("opencode", none, Tier::Learn).is_err());
    let refused = |command: &str, args: &[String], tier| format!("{:#}", ui_refusal(command, args, tier).unwrap_err());
    let no_ui = refused("claude", none, Tier::Native);
    assert!(no_ui.contains("claude has no web UI") && no_ui.contains("works with opencode"), "{no_ui}");
    assert!(refused("not-a-client", none, Tier::Native).contains("works with opencode"));
    assert!(refused("opencode", &["run".to_string()], Tier::Native).contains("drop the arguments"));
    assert!(refused("opencode", none, Tier::Off).contains("--sandbox off"));
    assert!(refused("claude", none, Tier::Docker).contains("claude has no web UI"));
}

/// FreeBSD: the relay connects the host to every forwarded port and to
/// the engine's, once each; the host listens on the engine's port only
/// with `--ui` — without it, nothing but ssai's probe reaches the engine.
#[test]
fn the_jails_engine_port_is_relayed_always_and_on_the_hosts_loopback_only_with_the_ui() {
    use forward::{Forward, ForwardFrom};
    let fw = [Forward { port: 5173, from: ForwardFrom::Flag }, Forward { port: 8000, from: ForwardFrom::Project }];
    assert_eq!(JailPorts::of(&fw, Some(41000), false), JailPorts { relayed: vec![5173, 8000, 41000], ui: None });
    assert_eq!(JailPorts::of(&fw, Some(41000), true), JailPorts { relayed: vec![5173, 8000, 41000], ui: Some(41000) });
    assert_eq!(JailPorts::of(&fw, None, false), JailPorts { relayed: vec![5173, 8000], ui: None });
    assert_eq!(JailPorts::of(&[], None, true), JailPorts { relayed: vec![], ui: None });
    assert_eq!(JailPorts::of(&[], Some(41000), false), JailPorts { relayed: vec![41000], ui: None });
}

/// The UI's engine is started whatever the (empty) arguments, as
/// `serve` on its own port, and its password is never on its command
/// line: it travels in the environment alone.
#[test]
fn the_uis_engine_serves_on_its_port_with_the_password_in_the_environment_only() {
    let spec = spec_env(&[]);
    assert!(EnginePlan::for_launch(&LaunchSpec { args: vec!["upgrade".into()], ..spec_env(&[]) }).unwrap().is_none());
    let plan = EnginePlan::for_ui(&LaunchSpec { args: vec!["upgrade".into()], ..spec_env(&[]) }, &[]).unwrap();
    let args = plan.serve_args();
    assert_eq!(args.first().map(String::as_str), Some("serve"));
    assert!(args.contains(&plan.port.to_string()));
    assert!(!args.iter().any(|a| a.contains(&plan.secret)));
    assert_eq!(plan.env(), vec![("OPENCODE_PASSWORD".to_string(), plan.secret.clone())]);
    let claude = LaunchSpec { command: "claude".into(), ..spec };
    assert!(EnginePlan::for_ui(&claude, &[]).is_err());
}

/// The engine's port is never one the run already uses — a forwarded one,
/// or one the sandbox's plumbing holds: the next free one is taken.
#[test]
fn the_engines_port_is_never_one_the_run_uses() {
    let first = std::cell::Cell::new(None);
    let asked = std::cell::Cell::new(0);
    let engine = profiles::agent_for("opencode").and_then(|a| a.engine).unwrap();
    let plan = EnginePlan::new(engine, 0, |p| {
        asked.set(asked.get() + 1);
        first.get().is_none() && { first.set(Some(p)); true }
    })
    .unwrap();
    assert_eq!(asked.get(), 2);
    assert_ne!(Some(plan.port), first.get());
}

/// A web UI whose port another program took meanwhile is refused: its
/// link would open that program's page, with the sign-in code.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[tokio::test]
async fn a_web_ui_whose_port_was_taken_meanwhile_is_refused() {
    let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = held.local_addr().unwrap().port();
    let connect: forward::Connector = std::sync::Arc::new(|_| Err(std::io::Error::other("unused")));
    let e = forward_ui_port("opencode", port, connect.clone()).await.err().expect("the port is taken").to_string();
    assert!(e.contains(&format!("127.0.0.1:{port} for opencode's web UI")), "{e}");
    // The control: a free port is taken. Other tests bind ports at the same
    // time and may win any one just freed, so a lost one is picked again.
    let mut listens = false;
    for _ in 0..20 {
        let free = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
        listens = forward_ui_port("opencode", free, connect.clone()).await.is_ok();
        if listens {
            break;
        }
    }
    assert!(listens, "no free port was accepted");
}

/// A container's server: one that asks for no password is not ours, and
/// may be an OpenCode older than the password (said); a container that
/// ends first ends the wait, pointing at its own output.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_containers_web_ui_is_ours_only_when_it_asks_for_the_password() {
    let starting = Starting::Container { command: "opencode" };
    let run = |script: &str| {
        tokio::process::Command::new("sh").args(["-c", script]).kill_on_drop(true).spawn().unwrap()
    };
    let mut plan = EnginePlan::for_ui(&spec_env(&[]), &[]).unwrap();
    let (port, _served) = fake_engine("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    plan.port = port;
    let e = format!("{:#}", plan.wait_ready(&mut run("sleep 30"), starting).await.unwrap_err());
    assert!(e.contains("without a password") && e.contains("ssai sandbox prepare opencode"), "{e}");

    let plan = EnginePlan::for_ui(&spec_env(&[]), &[]).unwrap();
    let e = format!("{:#}", plan.wait_ready(&mut run("exit 3"), starting).await.unwrap_err());
    assert!(e.contains("the container ended before the web UI was ready") && e.contains('3'), "{e}");
}

/// A sign-in code goes into the link's path: one that is missing, empty,
/// too long or holds a character that would change the link is refused.
#[test]
fn a_sign_in_code_is_taken_only_when_it_is_safe_in_a_link() {
    let code = |v: serde_json::Value| code_of(&v, "code");
    assert_eq!(code(serde_json::json!({"code": "Ab3-_.~x", "expires_in": 300})).unwrap(), "Ab3-_.~x");
    assert!(code(serde_json::json!({"code": "a".repeat(256)})).is_ok());
    assert!(code(serde_json::json!({"code": "a".repeat(257)})).is_err());
    for bad in [serde_json::json!({}), serde_json::json!({"code": ""}), serde_json::json!({"code": 42}),
                serde_json::json!({"code": "a/../b"}), serde_json::json!({"code": "a?x=1"}),
                serde_json::json!({"code": "a b"}), serde_json::json!({"other": "abc"})] {
        assert!(code(bad.clone()).is_err(), "{bad}");
    }
}

/// One answer from a fake engine on loopback: the request it got, and
/// what it answered.
async fn fake_engine(answer: &'static str) -> (u16, tokio::task::JoinHandle<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        // The head, then the body its Content-Length announces.
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got).to_string();
            if let Some(end) = text.find("\r\n\r\n") {
                let len = text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap())).unwrap_or(0);
                if got.len() >= end + 4 + len || n == 0 {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        sock.write_all(answer.as_bytes()).await.unwrap();
        String::from_utf8_lossy_owned(got)
    });
    (port, served)
}

/// ssai asks the engine for a code with the run's password, as a POST
/// to the profile's path; an engine that refuses gives no code.
#[tokio::test]
async fn the_sign_in_code_is_asked_with_the_runs_password_and_a_refusal_gives_none() {
    use base64::Engine as _;
    let ok = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{\"code\":\"k9Qx\",\"expires_in\":300}";
    let (port, served) = fake_engine(ok).await;
    let mut plan = EnginePlan::for_ui(&spec_env(&[]), &[]).unwrap();
    plan.port = port;
    let base = format!("http://127.0.0.1:{port}");
    assert_eq!(pair_code(&plan, &profiles::OPENCODE_UI, &base).await.unwrap(), "k9Qx");
    let request = served.await.unwrap();
    assert!(request.starts_with("POST /api/pair HTTP/1.1\r\n"), "{request}");
    let auth = base64::engine::general_purpose::STANDARD.encode(format!("opencode:{}", plan.secret));
    assert!(request.to_ascii_lowercase().contains(&format!("authorization: basic {}", auth.to_ascii_lowercase())), "{request}");

    let refused = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (port, _served) = fake_engine(refused).await;
    plan.port = port;
    let e = pair_code(&plan, &profiles::OPENCODE_UI, &format!("http://127.0.0.1:{port}")).await.unwrap_err();
    assert!(format!("{e:#}").contains("refused a sign-in code (HTTP 401"), "{e:#}");
}

fn last<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
    env.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

#[test]
fn a_ca_bundle_answers_every_trust_store_variable_unless_the_user_set_one() {
    let mut spec = LaunchSpec {
        run_keys: None,
        passes: vec![],
        opencode_servers: None,
        claude: Default::default(),
        forward: Vec::new(),
        command: "claude".into(),
        args: vec![],
        project_root: PathBuf::from("/p"),
        cwd: PathBuf::from("/p"),
        proxy_origins: vec![],
        destinations: Default::default(),
        network_label: String::new(),
        local_profile: None,
        rules: None,
        default_image: None,
        env: vec![("SSL_CERT_FILE".into(), "/mine.pem".into())],
        ca_files: vec![],
        ca_bundle: None,
        home_files: vec![],
        client_files: vec![],
        private_root: false,
        opencode: None,
        tool_clients: Vec::new(),
    };
    point_at_ca_bundle(&mut spec, Path::new("/root/run.pem"));
    // `Command::env` keeps the last value of a key.
    let last = |k: &str| spec.env.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    for k in ["REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"] {
        assert_eq!(last(k).as_deref(), Some("/root/run.pem"), "{k}");
    }
    assert_eq!(last("SSL_CERT_FILE").as_deref(), Some("/mine.pem"), "a user's -e was overridden");
    assert_eq!(spec.ca_files, [PathBuf::from("/root/run.pem")]);
}

#[cfg(unix)]
#[test]
fn an_unconfined_runs_ca_bundle_is_private_and_removed_with_it() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("ss-temp-ca-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let b = TempCaBundle::write_in(&dir, b"PEM").unwrap();
    assert_eq!(std::fs::read(&b.0).unwrap(), b"PEM");
    assert_eq!(std::fs::metadata(&b.0).unwrap().permissions().mode() & 0o777, 0o600);
    let path = b.0.clone();
    drop(b);
    assert!(!path.exists(), "the bundle outlived the run");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Every client is pointed at the guard and keeps loopback off it; a
/// `NO_PROXY` the user passed is extended, never replaced.
#[test]
fn the_sandbox_env_proxies_through_the_guard_except_loopback() {
    let env = sandbox_env(&spec_env(&[]), 4242, &|_| None);
    assert_eq!(last(&env, "HTTPS_PROXY"), Some("http://127.0.0.1:4242"));
    assert_eq!(last(&env, "NODE_USE_ENV_PROXY"), Some("1"));
    assert_eq!(last(&env, "NO_PROXY"), Some("127.0.0.1,localhost,::1"));
    assert_eq!(last(&env, "no_proxy"), Some("127.0.0.1,localhost,::1"));
    assert_eq!(last(&env, "PWD"), Some("/p"), "PWD names the launch directory");
    let env = sandbox_env(&spec_env(&[("NO_PROXY", "corp.example")]), 4242, &|_| None);
    assert_eq!(last(&env, "NO_PROXY"), Some("corp.example,127.0.0.1,localhost,::1"));
    // A gateway on a loopback name is reached through the guard: that name
    // is not exempt, the others still are.
    let mut spec = spec_env(&[]);
    spec.proxy_origins = vec!["https://localhost:8443".into()];
    assert_eq!(last(&sandbox_env(&spec, 4242, &|_| None), "NO_PROXY"), Some("127.0.0.1,::1"));
    spec.proxy_origins = vec!["https://[::1]:8443".into(), "https://gw.example".into()];
    assert_eq!(last(&sandbox_env(&spec, 4242, &|_| None), "NO_PROXY"), Some("127.0.0.1,localhost"));
    // A gateway on 127.0.0.1 keeps that name proxied; the engine's own
    // address is exempted by port.
    spec.proxy_origins = vec!["http://127.0.0.1:8080".into()];
    let mut env = sandbox_env(&spec, 4242, &|_| None);
    assert_eq!(last(&env, "NO_PROXY"), Some("localhost,::1"));
    exempt_engine_from_proxy(&mut env, 5555);
    assert_eq!(last(&env, "NO_PROXY"), Some("localhost,::1,127.0.0.1:5555"));
    assert_eq!(last(&env, "no_proxy"), Some("localhost,::1,127.0.0.1:5555"));
    // Already exempt as a whole: nothing added.
    let mut env = sandbox_env(&spec_env(&[]), 4242, &|_| None);
    exempt_engine_from_proxy(&mut env, 5555);
    assert_eq!(last(&env, "NO_PROXY"), Some("127.0.0.1,localhost,::1"));
    // The user's lowercase variable is read as theirs.
    let env = sandbox_env(&spec_env(&[("no_proxy", "corp.example")]), 4242, &|_| None);
    assert_eq!(last(&env, "NO_PROXY"), Some("corp.example,127.0.0.1,localhost,::1"));
}

/// The JVM is pointed at the guard through its properties, after the
/// user's own options (passed or inherited); `ssh` goes through
/// `ssai __connect` unless the user has an ssh command of their own, which
/// is left as it is.
#[test]
fn java_and_ssh_are_pointed_at_the_guard_too() {
    let none = |_: &str| None;
    let env = sandbox_env(&spec_env(&[]), 4242, &none);
    let java = last(&env, "JAVA_TOOL_OPTIONS").unwrap();
    assert!(java.starts_with("-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=4242 "), "{java}");
    assert!(java.contains("-Dhttp.proxyPort=4242"), "{java}");
    assert!(java.ends_with("-Dhttp.nonProxyHosts=127.0.0.1|localhost|[::1]"), "{java}");
    let env = sandbox_env(&spec_env(&[("JAVA_TOOL_OPTIONS", "-Xmx1g")]), 4242, &none);
    assert!(last(&env, "JAVA_TOOL_OPTIONS").unwrap().starts_with("-Xmx1g -Dhttps.proxyHost="));
    let inherited = sandbox_env(&spec_env(&[]), 4242, &|k: &str| {
        (k == "JAVA_TOOL_OPTIONS").then(|| "-Djavax.net.ssl.trustStore=/corp.jks".to_string())
    });
    assert!(last(&inherited, "JAVA_TOOL_OPTIONS").unwrap().starts_with("-Djavax.net.ssl.trustStore=/corp.jks -D"));

    // The running test binary's path names the command (on Windows with
    // forward slashes).
    {
        let ssh = last(&env, "GIT_SSH_COMMAND").unwrap().to_string();
        assert!(ssh.starts_with("ssh -o ProxyCommand=\"'") && ssh.ends_with("' __connect %h %p\""), "{ssh}");
    }
    assert_eq!(
        git_ssh_command("/opt/my tools/ssai").as_deref(),
        Some("ssh -o ProxyCommand=\"'/opt/my tools/ssai' __connect %h %p\""),
        "a space is quoted"
    );
    for bad in ["/o'q/ssai", "/a\"b/ssai", "/$HOME/ssai", "/a`b`/ssai", "/100%/ssai"] {
        assert_eq!(git_ssh_command(bad), None, "{bad}");
    }
    // A Windows path is routed, written with forward slashes; elsewhere a
    // backslash still gets none.
    assert_eq!(
        git_ssh_command_on(r"C:\Users\me\ssai\ssai.exe", true).as_deref(),
        Some("ssh -o ProxyCommand=\"'C:/Users/me/ssai/ssai.exe' __connect %h %p\"")
    );
    assert_eq!(git_ssh_command_on(r"C:\Users\me\ssai.exe", false), None);
    // The user's own ssh setting, passed or inherited, is left as it is.
    let passed = sandbox_env(&spec_env(&[("GIT_SSH_COMMAND", "ssh -i key")]), 4242, &none);
    assert_eq!(last(&passed, "GIT_SSH_COMMAND"), Some("ssh -i key"));
    let passed_program = sandbox_env(&spec_env(&[("GIT_SSH", "/opt/my tools/plink")]), 4242, &none);
    assert_eq!(last(&passed_program, "GIT_SSH_COMMAND"), None);
    for key in ["GIT_SSH_COMMAND", "GIT_SSH", GIT_CORE_SSH_COMMAND] {
        let theirs = sandbox_env(&spec_env(&[]), 4242, &|k: &str| (k == key).then(|| "ssh -J bastion".to_string()));
        assert_eq!(last(&theirs, "GIT_SSH_COMMAND"), None, "{key}");
    }
}

#[test]
fn the_banner_names_the_network_profile_only_when_it_allows_something() {
    use streamscope_client_templates::destination::{DestinationSet, Policy};
    let mut spec = spec_env(&[]);
    spec.network_label = "network profile 'dev' (local, inherits)".into();
    spec.destinations = Policy { allow: DestinationSet::default(), block: DestinationSet::parse(&["c.lan"]).unwrap() };
    assert_eq!(destinations_note(&spec), "", "blocks alone reach nothing more than the gateway");
    spec.destinations.allow = DestinationSet::parse(&["a.lan"]).unwrap();
    assert_eq!(destinations_note(&spec), " and what network profile 'dev' (local, inherits) allows");
}

/// A client declaring a direct host has it named apart from the network
/// profile: alone, the profile is not said to allow anything; with more
/// allowed, both are named.
#[test]
fn the_banner_names_the_clients_own_hosts_apart_from_the_profile() {
    use streamscope_client_templates::destination::{DestinationSet, Policy};
    let mut spec = spec_env(&[]);
    spec.command = "codex".into();
    spec.network_label = "the gateway-only network profile".into();
    let own = own_destinations(&spec.command, true, &[]);
    assert_eq!(own, vec!["auth.openai.com:443".to_string()]);
    // A client not provisioned on a sign-in pass-through declares none.
    assert!(own_destinations(&spec.command, false, &[]).is_empty());
    spec.destinations = Policy { allow: DestinationSet::parse(&own).unwrap(), block: DestinationSet::default() };
    assert_eq!(destinations_note(&spec), ", auth.openai.com:443 (the client's own sign-in)");
    spec.network_label = "the workspace network profile".into();
    spec.destinations.allow.extend(DestinationSet::parse(&["a.lan"]).unwrap());
    assert_eq!(
        destinations_note(&spec),
        ", auth.openai.com:443 (the client's own sign-in) and what the workspace network profile allows"
    );
}

#[test]
fn the_refused_line_suggests_the_entries_to_add_to_ones_own_profile() {
    let mut spec = spec_env(&[]);
    assert_eq!(refused_note(&spec, &[]), None, "nothing refused, nothing said");
    use guard::RefusedWhy::{Blocked, LocalOnly, Unlisted};
    let at = |dest: &str, why| guard::Refused { dest: dest.into(), why };
    let refused = vec![at("github.com:22", Unlisted), at("[2001:db8::1]:443", Unlisted), at("pastebin.com:443", Blocked)];
    let line = refused_note(&spec, &refused).unwrap();
    assert!(line.contains("ssai network list") && !line.contains("network.json"), "{line}");
    assert!(line.contains("a network profile that allows them "), "several destinations: {line}");
    let line = refused_note(&spec, &[at("github.com:22", Unlisted)]).unwrap();
    assert!(line.contains("a network profile that allows it "), "one destination: {line}");
    spec.local_profile = Some("dev".into());
    let line = refused_note(&spec, &refused).unwrap();
    assert!(line.contains(r#"to reach "github.com:22", "[2001:db8::1]:443", add them to the `allow` of your profile 'dev' in network.json"#), "{line}");
    assert!(line.contains(r#"a block refused "pastebin.com:443" — an allow does not undo it"#), "{line}");
    let line = refused_note(&spec, &[at("github.com:22", Unlisted)]).unwrap();
    assert!(line.contains(r#"to reach "github.com:22", add it to the `allow`"#), "{line}");
    assert!(line.contains("or ask your administrator: ssai request network --last"), "{line}");
    let line = refused_note(&spec, &[at("pastebin.com:443", Blocked)]).unwrap();
    assert!(!line.contains("add it") && !line.contains("ssai request"), "a block alone suggests no allow: {line}");
    let line = refused_note(&spec, &[at("dev.example:8080", LocalOnly)]).unwrap();
    assert!(line.contains(r#""dev.example:8080" resolved to a local address"#) && line.contains("allow that address itself"), "{line}");
    assert!(!line.contains("add it to the `allow`") && !line.contains("ssai request"), "the name would change nothing: {line}");
    spec.local_profile = None;
    let line = refused_note(&spec, &[at("dev.example:8080", LocalOnly)]).unwrap();
    assert!(line.contains(r#""dev.example:8080" resolved to a local address"#) && line.contains("only an entry for that address"), "the workspace's or a preset's: {line}");
}

/// The engine plan puts the attach arguments where the profile says, with
/// the picked port, and hands both processes the same fresh password.
#[test]
fn an_engine_plan_attaches_the_client_to_its_own_port() {
    let mut spec = spec_env(&[]);
    spec.args = vec!["run".into(), "hi".into()];
    let plan = EnginePlan::for_launch(&spec).unwrap().expect("opencode run uses its engine");
    let url = format!("http://127.0.0.1:{}", plan.port);
    assert_eq!(plan.client_args(&spec.args), ["run", "--server", url.as_str(), "hi"]);
    // Asking for a private engine gets this one: the flag would clash with `--server`.
    let standalone = ["run".to_string(), "--standalone".into(), "hi".into()];
    assert_eq!(plan.client_args(&standalone), ["run", "--server", url.as_str(), "hi"]);
    // After `--` an argument is the client's message, never a flag of ours.
    let valued = ["run".to_string(), "--standalone=true".into(), "hi".into()];
    assert_eq!(plan.client_args(&valued), ["run", "--server", url.as_str(), "hi"]);
    let quoted = ["run".to_string(), "--".into(), "--standalone".into()];
    assert_eq!(plan.client_args(&quoted), ["run", "--server", url.as_str(), "--", "--standalone"]);
    assert_eq!(
        plan.serve_args(),
        ["serve", "--hostname", "127.0.0.1", "--port", plan.port.to_string().as_str()]
    );
    assert_eq!(plan.env(), [("OPENCODE_PASSWORD".to_string(), plan.secret.clone())]);
    assert_eq!(plan.secret.len(), 48);
    let other = EnginePlan::for_launch(&spec).unwrap().unwrap();
    assert_ne!(plan.secret, other.secret, "the password is fresh per run");

    // A plain client, and an engine client's engine-less subcommand: no plan.
    spec.command = "claude".into();
    assert!(EnginePlan::for_launch(&spec).unwrap().is_none());
    spec.command = "opencode".into();
    spec.args = vec!["mcp".into(), "add".into(), "x".into()];
    assert!(EnginePlan::for_launch(&spec).unwrap().is_none());
}

#[test]
fn the_status_is_read_from_an_http_status_line() {
    assert_eq!(status_of(b"HTTP/1.1 200 OK\r\n"), Some(200));
    assert_eq!(status_of(b"HTTP/1.0 401 Unauthorized"), Some(401));
    assert_eq!(status_of(b"HTTP/1.1 20"), None, "a truncated line is no answer");
    assert_eq!(status_of(b"SSH-2.0-OpenSSH"), None);
}

#[test]
fn the_major_version_is_read_from_a_version_line() {
    assert_eq!(major_version("2.0.25\n"), Some(2));
    assert_eq!(major_version("1.18.35"), Some(1));
    assert_eq!(major_version("opencode v1.2.3"), Some(1));
    assert_eq!(major_version("opencode 10.0.0-beta"), Some(10));
    assert_eq!(major_version("dev build"), None);
    assert_eq!(major_version(""), None);
}

#[test]
fn allow_targets_default_ports_and_empty() {
    let t = allow_targets(&["https://gw.acme.io".to_string()]).unwrap();
    assert_eq!(t, vec![("gw.acme.io".to_string(), 443)]);
    let t = allow_targets(&["http://localhost:8081".to_string()]).unwrap();
    assert_eq!(t, vec![("localhost".to_string(), 8081)]);
    assert!(allow_targets(&[]).is_err());
}

/// The gateway's servers come before the developer's arguments, which stay as
/// they were typed, and are given once.
#[test]
fn claude_code_is_started_with_the_gateways_mcp_servers() {
    let entry = serde_json::json!({"type": "http", "url": "https://gw.example.com/mcp/web"});
    let mut spec = LaunchSpec { args: vec!["-p".into(), "hi".into()], ..spec_env(&[]) };
    claude_run::give_here(&mut spec).unwrap();
    assert_eq!(spec.args, ["-p", "hi"], "nothing recorded, nothing given");
    #[cfg(not(windows))]
    {
        spec.claude.servers.insert("web".into(), entry.clone());
        claude_run::give_here(&mut spec).unwrap();
        let value = spec.args[0].strip_prefix("--mcp-config=").expect("the servers first");
        assert_eq!(serde_json::from_str::<serde_json::Value>(value).unwrap(), serde_json::json!({"mcpServers": {"web": entry}}));
        assert_eq!(spec.args[1..], ["-p", "hi"]);
        assert!(spec.claude.servers.is_empty());
    }
    #[cfg(windows)]
    let _ = entry;
}

/// OpenCode reaches a gateway on this computer without the guard; a gateway
/// anywhere else is only the guard's to reach.
#[test]
fn only_a_gateway_on_this_computer_is_reached_past_the_guard() {
    let ports = |origins: &[&str]| local_gateway_ports(&origins.iter().map(|o| o.to_string()).collect::<Vec<_>>());
    assert_eq!(ports(&["http://127.0.0.1:8080", "http://LOCALHOST:8081/v1", "http://[::1]:8082", "http://127.0.0.1:8080"]), [8080, 8081, 8082]);
    assert_eq!(ports(&["https://localhost"]), [443]);
    for elsewhere in ["http://10.0.0.5:8080", "https://ai.example.com", "http://127.0.0.1.example.com:8080", "http://localhost.example.com", "http://127.0.0.2:8080", "not a url"] {
        assert!(ports(&[elsewhere]).is_empty(), "{elsewhere}");
    }
}
