use super::*;
use std::assert_matches;
use std::collections::HashMap;

const ROOT: &str = "/p/app";
const WS: &str = "/workspaces/app";

fn files(entries: &[(&str, &str)]) -> HashMap<PathBuf, String> {
    entries.iter().map(|(p, t)| (PathBuf::from(ROOT).join(p), t.to_string())).collect()
}

fn reader(map: HashMap<PathBuf, String>) -> impl Fn(&Path) -> Result<String> {
    move |p: &Path| {
        map.get(p)
            .cloned()
            .ok_or_else(|| anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::NotFound, p.display().to_string())))
    }
}

fn dc(extra: &str) -> serde_json::Map<String, serde_json::Value> {
    let text = format!(r#"{{"dockerComposeFile": "docker-compose.yml", "service": "app", "workspaceFolder": "{WS}"{extra}}}"#);
    serde_json::from_str(&text).unwrap()
}

fn run(obj: &serde_json::Map<String, serde_json::Value>, entries: &[(&str, &str)]) -> Result<(ComposeRun, Primary)> {
    let dc_path = PathBuf::from(ROOT).join(".devcontainer/devcontainer.json");
    let entries: Vec<(String, &str)> = entries.iter().map(|(p, t)| (format!(".devcontainer/{p}"), *t)).collect();
    let entries: Vec<(&str, &str)> = entries.iter().map(|(p, t)| (p.as_str(), *t)).collect();
    read(Path::new(ROOT), &dc_path, obj, WS, &reader(files(&entries)))
}

const TEMPLATE: &str = "
services:
  app:
    build:
      context: ..
      dockerfile: .devcontainer/Dockerfile
    volumes:
      - ../..:/workspaces:cached
    command: sleep infinity
    network_mode: service:db
  db:
    image: postgres:16
    restart: unless-stopped
    volumes:
      - postgres-data:/var/lib/postgresql/data
volumes:
  postgres-data:
";

#[test]
fn the_microsoft_postgres_template_runs_its_database_on_the_sandbox_network() {
    let (run, p) = run(&dc(""), &[("docker-compose.yml", TEMPLATE)]).unwrap();
    assert_eq!(
        p.source,
        ImageSource::Build {
            context: PathBuf::from(ROOT),
            dockerfile: PathBuf::from(ROOT).join(".devcontainer/Dockerfile"),
            target: None,
            args: vec![],
        }
    );
    assert_eq!(run.side, ["db"]);
    assert_eq!(run.host_mode.as_deref(), Some("db"));
    assert_eq!(run.project_dir, PathBuf::from(ROOT).join(".devcontainer"));
    // The ancestor bind mounts only the project, said; `command` is noted.
    assert!(p.notes.iter().any(|n| n.contains("folders beside it")), "{:?}", p.notes);
    assert!(p.notes.iter().any(|n| n.contains("`command`")), "{:?}", p.notes);
    assert_eq!(
        run.overlay(),
        serde_json::json!({"services": {"db": {"network_mode": "host", "extra_hosts": ["app:127.0.0.1"]}}}),
        "no other service: db's own entry only"
    );
    let (config, up) = run.up_argv("/c", Path::new(ROOT), WS, "/run/ssai/o.json").unwrap();
    let head = [
        "/c", "--project-name", PROJECT_NAME, "--project-directory", "/workspaces/app/.devcontainer",
        "--file", "/workspaces/app/.devcontainer/docker-compose.yml", "--file", "/run/ssai/o.json",
    ];
    assert_eq!(config, [&head[..], &["config", "--format", "json", "db"]].concat());
    assert_eq!(up, [&head[..], &["up", "--detach", "--remove-orphans", "db"]].concat());
}

#[test]
fn a_second_file_adds_to_the_primary_and_keeps_the_first_files_build() {
    let base = "
services:
  app:
    build: { context: .., args: { A: '1', B: '2' } }
    environment: [X=1, Y=2]
    env_file: base.env
  redis:
    image: redis:7
";
    let extend = "
services:
  app:
    build: { args: { B: '3' } }
    environment: { Y: '9', Z: '3' }
    env_file: [extra.env]
    volumes: [ '..:/workspaces/app:cached' ]
";
    let obj = dc(r#", "dockerComposeFile": ["docker-compose.yml", "extend.yml"]"#);
    let (run, p) = run(
        &obj,
        &[("docker-compose.yml", base), ("extend.yml", extend), ("base.env", "E=base\nY=fromfile\n"), ("extra.env", "F=extra")],
    )
    .unwrap();
    let ImageSource::Build { context, args, .. } = &p.source else { panic!("{:?}", p.source) };
    assert_eq!(context, Path::new(ROOT));
    assert_eq!(args, &[("A".to_string(), "1".to_string()), ("B".into(), "3".into())]);
    // env_file first, then `environment`, merged by key.
    assert_eq!(
        p.env,
        [("E", "base"), ("Y", "fromfile"), ("F", "extra"), ("X", "1"), ("Y", "9"), ("Z", "3")]
            .map(|(k, v)| (k.to_string(), v.to_string()))
    );
    assert!(p.notes.is_empty(), "the project's own bind, at the workspace: {:?}", p.notes);
    assert_eq!(run.side, ["redis"]);
    assert_eq!(run.files.len(), 2);
}

#[test]
fn each_refused_key_is_refused_by_name_and_an_unknown_one_too() {
    for (key, _) in REFUSED_KEYS {
        let text = format!("services:\n  app:\n    image: a\n    {key}: x\n");
        let err = format!("{:#}", run(&dc(""), &[("docker-compose.yml", &text)]).unwrap_err());
        assert!(err.contains(&format!("`{key}` is refused")), "{key}: {err}");
    }
    let err = format!("{:#}", run(&dc(""), &[("docker-compose.yml", "services:\n  app:\n    image: a\n    oom_score_adj: 5\n")]).unwrap_err());
    assert!(err.contains("`oom_score_adj` is not a key"), "{err}");
    for (key, _) in IGNORED_KEYS {
        let text = format!("services:\n  app:\n    image: a\n    {key}: x\n");
        let (_, p) = run(&dc(""), &[("docker-compose.yml", &text)]).unwrap();
        assert!(p.notes.iter().any(|n| n.contains(&format!("`{key}`"))), "{key}: {:?}", p.notes);
    }
    // An extension key holds anchors: neither refused nor noted.
    let (_, p) = run(&dc(""), &[("docker-compose.yml", "services:\n  app:\n    image: a\n    x-note: 1\n")]).unwrap();
    assert!(p.notes.is_empty());
}

#[test]
fn a_side_services_own_keys_are_not_read() {
    let text = "services:\n  app:\n    image: a\n  dind:\n    image: docker:dind\n    privileged: true\n    devices: [/dev/kvm]\n    volumes: [/:/host]\n";
    let (run, _) = run(&dc(""), &[("docker-compose.yml", text)]).unwrap();
    assert_eq!(run.side, ["dind"]);
}

#[test]
fn variables_come_from_the_projects_env_and_defaults_never_the_environment() {
    let text = "services:\n  app:\n    image: ${REG:-docker.io}/team/${IMG}:${TAG-1}\n    environment:\n      URL: postgres://${DB_HOST:-db}/x\n      TOKEN: ${HOST_TOKEN}\n      LITERAL: $$HOME\n";
    let (_, p) = run(&dc(""), &[("docker-compose.yml", text), (".env", "IMG=dev\n")]).unwrap();
    assert_eq!(p.source, ImageSource::Image("docker.io/team/dev:1".into()));
    // A short name is Docker Hub's, as compose reads it.
    for (short, full) in [
        ("python:3.12", "docker.io/library/python:3.12"),
        ("team/app", "docker.io/team/app"),
        ("ghcr.io/team/app:1", "ghcr.io/team/app:1"),
        ("localhost/app", "localhost/app"),
        ("registry:5000/app", "registry:5000/app"),
        ("docker://redis", "docker.io/library/redis"),
    ] {
        assert_eq!(docker_reference(short), full, "{short}");
    }
    assert!(p.env.contains(&("URL".into(), "postgres://db/x".into())));
    assert!(p.env.contains(&("LITERAL".into(), "$HOME".into())));
    // A variable only the developer's environment could set is not set, and said.
    assert!(!p.env.iter().any(|(k, _)| k == "TOKEN"));
    assert!(p.notes.iter().any(|n| n.contains("TOKEN") && n.contains("${HOST_TOKEN}")), "{:?}", p.notes);
    // In what decides the image, it is refused.
    let err = format!("{:#}", run(&dc(""), &[("docker-compose.yml", "services:\n  app:\n    image: team/${IMG}\n")]).unwrap_err());
    assert!(err.contains("${IMG}") && err.contains("never reads your environment"), "{err}");
    // A filled value naming the developer's environment is refused (the
    // Dev Container CLI would expand it on this machine for `features`).
    let sneaky = "services:\n  app:\n    build: { context: .., args: { T: '${T}' } }\n";
    let err = format!("{:#}", run(&dc(""), &[("docker-compose.yml", sneaky), (".env", "T='${localEnv:GITHUB_TOKEN}'\n")]).unwrap_err());
    assert!(err.contains("names your environment"), "{err}");
    // SAFETY of the claim: a variable set in this process is still not read.
    let lookup = |_: &str| None;
    assert!(interpolate("${PATH}", &lookup).is_err());
}

#[test]
fn the_interpolation_forms_compose_reads() {
    let vars: HashMap<&str, &str> = [("SET", "v"), ("EMPTY", "")].into();
    let l = |n: &str| vars.get(n).map(|v| v.to_string());
    let ok = |t: &str| interpolate(t, &l).unwrap();
    assert_eq!(ok("$SET ${SET} a$$b $1 $"), "v v a$b $1 $");
    assert_eq!(ok("${EMPTY:-d} ${EMPTY-d} ${NONE-d} ${NONE:-${SET}}"), "d  d v");
    assert_eq!(ok("${SET:+r} ${EMPTY:+r} ${EMPTY+r} ${NONE+r}"), "r  r ");
    assert_eq!(ok("${SET:?e} ${EMPTY?e}"), "v ");
    for bad in ["${NONE}", "$NONE", "${EMPTY:?must}", "${NONE?must}", "${", "${1A}", "${SET:x}"] {
        assert!(interpolate(bad, &l).is_err(), "{bad}");
    }
    assert!(interpolate("${NONE}", &l).unwrap_err().downcast_ref::<Unset>().is_some());
    // Nesting is bounded on both sides.
    let nest = |n: usize| format!("{}x{}", "${NONE:-".repeat(n), "}".repeat(n));
    assert_eq!(interpolate(&nest(MAX_NESTING), &l).unwrap(), "x");
    assert!(interpolate(&nest(MAX_NESTING + 2), &l).is_err());
}

proptest::proptest! {
    /// Any text: an answer or an error, never a panic or an overflow; and
    /// a variable is only ever filled from `lookup` — `$$` aside, text
    /// with no `$` comes back as it is. Not a property: idempotence (the
    /// output may hold a `$` a second pass would read).
    #[test]
    fn interpolation_answers_any_text_and_leaves_plain_text_alone(text in ".{0,200}", deep in 0usize..40) {
        let l = |n: &str| (n == "SET").then(|| "v".to_string());
        let _ = interpolate(&text, &l);
        let _ = interpolate(&format!("{}{text}{}", "${SET:-".repeat(deep), "}".repeat(deep)), &l);
        if !text.contains('$') {
            proptest::prop_assert_eq!(interpolate(&text, &l).unwrap(), text);
        }
    }

    /// A short-form volume never splits inside a `${…}`, and its parts
    /// joined back are the entry.
    #[test]
    fn a_volume_splits_only_outside_a_variable(a in "[a-z./]{1,8}", def in "[a-z:./-]{0,8}", b in "[a-z/]{1,8}") {
        let entry = format!("${{{a}:-{def}}}:{b}");
        let parts = split_volume(&entry);
        proptest::prop_assert_eq!(parts.len(), 2);
        proptest::prop_assert_eq!(parts.join(":"), entry);
    }

    /// Any `.env` text reads without a panic, and every name it yields is
    /// one an environment can hold.
    #[test]
    fn a_dotenv_reads_any_text(text in ".{0,300}") {
        for (k, v) in parse_dotenv(&text) {
            proptest::prop_assert!(!k.is_empty() && !k.contains(['=', '\0']) && !k.contains(char::is_whitespace));
            proptest::prop_assert!(!v.contains('\0'));
        }
    }
}

#[test]
fn home_conveniences_are_left_out_and_any_other_host_bind_refused() {
    for bind in [
        "~/.ssh:/home/vscode/.ssh:ro",
        "${HOME}/.gitconfig:/root/.gitconfig",
        "$HOME/.aws/credentials:/x",
        "/home/dev/.ssh/id_ed25519:/k",
        "/Users/dev/.gitconfig:/g",
        "/root/.aws:/a",
        "/var/run/docker.sock:/var/run/docker.sock",
    ] {
        let text = format!("services:\n  app:\n    image: a\n    volumes: ['{bind}']\n");
        let (_, p) = run(&dc(""), &[("docker-compose.yml", &text)]).unwrap();
        assert!(p.notes.iter().any(|n| n.contains("is not mounted")), "{bind}: {:?}", p.notes);
    }
    for bind in ["/etc:/etc", "~/.config:/c", "/home/dev/src:/src", "../data:/data", "/:/host", "${HOME}:/h"] {
        let text = format!("services:\n  app:\n    image: a\n    volumes: ['{bind}']\n");
        let err = format!("{:#}", run(&dc(""), &[("docker-compose.yml", &text)]).unwrap_err());
        assert!(err.contains("refused") || err.contains("never reads your environment"), "{bind}: {err}");
    }
    // A variable filling a volume's name is a named volume, not a bind.
    let (_, p) = run(&dc(""), &[("docker-compose.yml", "services:\n  app:\n    image: a\n    volumes: ['${NM:-nm}:/w/node_modules']\n")]).unwrap();
    assert!(p.notes.iter().any(|n| n.contains("volume `nm`")), "{:?}", p.notes);
    // A named or anonymous volume is noted, never refused; a tmpfs is refused.
    let (_, p) = run(&dc(""), &[("docker-compose.yml", "services:\n  app:\n    image: a\n    volumes: [cache:/w/node_modules, /anon]\n")]).unwrap();
    assert_eq!(p.notes.iter().filter(|n| n.contains("is not kept")).count(), 2, "{:?}", p.notes);
    let tmpfs = "services:\n  app:\n    image: a\n    volumes: [{type: tmpfs, target: /t}]\n";
    assert!(run(&dc(""), &[("docker-compose.yml", tmpfs)]).is_err());
    // The project's own bind at another path: the workspace wins, said.
    let (_, p) = run(&dc(""), &[("docker-compose.yml", "services:\n  app:\n    image: a\n    volumes: ['..:/src']\n")]).unwrap();
    assert!(p.notes.iter().any(|n| n.contains("not at /src")), "{:?}", p.notes);
}

#[test]
fn a_build_stays_in_the_project() {
    for build in ["context: ../..", "context: https://github.com/x/y.git", "{ context: .., dockerfile: ../../Dockerfile }", "{ context: .., ssh: [default] }"] {
        let text = format!("services:\n  app:\n    build: {build}\n");
        assert!(run(&dc(""), &[("docker-compose.yml", &text)]).is_err(), "{build}");
    }
    let (_, p) = run(&dc(""), &[("docker-compose.yml", "services:\n  app:\n    build: .\n    image: ignored:1\n")]).unwrap();
    assert_matches!(&p.source, ImageSource::Build { dockerfile, .. } if dockerfile.ends_with(".devcontainer/Dockerfile"));
}

#[test]
fn nothing_started_may_start_the_primary() {
    use serde_json::json;
    // As compose resolves the side services (`config --format json <side>`):
    // every way one starts another — `links`, `volumes_from`, a `service:`
    // namespace, a variable's default — written as `depends_on`,
    // and the primary listed whenever one of them would start it.
    let resolved = json!({"services": {
        "app": {"image": "a"},
        "queue": {"image": "q", "pid": "service:app", "depends_on": {"app": {"condition": "service_started"}}},
        "worker": {"image": "w", "depends_on": {"queue": {"condition": "service_started"}}},
    }});
    assert_eq!(starting_the_primary(&resolved, "app").unwrap().as_deref(), Some("queue"));
    // Listed with no service naming it: still refused, named itself.
    assert_eq!(starting_the_primary(&json!({"services": {"app": {}, "w": {}}}), "app").unwrap().as_deref(), Some("app"));
    // Positive control: a chain that never reaches the primary.
    let clean = json!({"services": {"queue": {"image": "q"}, "worker": {"depends_on": {"queue": {}}}}});
    assert_eq!(starting_the_primary(&clean, "app").unwrap(), None);
    // A service naming it is refused even when the primary is not listed.
    let unlisted = json!({"services": {"queue": {"depends_on": {"app": {}}}}});
    assert_eq!(starting_the_primary(&unlisted, "app").unwrap().as_deref(), Some("queue"));
    // An answer of another shape says nothing: an error, never "nothing starts it".
    assert!(starting_the_primary(&json!({"name": "x"}), "app").is_err());
    assert!(starting_the_primary(&json!({"services": []}), "app").is_err());
    // On the host: a side service's own keys are compose's to resolve, so a
    // chain naming the primary is not refused there, but by the step.
    let text = "services:\n  app:\n    image: a\n  q:\n    image: q\n    network_mode: ${NET:-service:app}\n    extends: { file: other.yml, service: base }\n";
    let (r, _) = run(&dc(""), &[("docker-compose.yml", text)]).unwrap();
    assert_eq!(r.side, ["q"]);
    // A profiled service starts only when `runServices` names it; the
    // primary's own dependencies always start.
    let text = "services:\n  app:\n    image: a\n    depends_on: [db]\n  db:\n    image: p\n  docs:\n    image: d\n    profiles: [docs]\n  extra:\n    image: e\n";
    let (r, _) = run(&dc(""), &[("docker-compose.yml", text)]).unwrap();
    assert_eq!(r.side, ["db", "extra"]);
    // An empty profile list is no profile; an optional dependency no file
    // defines is skipped, a required one refused.
    let optional = "services:\n  app:\n    image: a\n    depends_on: { cache: { condition: service_started, required: false } }\n  db:\n    image: p\n    profiles: []\n";
    let (o, _) = run(&dc(""), &[("docker-compose.yml", optional)]).unwrap();
    assert_eq!(o.side, ["db"]);
    let required = "services:\n  app:\n    image: a\n    depends_on: { cache: { condition: service_started } }\n";
    assert!(run(&dc(""), &[("docker-compose.yml", required)]).is_err());
    let (r, _) = run(&dc(r#", "runServices": ["app", "docs"]"#), &[("docker-compose.yml", text)]).unwrap();
    assert_eq!(r.side, ["docs", "db"]);
    assert!(run(&dc(r#", "runServices": ["nope"]"#), &[("docker-compose.yml", text)]).is_err());
}

#[test]
fn the_network_sharing_service_runs_on_the_sandbox_network_only_without_networks_of_its_own() {
    let text = "services:\n  app:\n    image: a\n    network_mode: service:db\n  db:\n    image: p\n    networks: [back]\n";
    let err = format!("{:#}", run(&dc(""), &[("docker-compose.yml", text)]).unwrap_err());
    assert!(err.contains("may not set `networks`"), "{err}");
    let text = "services:\n  app:\n    image: a\n    network_mode: service:db\n  db:\n    image: p\n  migrate:\n    image: m\n    links: [db]\n";
    let (r, _) = run(&dc(""), &[("docker-compose.yml", text)]).unwrap();
    assert_eq!(r.host_mode.as_deref(), Some("db"));
    // Another service reaches db where it runs, at the gateway, as it reaches the primary.
    assert_eq!(r.overlay()["services"]["migrate"], serde_json::json!({"extra_hosts": ["app:host-gateway", "db:host-gateway"]}));
    for mode in ["host", "container:x", "service:app", "none"] {
        let text = format!("services:\n  app:\n    image: a\n    network_mode: '{mode}'\n");
        assert!(run(&dc(""), &[("docker-compose.yml", &text)]).is_err(), "{mode}");
    }
    let (r, _) = run(&dc(""), &[("docker-compose.yml", "services:\n  app:\n    image: a\n    network_mode: bridge\n")]).unwrap();
    assert!(r.host_mode.is_none());
    assert_eq!(r.overlay(), serde_json::json!({"services": {}}));
}

#[test]
fn with_no_side_service_nothing_is_started() {
    let (r, _) = run(&dc(""), &[("docker-compose.yml", "services:\n  app:\n    image: a\n")]).unwrap();
    assert!(r.side.is_empty());
    assert_eq!(r.up_argv("/c", Path::new(ROOT), WS, "/o"), None, "`up` naming none would start the primary");
    let (r, _) = run(&dc(r#", "runServices": ["app"]"#), &[("docker-compose.yml", "services:\n  app:\n    image: a\n  db:\n    image: p\n")]).unwrap();
    assert_eq!(r.up_argv("/c", Path::new(ROOT), WS, "/o"), None);
}

#[test]
fn what_the_primary_waits_on_to_finish_is_waited_for_to_finish() {
    let text = "services:\n  app:\n    image: a\n    depends_on:\n      migrate: { condition: service_completed_successfully }\n      db: { condition: service_healthy }\n  migrate:\n    image: m\n  db:\n    image: p\n";
    let (r, _) = run(&dc(""), &[("docker-compose.yml", text)]).unwrap();
    assert_eq!(r.must_exit, ["migrate"]);
    assert_eq!(r.names, ["db", "migrate"], "every service but the primary is reached directly");
    // A dotted name is a real host's, never taken for a service; nor is one
    // that could not go into NO_PROXY or /etc/hosts as it is.
    let text = "services:\n  app:\n    image: a\n  migrate:\n    image: m\n  deb.debian.org:\n    image: x\n  localhost:\n    image: y\n  'a,b':\n    image: z\n  'c d':\n    image: z\n";
    let (r, _) = run(&dc(""), &[("docker-compose.yml", text)]).unwrap();
    assert_eq!(r.names, ["migrate"]);
    // A tagged `depends_on` on the primary (`!reset`, `!override`) is refused, as on the keys it reads.
    let text = "services:\n  app:\n    image: a\n    depends_on: !override\n      migrate: { condition: service_completed_successfully }\n  migrate:\n    image: m\n";
    assert!(run(&dc(""), &[("docker-compose.yml", text)]).is_err());
}

#[test]
fn every_other_service_reaches_the_primary_by_name_but_one_on_another_network() {
    let text = "services:\n  app:\n    image: a\n  selenium:\n    image: s\n  worker:\n    image: w\n    profiles: [jobs]\n  sidecar:\n    image: c\n    network_mode: service:selenium\n";
    let (r, _) = run(&dc(""), &[("docker-compose.yml", text)]).unwrap();
    assert_eq!(r.callers, ["selenium", "worker"], "a profiled service may start later; one sharing a network takes no host entry");
    let text = "services:\n  app:\n    image: a\n  base:\n    image: b\n    network_mode: service:selenium\n  selenium:\n    image: s\n  child:\n    extends: base\n";
    let (extended, _) = run(&dc(""), &[("docker-compose.yml", text)]).unwrap();
    assert_eq!(extended.callers, ["selenium"], "one that extends another may inherit its network_mode");
    let text = "services:\n  app:\n    image: a\n  api:\n    image: x\n    network_mode: bridge\n  h:\n    image: y\n    network_mode: host\n";
    let (bridged, _) = run(&dc(""), &[("docker-compose.yml", text)]).unwrap();
    assert_eq!(bridged.callers, ["api"], "bridge is an engine network; host takes no host entry");
    assert_eq!(
        r.overlay(),
        serde_json::json!({"services": {
            "selenium": {"extra_hosts": ["app:host-gateway"]},
            "worker": {"extra_hosts": ["app:host-gateway"]},
        }})
    );
}

#[test]
fn the_files_are_bounded_and_their_shape_checked() {
    assert!(run(&dc(""), &[("docker-compose.yml", "include: [other.yml]\nservices:\n  app:\n    image: a\n")]).is_err());
    assert!(run(&dc(""), &[("docker-compose.yml", "services:\n  web:\n    image: a\n")]).is_err(), "no such service");
    assert!(run(&dc(""), &[]).is_err(), "no file");
    // The cap on both sides: a file of exactly the cap is read.
    let head = "services:\n  app:\n    image: a\n# ";
    let at_cap = format!("{head}{}", "x".repeat(FILE_CAP - head.len()));
    assert_eq!(at_cap.len(), FILE_CAP);
    assert!(run(&dc(""), &[("docker-compose.yml", &at_cap)]).is_ok());
    assert!(run(&dc(""), &[("docker-compose.yml", &format!("{at_cap}x"))]).is_err());
    // An alias bomb stops at the parser's repetition limit.
    let mut bomb = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
    for i in 0..9 {
        let prev = if i == 0 { "a".to_string() } else { format!("b{}", i - 1) };
        bomb.push_str(&format!("b{i}: &b{i} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"));
    }
    bomb.push_str("services:\n  app:\n    image: a\n");
    assert!(run(&dc(""), &[("docker-compose.yml", &bomb)]).is_err());
    // Anchors and `<<:` merge keys are applied.
    let anchors = "x-base: &base\n  image: a\n  environment: { A: '1' }\nservices:\n  app:\n    <<: *base\n";
    let (_, p) = run(&dc(""), &[("docker-compose.yml", anchors)]).unwrap();
    assert_eq!(p.source, ImageSource::Image("docker.io/library/a".into()));
    assert_eq!(p.env, [("A".to_string(), "1".to_string())]);
    // A tag on a key the sandbox reads is refused.
    let tagged = "services:\n  app:\n    image: a\n    environment: !reset {}\n";
    assert!(run(&dc(""), &[("docker-compose.yml", tagged)]).is_err());
    // A compose file outside the project, or named by a variable.
    assert!(run(&dc(r#", "dockerComposeFile": "../../x.yml""#), &[]).is_err());
    assert!(run(&dc(r#", "dockerComposeFile": "${X}.yml""#), &[]).is_err());
    assert!(run(&dc(r#", "service": """#), &[("docker-compose.yml", "services: {}")]).is_err());
}

#[test]
fn a_dotenv_reads_as_compose_reads_it() {
    let got = parse_dotenv(
        "# c\nexport A=1\nB = two words # note\nC='$x #y'\nD=\"l1\\nq\\\"\"\n\nE\nbad key=1\nF=\nG=${A}x\nH=\"${B}\"\nI='${A}'\nJ=${NONE}y\nK=${A:?}\n",
    );
    let want: Vec<(String, String)> = [
        ("A", "1"),
        ("B", "two words"),
        ("C", "$x #y"),
        ("D", "l1\nq\""),
        ("F", ""),
        // An earlier entry fills a bare or double-quoted value; single quotes keep it as written.
        ("G", "1x"),
        ("H", "two words"),
        ("I", "${A}"),
        ("J", "y"),
        ("K", "1"),
    ]
    .map(|(k, v)| (k.into(), v.into()))
    .to_vec();
    assert_eq!(got, want);
}

#[test]
fn an_unset_shutdown_action_is_the_default_and_another_is_noted() {
    let text = "services:\n  app:\n    image: a\n";
    let (_, p) = run(&dc(r#", "shutdownAction": "none""#), &[("docker-compose.yml", text)]).unwrap();
    assert!(p.notes.iter().any(|n| n.contains("shutdownAction")));
    let (_, p) = run(&dc(r#", "shutdownAction": "stopCompose""#), &[("docker-compose.yml", text)]).unwrap();
    assert!(p.notes.is_empty());
}
