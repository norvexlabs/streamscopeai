use super::*;

#[test]
fn exec_gives_each_client_with_state_the_variables_a_run_gives_it() {
    let env = exec_state_env(["codex", "opencode", "pi", "no-such-client"].into_iter());
    let codex = super::super::profiles::agent_for("codex").and_then(|a| a.container).expect("codex row");
    // Each client's own row, under its own mount; a client its row moves
    // by links only (OpenCode) and an unknown one add nothing.
    for (var, rel) in codex.vars {
        let want = if rel.is_empty() { "/ssai-state/codex".to_string() } else { format!("/ssai-state/codex/{rel}") };
        assert!(env.contains(&(var.to_string(), want)), "{var} in {env:?}");
    }
    assert!(env.contains(&("PI_CODING_AGENT_DIR".to_string(), "/ssai-state/pi".to_string())), "{env:?}");
    assert!(!codex.vars.is_empty(), "the positive control names a variable");
    assert!(env.iter().all(|(_, v)| v.starts_with("/ssai-state/codex") || v.starts_with("/ssai-state/pi")), "{env:?}");
}

/// Only a stop of the user's own reads as a clean end of a web UI's run;
/// podman's failures and a killed or failed server keep their status.
#[test]
fn a_web_uis_run_ends_cleanly_only_when_the_user_stopped_it() {
    use std::os::unix::process::ExitStatusExt;
    let code = |c: i32| std::process::ExitStatus::from_raw(c << 8);
    for c in [0, 129, 130, 143] {
        assert!(ended_by_the_user(&code(c)), "{c}");
    }
    for c in [1, 2, 125, 126, 127, 128, 131, 137, 142, 144] {
        assert!(!ended_by_the_user(&code(c)), "{c}");
    }
    assert!(!ended_by_the_user(&std::process::ExitStatus::from_raw(libc::SIGKILL)));
}

#[test]
fn a_command_starts_where_the_developers_folder_is_in_the_container() {
    let root = Path::new("/home/dev/app");
    let at = |cwd: &str| container_cwd("/workspaces/app/", root, Path::new(cwd));
    assert_eq!(at("/home/dev/app"), "/workspaces/app/");
    assert_eq!(at("/home/dev/app/src/lib"), "/workspaces/app/src/lib");
    // Outside the project (a sibling sharing its prefix included): the workspace.
    assert_eq!(at("/home/dev/application"), "/workspaces/app/");
    assert_eq!(at("/home/dev"), "/workspaces/app/");
}


#[test]
fn prune_home_and_engine_select_only_their_volumes() {
    let key = "0123456789abcdef";
    let other = "fedcba9876543210";
    let home = home_volume(key, "claude");
    let engine = engine_volume(key);
    let names = [
        home.clone(),
        engine.clone(),
        home_volume(other, "claude"),
        engine_volume(other),
        state::volume_name(key, "claude"),
        "ssai-homemade".to_string(),
        "my-volume".to_string(),
    ];
    let picked = |project, h, e| names.iter().filter(|n| volume_selected(n, project, h, e)).cloned().collect::<Vec<_>>();
    assert_eq!(picked(Some(key), true, false), std::slice::from_ref(&home));
    assert_eq!(picked(Some(key), false, true), std::slice::from_ref(&engine));
    assert_eq!(picked(Some(key), true, true), [home.clone(), engine.clone()]);
    assert_eq!(picked(None, true, false), [home.clone(), home_volume(other, "claude")]);
    assert_eq!(picked(None, false, true), [engine, engine_volume(other)]);
    assert!(picked(None, false, false).is_empty());
    // A project key that is a prefix of another's never takes the other's home.
    assert!(!volume_selected(&home_volume(&format!("{key}0"), "x"), Some(key), true, false));
}

#[test]
fn a_compose_service_is_exempt_from_every_proxy_the_run_names() {
    let mut env: Vec<(String, String)> = [
        ("NO_PROXY", "127.0.0.1,localhost"),
        ("no_proxy", "127.0.0.1,localhost,db"),
        ("JAVA_TOOL_OPTIONS", "-Xmx1g -Dhttp.proxyHost=100.100.100.53 -Dhttp.nonProxyHosts=127.0.0.1|localhost|[::1]"),
        ("HTTPS_PROXY", "http://100.100.100.53:3128"),
    ]
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .to_vec();
    exempt_from_proxy(&mut env, &["db", "api"]);
    let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap();
    assert_eq!(get("NO_PROXY"), "127.0.0.1,localhost,db,api");
    assert_eq!(get("no_proxy"), "127.0.0.1,localhost,db,api", "a name already there is not added twice");
    assert_eq!(get("JAVA_TOOL_OPTIONS"), "-Xmx1g -Dhttp.proxyHost=100.100.100.53 -Dhttp.nonProxyHosts=127.0.0.1|localhost|[::1]|db|api");
    assert_eq!(get("HTTPS_PROXY"), "http://100.100.100.53:3128", "the proxy itself is left as it is");
    // No exemption yet: one is made, holding the names.
    let mut bare = vec![("HTTPS_PROXY".to_string(), "http://x:1".to_string())];
    exempt_from_proxy(&mut bare, &["db"]);
    assert!(bare.contains(&("NO_PROXY".into(), "db".into())) && bare.contains(&("no_proxy".into(), "db".into())));
}

#[test]
fn a_configuration_file_is_read_only_inside_the_project_through_its_symlinks() {
    let base = std::env::temp_dir().join(format!("ssai-read-in-project-{}-{}", std::process::id(), rand::random::<u32>()));
    let (root, outside) = (base.join("project"), base.join("home"));
    std::fs::create_dir_all(root.join(".devcontainer")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("credentials"), "aws_secret_access_key=s3cret\n").unwrap();
    std::fs::write(root.join(".devcontainer/own.env"), "A=1\n").unwrap();
    std::os::unix::fs::symlink(outside.join("credentials"), root.join(".devcontainer/.env")).unwrap();
    std::os::unix::fs::symlink("own.env", root.join(".devcontainer/inside.env")).unwrap();
    let err = format!("{:#}", read_in_project(&root, &root.join(".devcontainer/.env")).unwrap_err());
    assert!(err.contains("leads outside the project"), "{err}");
    // Positive control: a file of the project, and a link that stays in it.
    assert_eq!(read_in_project(&root, &root.join(".devcontainer/own.env")).unwrap(), "A=1\n");
    assert_eq!(read_in_project(&root, &root.join(".devcontainer/inside.env")).unwrap(), "A=1\n");
    // A missing file is the NotFound a reader takes as absent.
    let missing = read_in_project(&root, &root.join(".devcontainer/none.env")).unwrap_err();
    assert!(missing.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound));
    // Only a regular file: a FIFO would block the open.
    let fifo = root.join("fifo.env");
    let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: mkfifo on a path we own, a valid C string.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert!(format!("{:#}", read_in_project(&root, &fifo).unwrap_err()).contains("not a regular file"));
    // Bounded, on both sides of the cap.
    std::fs::write(root.join("cap.json"), vec![b' '; CONFIG_FILE_CAP as usize]).unwrap();
    assert!(read_in_project(&root, &root.join("cap.json")).is_ok());
    std::fs::write(root.join("big.json"), vec![b' '; CONFIG_FILE_CAP as usize + 1]).unwrap();
    assert!(read_in_project(&root, &root.join("big.json")).is_err());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_host_path_is_found_where_the_container_has_it() {
    let rebased = [("/home/dev/ca.pem".to_string(), "/run/ssai-files/0-ca.pem".to_string())];
    let mounts = [(PathBuf::from("/home/dev/.config/opencode/opencode.json"), "/home/agent/.config/opencode/opencode.json".to_string())];
    let at = |host: &str| host_to_container(&rebased, &mounts, Path::new("/home/dev/app"), "/workspaces/app/", host);
    assert_eq!(at("/home/dev/ca.pem").as_deref(), Some("/run/ssai-files/0-ca.pem"));
    assert_eq!(at("/home/dev/.config/opencode/opencode.json").as_deref(), Some("/home/agent/.config/opencode/opencode.json"));
    assert_eq!(at("/home/dev/app/.opencode/opencode.json").as_deref(), Some("/workspaces/app/.opencode/opencode.json"));
    assert_eq!(at("/home/dev/app").as_deref(), Some("/workspaces/app"));
    assert_eq!(at("/home/dev/apple/x"), None);
    assert_eq!(at("/home/dev/other.json"), None);
}

#[test]
fn a_port_the_containers_plumbing_holds_is_refused_by_name() {
    let flag = |port| Forward { port, from: forward::ForwardFrom::Flag };
    let project = |port| Forward { port, from: forward::ForwardFrom::Project };
    assert!(run_forwards(&[flag(5173), project(8000)]).is_ok());
    assert!(run_forwards(&[]).is_ok());
    for (reserved, from) in [(3128, forward::ForwardFrom::Flag), (15001, forward::ForwardFrom::Project), (53, forward::ForwardFrom::Flag)] {
        let err = run_forwards(&[Forward { port: reserved, from }]).unwrap_err().to_string();
        assert!(err.contains(&format!("port {reserved} (")) && err.contains("docker sandbox"), "{err}");
    }
    // Their neighbours are ports like any other.
    assert!(run_forwards(&[flag(3127), flag(3129), flag(15000), flag(15002), flag(52), flag(54)]).is_ok());
}

#[test]
fn the_socket_dir_must_hold_the_longest_forward_socket() {
    // "f-65535.sock" is two bytes longer than "guard.sock": a dir where
    // only the guard's fits is refused.
    let fits_guard_only = PathBuf::from(format!("/{}", "d".repeat(MAX_SOCKET_PATH - 1 - "/guard.sock".len())));
    assert_eq!(fits_guard_only.join("guard.sock").as_os_str().len(), MAX_SOCKET_PATH);
    assert!(check_socket_paths(&fits_guard_only).is_err());
    let fits_both = PathBuf::from(format!("/{}", "d".repeat(MAX_SOCKET_PATH - 1 - "/f-65535.sock".len())));
    assert_eq!(fits_both.join("f-65535.sock").as_os_str().len(), MAX_SOCKET_PATH);
    assert!(check_socket_paths(&fits_both).is_ok());
}

/// The host reaches a forward's socket only when it is the socket
/// itself: a symlink to another listening socket (the developer's
/// podman's, say) and a regular file are refused, the real socket (the
/// positive control) connects.
#[test]
fn a_forward_socket_is_connected_only_when_it_is_a_socket_in_the_dir() {
    use std::io::{Read, Write};
    let base = std::env::temp_dir().join(format!("ssai-fwd-conn-{}-{}", std::process::id(), rand::random::<u32>()));
    let (dir, elsewhere) = (base.join("sock"), base.join("elsewhere"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    let serve = |path: &Path, reply: &'static [u8]| {
        let l = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let _ = c.write_all(reply);
            }
        });
    };
    serve(&dir.join(plan::forward_socket(5173)), b"in");
    let host_sock = elsewhere.join("podman.sock");
    serve(&host_sock, b"ho");
    let connect = forward_connector(&dir).unwrap();

    let mut c = connect(5173).unwrap();
    let mut back = [0u8; 2];
    c.read_exact(&mut back).unwrap();
    assert_eq!(&back, b"in");
    // The other socket is live: reached by path it answers.
    assert!(std::os::unix::net::UnixStream::connect(&host_sock).is_ok());

    std::os::unix::fs::symlink(&host_sock, dir.join(plan::forward_socket(8000))).unwrap();
    assert!(connect(8000).is_err(), "a symlink is not followed");
    std::fs::write(dir.join(plan::forward_socket(8001)), b"x").unwrap();
    assert!(connect(8001).is_err(), "a regular file is no socket");
    assert!(connect(8002).is_err(), "nothing there");
    let _ = std::fs::remove_dir_all(&base);
}

fn home_file(path: PathBuf) -> crate::sandbox::HomeFile {
    crate::sandbox::HomeFile { path, named: String::new(), format: None, owned: vec![] }
}

fn spec(home_files: Vec<PathBuf>) -> LaunchSpec {
    LaunchSpec {
        run_keys: None,
        passes: vec![],
        opencode_servers: None,
        claude: Default::default(),
        forward: Vec::new(),
        command: "codex".into(),
        args: vec![],
        project_root: PathBuf::from("/p"),
        cwd: PathBuf::from("/p"),
        proxy_origins: vec![],
        destinations: Default::default(),
        network_label: String::new(),
        local_profile: None,
        rules: None,
        default_image: None,
        env: vec![],
        ca_files: vec![],
        ca_bundle: None,
        home_files: home_files.into_iter().map(home_file).collect(),
        client_files: vec![],
        private_root: false,
        opencode: None,
        tool_clients: Vec::new(),
    }
}

#[test]
fn a_project_without_sandbox_json_takes_the_profile_default_and_its_own_file_wins() {
    use streamscope_client_templates::sandbox_image::DefaultImage;
    let root = std::env::temp_dir().join(format!("ssai-default-image-{}-{}", std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(root.join(".streamscopeai")).unwrap();
    let default = DefaultImage { image: "ghcr.io/team/dev:1".into(), docker: true, memory: Some("8g".into()), cpus: Some(2.0) };
    // No file, no default: refused, naming the file.
    let err = read_config(&root, None).unwrap_err();
    assert!(format!("{err:#}").contains("sandbox.json naming the image"), "{err:#}");
    // No file: the default, whole, and said.
    let c = read_config(&root, Some(&default)).unwrap();
    assert_eq!(c.source, config::ImageSource::Image("ghcr.io/team/dev:1".into()));
    assert!(c.docker);
    assert_eq!((c.limits.memory.as_deref(), c.limits.cpus, c.limits.pids), (Some("8g"), Some(2.0), config::DEFAULT_PIDS));
    assert!(c.notes.iter().any(|n| n.contains("your organisation's default")), "{:?}", c.notes);
    // A default the rules refuse is refused here too.
    let bad = DefaultImage { image: "dir:/etc".into(), ..default.clone() };
    assert!(read_config(&root, Some(&bad)).is_err());
    // A file naming only a network profile names no image: the default
    // applies, said, and the file's network is still read.
    std::fs::write(root.join(config::SANDBOX_FILE), config::example(r#"{"network": "corp-dev"}"#)).unwrap();
    let c = read_config(&root, Some(&default)).unwrap();
    assert_eq!(c.source, config::ImageSource::Image("ghcr.io/team/dev:1".into()));
    assert!(c.notes.iter().any(|n| n.contains("no image in")), "{:?}", c.notes);
    assert_eq!(crate::commands::project_network::sandbox_network(&root).unwrap().as_deref(), Some("corp-dev"));
    let err = read_config(&root, None).unwrap_err();
    assert!(format!("{err:#}").contains("sandbox.json naming the image"), "without a default it is refused: {err:#}");
    // The project's own file wins whole.
    std::fs::write(root.join(config::SANDBOX_FILE), config::example(r#"{"image": "ubuntu:24.04"}"#)).unwrap();
    let c = read_config(&root, Some(&default)).unwrap();
    assert_eq!(c.source, config::ImageSource::Image("ubuntu:24.04".into()));
    assert!(!c.docker && c.limits.memory.is_none() && c.notes.is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_home_file_is_mounted_in_place_and_its_directories_go_to_the_agent() {
    let host = std::env::temp_dir().join(format!("ssai-mounts-{}", std::process::id()));
    std::fs::create_dir_all(host.join(".config/goose")).unwrap();
    std::fs::write(host.join(".config/goose/config.yaml"), "x").unwrap();
    std::fs::write(host.join(".codex.toml"), "x").unwrap();
    let files = vec![
        host.join(".config/goose/config.yaml"),
        host.join(".codex.toml"),
        // Each refused, and named on stderr: outside the home, a `..`, absent.
        PathBuf::from("/etc/passwd"),
        host.join(".config/../.codex.toml"),
        host.join(".config/missing.toml"),
    ];
    let m = file_mounts(&spec(files), "/home/vscode/", Some(&host), &[]).unwrap();
    assert_eq!(
        m.mounts,
        [
            (host.join(".config/goose/config.yaml"), "/home/vscode/.config/goose/config.yaml".to_string()),
            (host.join(".codex.toml"), "/home/vscode/.codex.toml".to_string()),
        ]
    );
    assert_eq!(m.home_dirs, ["/home/vscode/.config", "/home/vscode/.config/goose"]);
    // No host home: nothing under it to mount.
    let none = file_mounts(&spec(vec![host.join(".codex.toml")]), "/home/vscode", None, &[]).unwrap();
    assert!(none.mounts.is_empty() && none.home_dirs.is_empty());
    let _ = std::fs::remove_dir_all(&host);
}

#[test]
fn an_installed_skill_is_where_every_client_of_the_container_reads() {
    let at = skill_mounts(Path::new("/run/copies/skills/pdf"), "pdf", "/home/vscode/");
    assert_eq!(at.map(|(_, to)| to), ["/home/vscode/.agents/skills/pdf", "/etc/claude-code/.claude/skills/pdf"]);
}

/// A client the agent may run as a tool has its home files mounted like
/// the launched client's, and its folder given to the agent (it writes
/// its sessions there); a run without it mounts nothing of it.
#[test]
fn a_tool_clients_home_file_is_mounted_and_its_folder_goes_to_the_agent() {
    let host = std::env::temp_dir().join(format!("ssai-tool-mounts-{}", std::process::id()));
    std::fs::create_dir_all(host.join(".opencodereview")).unwrap();
    let config = host.join(".opencodereview/config.json");
    std::fs::write(&config, "{}").unwrap();
    let without = file_mounts(&spec(vec![]), "/home/vscode", Some(&host), &[]).unwrap();
    assert!(without.mounts.is_empty() && without.home_dirs.is_empty());
    let mut with = spec(vec![]);
    with.tool_clients.push(crate::sandbox::ToolClient {
        client_id: "open-code-review".into(),
        sign_in: false,
        profile: crate::sandbox::profiles::agent_for("open-code-review").unwrap(),
        files: vec![config.clone()],
        home_files: vec![home_file(config.clone())],
    });
    let m = file_mounts(&with, "/home/vscode", Some(&host), &[]).unwrap();
    assert_eq!(m.mounts, [(config.clone(), "/home/vscode/.opencodereview/config.json".to_string())]);
    assert_eq!(m.home_dirs, ["/home/vscode/.opencodereview"]);
    // One a layer carries (OCR's row) is not mounted: the client reads
    // the gateway's part of it in its state volume.
    let carried = [(config, "/run/ssai/layers/ocr/0-config.json".to_string())];
    let m = file_mounts(&with, "/home/vscode", Some(&host), &carried).unwrap();
    assert!(m.mounts.is_empty() && m.home_dirs.is_empty());
    let _ = std::fs::remove_dir_all(&host);
}


#[test]
fn an_owner_is_alive_only_this_boot_with_its_pid_running() {
    let boot = "b0b0";
    let me = std::process::id();
    assert!(owner_alive(&format!("{me}:{boot}"), boot), "this run, this boot");
    assert!(owner_alive(&format!("{me}:{boot}\n"), boot), "as read back from its file");
    assert!(!owner_alive(&format!("{me}:another-boot"), boot), "a live pid from an earlier boot is a reused one");
    // A pid above the kernel's maximum is never running.
    assert!(!owner_alive(&format!("{}:{boot}", i32::MAX), boot));
    for bad in ["", "42", ":b0b0", "x:b0b0", "0:b0b0", "-1:b0b0"] {
        assert!(!owner_alive(bad, boot), "{bad:?}");
    }
    assert!(owner_alive(&format!("{me}:{boot}"), ""), "no boot id to compare: the pid decides");
    assert!(owner().starts_with(&format!("{me}:")));
    // Another machine's record (a shared home): never judged dead here.
    assert!(owner_alive(&format!("{}:another-boot:another-host", i32::MAX), boot));
    assert!(!owner_alive(&format!("{}:{boot}:{}", i32::MAX, host_name()), boot), "this machine's, dead");
}


#[test]
fn a_live_run_on_an_overlapping_project_holds_the_sweep() {
    let root = std::env::temp_dir().join(format!("ssai-records-{}-{}", std::process::id(), rand::random::<u32>()));
    // A live run (pid 1 is always running) on /mono/svc.
    let rec = root.join("1-aa");
    std::fs::create_dir_all(&rec).unwrap();
    std::fs::write(rec.join(PROJECT_FILE), "/mono/svc").unwrap();
    std::fs::write(rec.join(OWNER_FILE), "1:b").unwrap();
    for overlapping in ["/mono/svc", "/mono", "/mono/svc/sub"] {
        assert!(live_run_on(&root, "b", Path::new(overlapping)), "{overlapping}");
    }
    for apart in ["/mono/web", "/mono/svc2", "/other"] {
        assert!(!live_run_on(&root, "b", Path::new(apart)), "{apart}");
    }
    // Positive control: the same record from an earlier boot is not live.
    assert!(!live_run_on(&root, "another-boot", Path::new("/mono/svc")));
    // This run's own record never holds it.
    let mine = root.join(format!("{}-bb", std::process::id()));
    std::fs::create_dir_all(&mine).unwrap();
    std::fs::write(mine.join(PROJECT_FILE), "/mine").unwrap();
    std::fs::write(mine.join(OWNER_FILE), owner()).unwrap();
    assert!(!live_run_on(&root, &boot_id(), Path::new("/mine")));
    // An engine is held only by a live engine run on the same project.
    assert!(!live_engine_on(&root, "b", Path::new("/mono/svc")), "no engine in that run");
    std::fs::write(rec.join(ENGINE_FILE), "").unwrap();
    assert!(live_engine_on(&root, "b", Path::new("/mono/svc")));
    assert!(!live_engine_on(&root, "b", Path::new("/mono")), "a nested project has its own engine cache");
    let _ = std::fs::remove_dir_all(&root);
}


#[test]
fn the_containers_ssai_is_last_on_the_path_once() {
    let path = path_with_ssai("/usr/bin:/bin");
    assert_eq!(path, "/usr/bin:/bin:/run/ssai-bin");
    assert_eq!(path_with_ssai(&path), path);
}

#[test]
fn the_exit_file_is_read_only_as_a_short_regular_file() {
    let dir = std::env::temp_dir().join(format!("ssai-exit-{}-{}", std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("exit");
    std::fs::write(&f, "7\n").unwrap();
    assert_eq!(read_exit(&f), Some(7));
    // A symlink to an endless device, a FIFO with no writer, a long file:
    // none is read as a code, and none blocks.
    std::os::unix::fs::symlink("/dev/zero", dir.join("link")).unwrap();
    assert_eq!(read_exit(&dir.join("link")), None);
    let fifo = std::ffi::CString::new(dir.join("fifo").to_string_lossy().as_bytes()).unwrap();
    // SAFETY: a valid C path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert_eq!(read_exit(&dir.join("fifo")), None);
    std::fs::write(dir.join("long"), "1".repeat(1 << 20)).unwrap();
    assert_eq!(read_exit(&dir.join("long")), None, "read 16 bytes at most");
    let _ = std::fs::remove_dir_all(&dir);
}
