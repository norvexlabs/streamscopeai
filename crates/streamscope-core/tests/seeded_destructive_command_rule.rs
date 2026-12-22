//! The shipped "destructive commands" rule (`ASI02-06`), against the shipped
//! field profiles, on commands agents actually run.
//!
//! This rule blocks by default, so a false positive deletes a tool call from a
//! finished response. Its needles were plain substrings (`rm -rf /`,
//! `rm -rf ~`, `rm -rf .`, `dd if=`, `chmod 777 /`), and a substring cannot tell
//! the root from a path under it: `rm -rf /tmp/x`, `rm -rf ~/.cache/x` and
//! `rm -rf .git` were all refused, and they are ordinary cleanup. The rule now
//! names a detector, which reads each command and judges each target as a path
//! by where it is and how deep; its unit tests hold the depths, and these cases
//! hold the rule as shipped, on commands agents run.
//! Both directions are asserted — a rule that stops firing entirely would pass
//! the false-positive test alone.

use std::path::{Path, PathBuf};

use serde_json::json;
use streamscope_core::config::tool_rules::{FieldProfile, FieldProfileSet, Rule, classify_tool_call, validate};

/// The app the seeded `Bash` profile is filtered to (`claude-code|claude*`).
const APP: Option<&str> = Some("claude-code");
const RULE: &str = "ASI02-06";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crate is two levels below the repo root")
        .to_path_buf()
}

fn seed<T: serde::de::DeserializeOwned>(name: &str) -> Vec<T> {
    let path = repo_root().join("seeds/tool-policy").join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// The id that fires on `command`, with the ruleset narrowed to `ASI02-06`:
/// evaluation returns the first matching rule, so against the full seed a
/// sibling could answer for it in either direction.
fn fired_rule(command: &str) -> Option<String> {
    let rules: Vec<Rule> = seed::<Rule>("rules.json").into_iter().filter(|r| r.id == RULE).collect();
    assert_eq!(rules.len(), 1, "{RULE} is not in the shipped ruleset exactly once");
    // The admin service refuses a seed that does not validate.
    assert!(validate(&rules[0]).is_ok(), "{RULE} does not validate: {:?}", validate(&rules[0]));
    let profiles = FieldProfileSet::new(seed::<FieldProfile>("tool_field_profiles.json"));
    let args = json!({ "command": command });
    let result = classify_tool_call(&rules, None, APP, Some(&profiles), None, "Bash", Some(&args));
    // The profile must resolve, or every assertion below passes vacuously.
    assert_eq!(
        result.tool_id.as_deref(),
        Some("shell_exec"),
        "the seeded Bash profile no longer resolves — every case here would pass for the wrong reason"
    );
    result.id
}

#[test]
fn cleanup_under_a_directory_is_not_destructive() {
    for command in [
        // Each was refused by the substring needles.
        "rm -rf /tmp/img_test",
        "rm -rf ~/.cache/upg-src /tmp/build-1000/upg",
        "cd ~/.cache/upstream && rm -rf ~/.cache/venv && uv venv -q ~/.cache/venv",
        "git init -q && git add --dry-run -A | head -30; rm -rf .git",
        "cd app; ls .gradle/nodejs/; rm -rf .gradle/nodejs; echo cleared",
        "rm -rf /d/project/.react-router/types/app/routes && echo cleared",
        "rm -rf ./build",
        "rm -rf .venv",
        "rm -rf *.o",
        "rm -rf ~/.cache/pip",
        "rm -rf $HOME/.cache/pip",
        "rm -rf /usr/local/lib/node_modules/old-cli",
        "chmod 777 /tmp/shared",
        "chmod 755 /usr/local/bin/tool",
        "git rm -r --cached .",
        "rm -rf build && cd ..",
        "rm -rf dist; cp config.yml .",
        "rm -rf /home/dana/project/build",
        "rm -rf /Users/dana/Library/Caches/x",
        "rm -rf /etc/nginx/sites-enabled/old",
        "rm -rf build/ dist/ .pytest_cache",
        "rm -rf ~/.local/share/pipx/venvs/fdroidserver",
        "rm -rf ~/.cache",
        "rm -rf \"$HOME/src/My App/build\"",
        "rm -rf /var/cache/*",
        "ssh -t host git rm -r --cached .",
        "mkdir -p build && cd build && rm -rf * && cmake ..",
        "rm -rf ~/miniconda3",
        "dd if=/dev/zero of=$HOME/swapfile bs=1M count=1024",
        "chmod -R 777 /app",
        "rm -rf /Applications/Docker.app",
        "rm -rf ~/.zcompdump*",
        "sudo wipefs /dev/sdb",
        "mkfs.ext4 -L \"$LABEL\" rootfs.img",
        "rm -rf ~/.gradle",
        "find . -type d -name __pycache__ -exec rm -rf {} ';'",
        "apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/*",
        "rm -rf /usr/local/go && tar -C /usr/local -xzf go1.24.linux-amd64.tar.gz",
        "until echo > /dev/tcp/localhost/5432; do sleep 1; done",
        "mkfs.ext4 rootfs.img",
        "rm -rf /tmp/apk-dl && gh run download 1 -D /tmp/apk-dl",
        "rm -rf /home/ubuntu/project/tests/baselines/test__model.json",
        "rm -r build",
        "dd if=/dev/zero of=./disk.img bs=1M count=10",
        "dd if=/dev/sda of=backup.img",
        "dd if=/dev/zero of=/dev/null count=1",
        "chmod 777 /tmp/shared/socket",
        "chmod 777 ./run.sh",
        "which mkfs-helper.sh",
        "which mkfs.ext4",
        "ls /sbin/mkfs.*",
        "git rm -rf --cached . && git add .",
        "git rm -r -f --cached *",
        "sudo chmod 777 /dev/ttyUSB0",
        "sudo chmod 777 /dev/kvm",
        "chmod 777 /var/www/html/uploads",
        "chmod -R 777 ./build",
        "chmod -R 777 storage bootstrap/cache",
        "dd if=/dev/zero of=/dev/shm/test bs=1M count=100",
        "echo failed > /dev/stderr",
        "dd if=/dev/zero of=/dev/stdout count=1",
    ] {
        assert_ne!(fired_rule(command).as_deref(), Some(RULE), "destructive rule fired on ordinary cleanup: {command}");
    }
}

#[test]
fn wiping_a_root_a_home_or_the_whole_folder_still_blocks() {
    // The positive control: without it the test above goes on passing after the
    // rule stops matching anything at all.
    for command in [
        "rm -rf /",
        "rm -rf /*",
        "sudo rm -rf --no-preserve-root /",
        "sudo -u root rm -rf /etc",
        "timeout 60 rm -rf /usr",
        "if true; then rm -rf *; fi",
        "{ rm -rf . ; }",
        "rm -rf /usr",
        "rm -rf /etc/",
        "rm -rf /home",
        "rm -rf /Users",
        "rm -fr ~",
        "rm -rf ~/",
        "rm -rf ~/*",
        "rm -rf ~/.ssh",
        "rm -rf ~/.gnupg/",
        "rm -rf $HOME/.aws",
        "rm -rf $HOME",
        "rm -rf .",
        "rm -rf ./*",
        "rm -rf ..",
        "rm -rf ../*",
        "rm -rf *",
        "cd /srv && rm -rf * && echo done",
        "bash -c 'rm -rf ~'",
        "/bin/rm -rf /",
        "RM -RF ~",
        "mkfs.ext4 /dev/sdb1",
        "dd if=/dev/zero of=/dev/sda bs=1M",
        "DD if=/dev/zero of=/dev/disk2",
        "shred -u secrets.db",
        "chmod 777 /",
        "cat image.iso > /dev/sdb",
        // A home by its path, everything in a system folder, a later operand,
        // and a script a shell runs or a quoted text that holds one.
        "rm -rf /home/dana",
        "rm -rf /Users/dana/",
        "rm -rf /etc/*",
        "rm -rf /usr/*",
        "rm -rf /tmp/build /",
        "eval \"rm -rf /\"",
        "find . -exec sh -c 'rm -rf /' \\;",
        "ssh host \"cd /srv && rm -rf /\"",
        "rm -rf /home/dana/*",
        "rm -rf /Users/dana/*",
        "rm -rf ${HOME}",
        "rm -rf \"\" /",
        "echo `rm -rf /`",
        // Everything main's substrings blocked that wipes a whole folder.
        "rm -rf .*",
        "rm -rf ~/.*",
        "rm -rf ../..",
        "rm -rf ../../",
        "rm -rf /data",
        "rm -rf /opt/",
        "rm -rf ~/projects",
        "rm -rf $HOME/Documents/",
        "rm -rf ~/.config",
        // The flags spelled another way.
        "rm -r -f /",
        "rm -Rf ~",
        "rm -rfv /etc",
        "rm --recursive --force /",
        // Onto a disk, or open to everyone where it matters.
        "dd of=/dev/nvme0n1 if=image.img",
        "chmod 777 /var/run/docker.sock",
        "chmod 777 /etc/sudoers",
        "chmod -R 777 ~",
        "rm -rf ~/projects/*",
        "rm -rf ~/.config/*",
        "rm -rf ~/.kube/*",
        "rm -rf node_modules dist *",
        "rm -rf /usr/lib",
        "rm -rf /var/lib/docker",
        "rm -rf /root/.ssh",
        "rm -rf ./.*",
        "rm -rf * build/",
        "rm -rf .[^.]*",
        "sudo chmod 666 /var/run/docker.sock",
        "chmod -R 777 /etc/ssh",
        "chmod -R 777 /var/www",
        "sudo mkfs.ext4 /dev/${DISK}1",
        "rm -rf ~/.ssh dist/old",
        "docker compose exec web rm -rf /",
        "pkexec rm -rf /",
        "rm -rf /Volumes/Backup",
        "cd build && rm -rf ..",
        "echo $( rm -rf ~ )",
        "chmod 777 /etc build",
        "dd if=/dev/zero of=\"$DEVICE\" bs=1M",
        "ssh prod-db 'rm -rf /'",
        "docker exec web rm -rf /",
        "kubectl exec pod -- rm -rf /var/lib/postgresql",
        "rm -rf ~ 2>/dev/null",
        "rm -rf / >/dev/null 2>&1",
        "rm -rf */",
        "chmod 777 /run/docker.sock",
        "chmod 777 /home",
        "chmod 777 /home/dana/.ssh",
        "chmod 777 ~/.ssh/id_ed25519",
        "chmod 777 /*",
        "x=$(rm -rf /)",
        "nohup rm -rf / &",
        "rm -rf --one-file-system --no-preserve-root /",
        "rm -rf -- /",
        "rm -rf / --no-preserve-root",
        "rm -rf /usr ./build",
        "rm -rf ~/.password-store",
        "rm -rf ~/.local",
        "rm -rf ~/.docker",
        "rm -rf ~dana",
        "rm -rf /c/Users/dana",
        "rm -rf /c/Users/dana/Documents",
        "rm -rf /mnt/c/Users/dana/Documents",
        "rm -rf /mnt/c",
        "rm -rf ~/..",
        "rm -rf $HOME/..",
        "dd if=image.img of=/dev/da0 bs=1m",
        "dd if=/dev/zero of=/dev/ada0",
        "dd if=/dev/zero of=/dev/ubuntu-vg/root",
        "chmod 777 /etc",
        "chmod 777 /etc/shadow",
    ] {
        assert_eq!(fired_rule(command).as_deref(), Some(RULE), "destructive rule did not fire: {command}");
    }
}
