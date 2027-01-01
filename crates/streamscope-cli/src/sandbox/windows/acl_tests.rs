use super::*;

/// The access list of `path` in SDDL, its entries for `sid` only.
fn entries_for(path: &Path, sid: &str) -> Vec<String> {
    let dacl = dacl_of(path);
    let aces = &dacl[dacl.find('(').unwrap_or(dacl.len())..];
    aces.split_inclusive(')').filter(|a| a.contains(sid)).map(str::to_string).collect()
}

/// The access list of `path` in SDDL, from `D:` up to a SACL.
fn dacl_of(path: &Path) -> String {
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &format!("(Get-Acl -LiteralPath '{}').Sddl", path.display())])
        .output()
        .unwrap();
    let sddl = String::from_utf8_lossy(&out.stdout).trim().to_string();
    format!("D:{}", sddl.split("D:").nth(1).unwrap_or("").split("S:").next().unwrap_or(""))
}

/// An item is open to the user by its list, whatever the session of the test
/// may do: one that inherits full control is; one that inherits nothing,
/// names others alone, gives less, gives it to what is below alone or
/// denies anybody is not.
#[test]
fn an_item_is_open_by_its_list() {
    let me = crate::win_acl::current_user_sid().unwrap();
    let dir = std::env::temp_dir().join(format!("ssai-open-to-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("new")).unwrap();
    assert!(open_to(&dir.join("new"), &me).unwrap());
    // Inherited entries (`ID`): a list without one is kept as protected.
    let given = format!("(A;OICIID;FA;;;{me})");
    for (name, open, sddl) in [
        ("gives", true, format!("D:AI{given}(A;OICIID;FA;;;SY)")),
        ("inherits-nothing", false, format!("D:P(A;OICI;FA;;;{me})")),
        ("names-others", false, "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)".into()),
        ("gives-modify", false, format!("D:AI(A;OICIID;0x1301bf;;;{me})(A;OICIID;FA;;;SY)")),
        ("gives-below-alone", false, format!("D:AI(A;OICIIOID;FA;;;{me})(A;OICIID;FA;;;SY)")),
        ("denies-the-user", false, format!("D:AI(D;;0x1;;;{me}){given}")),
        ("denies-everyone", false, format!("D:AI(D;;0x1;;;WD){given}")),
    ] {
        let folder = dir.join(name);
        std::fs::create_dir_all(&folder).unwrap();
        set_file_sddl(&folder, &sddl);
        assert_eq!(open_to(&folder, &me).unwrap(), open, "{name}");
        set_file_sddl(&folder, &format!("D:AI{given}"));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Give `file` exactly the list `sddl`, on the file alone.
fn set_file_sddl(file: &Path, sddl: &str) {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SetFileSecurityW;
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let text = wide(std::ffi::OsStr::new(sddl));
    let name = wide(file.as_os_str());
    // SAFETY: NUL-terminated strings; `sd` is LocalAlloc'd and freed once.
    unsafe {
        assert_ne!(ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()), 0);
        // `SetFileSecurityW` reads no protection from the SDDL: it is
        // stated, protected for `D:P…`, inheriting otherwise.
        const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;
        let info = DACL_SECURITY_INFORMATION
            | if sddl.starts_with("D:P") { PROTECTED_DACL_SECURITY_INFORMATION } else { UNPROTECTED_DACL_SECURITY_INFORMATION };
        assert_ne!(SetFileSecurityW(name.as_ptr(), info, sd), 0);
        LocalFree(sd);
    }
}

/// The list entry each folder above the project gets reaches that
/// folder alone: adding and removing it rewrites nothing below (a child
/// keeps an entry only a rewrite of its list would drop) and gives the
/// folder back its exact list, flags included — on a folder built for
/// auto-inheritance (`AI`) and on a protected one (`P`), as the profile
/// is. An inheritable entry does rewrite what is below.
#[test]
fn an_entry_for_a_folder_alone_rewrites_nothing_below_it() {
    const GUESTS: &str = "S-1-5-32-546";
    let me = crate::win_acl::current_user_sid().unwrap();
    let base = std::env::temp_dir().join(format!("ssai-acl-local-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (auto, private) = (base.join("auto"), base.join("private"));
    for d in [&auto, &private] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("f"), "x").unwrap();
    }
    // A list written by name is marked for auto-inheritance.
    let d = Dacl::read(&auto).unwrap();
    d.store(&auto, d.acl, false, &Progress::silent()).unwrap();
    drop(d);
    let record_dir = std::env::temp_dir().join(format!("ssai-acl-local-record-{}", std::process::id()));
    let record = record_dir.join("grants.json");
    // Protected as a private folder is (`make_private_root` leaves alone one
    // no broad group writes).
    write_private_list(&private, &me, GUESTS, &Progress::silent()).unwrap();
    // An entry flagged inherited that the parent does not hold: any
    // rewrite of the child's list recomputes its inherited entries and
    // drops it.
    let marker = "(A;ID;FR;;;BG)";
    for (dir, flags) in [(&auto, "D:AI("), (&private, "D:PAI(")] {
        let child = dir.join("f");
        set_file_sddl(&child, &format!("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;{me}){marker}"));
        assert!(dacl_of(&child).contains(marker));
        let before = dacl_of(dir);
        assert!(before.starts_with(flags), "{before}");
        let aces = vec![Ace { path: dir.to_path_buf(), trustee: Trustee::Account, kind: Kind::ListFolder }];
        assert_eq!(apply(&record, GUESTS, dir, &aces, &Progress::silent()).unwrap().changed.len(), 1);
        let granted = dacl_of(dir);
        assert!(granted.starts_with(flags), "{granted}");
        assert!(entries_for(dir, "BG").contains(&"(A;;0x100081;;;BG)".to_string()), "{granted}");
        assert!(dacl_of(&child).contains(marker), "the child's list was rewritten by the grant");
        revoke(&record, GUESTS, Some(dir), &Progress::silent()).unwrap();
        assert_eq!(dacl_of(dir), before, "revoke gives the folder back its exact list");
        assert!(dacl_of(&child).contains(marker), "the child's list was rewritten by the revoke");
        // Positive control: an inheritable entry reaches the child.
        let aces = vec![Ace { path: dir.to_path_buf(), trustee: Trustee::Account, kind: Kind::Modify }];
        apply(&record, GUESTS, dir, &aces, &Progress::silent()).unwrap();
        assert!(!dacl_of(&child).contains(marker), "an inheritable entry did not reach the child");
        revoke(&record, GUESTS, Some(dir), &Progress::silent()).unwrap();
        assert!(entries_for(&child, "BG").is_empty(), "revoke took the inherited copy back");
    }
    let _ = std::fs::remove_dir_all(&record_dir);
    let _ = std::fs::remove_dir_all(&base);
}

/// A grant whose by-name write was cut short leaves the inherited copies
/// below a folder whose own entry is gone: revoke, finding nothing to
/// remove there, still rewrites below (the record says the entry was
/// inheritable) and takes them back.
#[test]
fn a_revoke_takes_back_what_a_cut_short_grant_left_below() {
    const GUESTS: &str = "S-1-5-32-546";
    let base = std::env::temp_dir().join(format!("ssai-acl-cut-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(base.join("f"), "x").unwrap();
    let record_dir = std::env::temp_dir().join(format!("ssai-acl-cut-record-{}", std::process::id()));
    let record = record_dir.join("grants.json");
    let aces = vec![Ace { path: base.clone(), trustee: Trustee::Account, kind: Kind::Modify }];
    apply(&record, GUESTS, &base, &aces, &Progress::silent()).unwrap();
    assert_eq!(entries_for(&base.join("f"), "BG").len(), 1, "the child inherits the entry");
    // The folder's own entry gone, on the folder alone: the copy below stays.
    let own = dacl_of(&base).replace("(A;OICI;0x1301bf;;;BG)", "");
    set_file_sddl(&base, &own);
    assert!(entries_for(&base, "BG").is_empty());
    assert_eq!(entries_for(&base.join("f"), "BG").len(), 1);
    revoke(&record, GUESTS, Some(&base), &Progress::silent()).unwrap();
    assert!(entries_for(&base.join("f"), "BG").is_empty(), "{}", dacl_of(&base.join("f")));
    let _ = std::fs::remove_dir_all(&record_dir);
    let _ = std::fs::remove_dir_all(&base);
}

/// A folder Authenticated Users may write (as one made under a drive's
/// root is) is named so; made a private root, it inherits nothing, names
/// no group every account belongs to (reading included), the developer
/// holds full control, and a protected file in it the caller listed
/// inherits again. A takeover cut short reads pending until one finishes.
#[test]
fn a_folder_every_account_may_write_is_made_a_private_root() {
    const AUTHENTICATED_USERS: &str = "S-1-5-11";
    let me = crate::win_acl::current_user_sid().unwrap();
    // In the profile, which no broad group writes (a temporary folder may
    // be one they do: `C:\Windows\Temp`, a runner's work folder).
    let base = crate::state::home_dir().unwrap().join(format!("ssai-acl-private-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let open = base.join("open");
    std::fs::create_dir_all(open.join("sub")).unwrap();
    std::fs::write(open.join("sub/f"), "x").unwrap();
    std::fs::write(open.join("sub/locked"), "x").unwrap();
    assert!(broad_writers(&open).unwrap().is_empty(), "a folder in the profile");
    let record_dir = std::env::temp_dir().join(format!("ssai-acl-private-record-{}", std::process::id()));
    let record = record_dir.join("grants.json");
    // A granted project above it: the sandbox account (here Guests) holds
    // an inherited entry in the folder.
    const GUESTS: &str = "S-1-5-32-546";
    // Its held tree's deny reaches the folder too.
    let above = vec![
        Ace { path: base.clone(), trustee: Trustee::Account, kind: Kind::Modify },
        Ace { path: base.clone(), trustee: Trustee::Account, kind: Kind::DenyTree },
    ];
    apply(&record, GUESTS, &base, &above, &Progress::silent()).unwrap();
    assert_eq!(entries_for(&open, "BG").len(), 2);
    let aces = vec![Ace { path: open.clone(), trustee: Trustee::Account, kind: Kind::Modify }];
    apply(&record, AUTHENTICATED_USERS, &open, &aces, &Progress::silent()).unwrap();
    assert_eq!(broad_writers(&open).unwrap(), vec!["Authenticated Users"]);
    assert_eq!(broad_writers(&open.join("sub/f")).unwrap(), vec!["Authenticated Users"]);
    assert_eq!(root_state(&record, &open).unwrap(), RootState::Open(vec!["Authenticated Users"]));
    // A file the developer locked to themselves: protected, every
    // account named in it, out of any grant's reach.
    set_file_sddl(&open.join("sub/locked"), &format!("D:P(A;;FA;;;{me})(A;;FR;;;AU)"));
    // A file that inherits and gives every account read by its own entry.
    std::fs::write(open.join("sub/shared"), "x").unwrap();
    let granted_read = std::process::Command::new("icacls")
        .arg(open.join("sub/shared"))
        .args(["/grant", "*S-1-5-32-545:(R)"])
        .output()
        .unwrap();
    assert!(granted_read.status.success(), "{granted_read:?}");
    let found = scan(&open, None, &Progress::silent()).unwrap();
    assert_eq!(found.protected, vec![open.join("sub/locked")]);
    assert_eq!(found.broad, vec![open.join("sub/shared")]);
    let items: Vec<PathBuf> = found.protected.iter().chain(&found.broad).cloned().collect();

    // A takeover cut short (the folder left marked) reads pending, and
    // one that finishes clears the mark.
    let mut marked = GrantRecord::load(&record).unwrap();
    marked.private_pending.insert(key(&open));
    marked.save(&record).unwrap();
    assert_eq!(root_state(&record, &open).unwrap(), RootState::Pending);
    let refused = make_private_root(&record, &open, &me, GUESTS, &items, &Progress::silent()).unwrap();
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(root_state(&record, &open).unwrap(), RootState::Private);
    // The account's inherited allow is dropped, never made the folder's
    // own, so the project above's revoke still reaches everything; its
    // inherited deny is kept and keeps holding the account out.
    let left = entries_for(&open, "BG");
    assert!(left.iter().all(|e| e.starts_with("(D;")) && left.len() == 1, "{}", dacl_of(&open));
    revoke(&record, GUESTS, Some(&base), &Progress::silent()).unwrap();
    let list = dacl_of(&open);
    assert!(list.starts_with("D:P"), "{list}");
    assert!(!list.contains(";ID;") && !list.contains("ID;"), "nothing inherited: {list}");
    assert!(list.contains(&format!("(A;OICI;FA;;;{me})")), "{list}");
    // No group every account belongs to, reading or writing, anywhere.
    for p in [open.clone(), open.join("sub"), open.join("sub/f"), open.join("sub/locked"), open.join("sub/shared")] {
        assert!(entries_for(&p, "AU").is_empty(), "{p:?}: {}", dacl_of(&p));
        assert!(entries_for(&p, "BU").is_empty(), "{p:?}: {}", dacl_of(&p));
    }
    // The locked file inherits again: the developer's full control
    // reaches it from the root.
    let locked = dacl_of(&open.join("sub/locked"));
    assert!(!locked.starts_with("D:P"), "{locked}");
    assert!(locked.contains(&format!("(A;ID;FA;;;{me})")), "{locked}");
    let _ = std::fs::remove_dir_all(&record_dir);
    let _ = std::fs::remove_dir_all(&base);
}

/// A folder naming `CREATOR OWNER` (as many drives do) is not private:
/// whoever creates a file there — the agent — would hold full control of
/// it. A takeover drops the entry; the same folder then reads private.
#[test]
fn a_creators_entry_keeps_a_folder_from_being_private() {
    const GUESTS: &str = "S-1-5-32-546";
    let me = crate::win_acl::current_user_sid().unwrap();
    let base = crate::state::home_dir().unwrap().join(format!("ssai-acl-creator-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let record_dir = std::env::temp_dir().join(format!("ssai-acl-creator-record-{}", std::process::id()));
    let record = record_dir.join("grants.json");
    set_file_sddl(&base, &format!("D:P(A;OICI;FA;;;{me})(A;OICIIO;FA;;;CO)"));
    assert_eq!(root_state(&record, &base).unwrap(), RootState::Open(vec!["CREATOR OWNER"]));
    make_private_root(&record, &base, &me, GUESTS, &[], &Progress::silent()).unwrap();
    assert_eq!(root_state(&record, &base).unwrap(), RootState::Private);
    assert!(entries_for(&base, "CO").is_empty(), "{}", dacl_of(&base));
    let _ = std::fs::remove_dir_all(&record_dir);
    let _ = std::fs::remove_dir_all(&base);
}

/// A project folder made private on its own (protected, every account
/// reading but none writing) reads so; one every account writes, one
/// still inheriting, and one whose change is pending do not.
#[test]
fn a_folder_made_private_on_its_own_is_told_apart() {
    let me = crate::win_acl::current_user_sid().unwrap();
    let base = crate::state::home_dir().unwrap().join(format!("ssai-acl-alone-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let record_dir = std::env::temp_dir().join(format!("ssai-acl-alone-record-{}", std::process::id()));
    let record = record_dir.join("grants.json");
    set_file_sddl(&base, &format!("D:P(A;OICI;FA;;;{me})(A;OICI;0x1200a9;;;AU)"));
    assert!(private_alone(&record, &base).unwrap());
    set_file_sddl(&base, &format!("D:P(A;OICI;FA;;;{me})(A;OICI;0x1301bf;;;AU)"));
    assert!(!private_alone(&record, &base).unwrap(), "every account writes it");
    // A folder that inherits (as made: never protected).
    let fresh = base.join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    assert!(!private_alone(&record, &fresh).unwrap(), "it inherits");
    set_file_sddl(&base, &format!("D:P(A;OICI;FA;;;{me})"));
    assert!(private_alone(&record, &base).unwrap());
    let mut marked = GrantRecord::load(&record).unwrap();
    marked.private_pending.insert(key(&base));
    marked.save(&record).unwrap();
    assert!(!private_alone(&record, &base).unwrap(), "pending");
    let _ = std::fs::remove_dir_all(&record_dir);
    let _ = std::fs::remove_dir_all(&base);
}

/// `status` names each project by its own recorded path with the rest
/// apart, and keeps an entry a partial revoke left without its project's
/// own path (still granted), which `granted_projects` leaves out.
#[test]
fn the_listing_names_each_project_and_keeps_what_a_revoke_left() {
    let record_dir = std::env::temp_dir().join(format!("ssai-acl-listing-record-{}", std::process::id()));
    let record = record_dir.join("grants.json");
    let entry = |path: &str| GrantedPath { path: path.into(), owner_rights: false, inheritable: false, needs: None };
    let mut held = GrantRecord::default();
    held.projects.insert(r"c:\users\me\app".into(), vec![entry(r"C:\Users\me"), entry(r"C:\Users\Me\App"), entry(r"C:\Tools\ssai")]);
    held.projects.insert(r"c:\users\me\gone".into(), vec![entry(r"C:\Tools\aider")]);
    held.save(&record).unwrap();
    let listed = granted(&record).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].root.as_deref(), Some(Path::new(r"C:\Users\Me\App")));
    assert_eq!(listed[0].others, [PathBuf::from(r"C:\Tools\ssai"), PathBuf::from(r"C:\Users\me")], "sorted");
    assert_eq!(listed[1].root, None);
    assert_eq!(listed[1].key, r"c:\users\me\gone");
    assert_eq!(listed[1].others, [PathBuf::from(r"C:\Tools\aider")]);
    assert_eq!(granted_projects(&record).unwrap(), [PathBuf::from(r"C:\Users\Me\App")]);
    // No record: nothing granted, not an error.
    let _ = std::fs::remove_dir_all(&record_dir);
    assert!(granted(&record).unwrap().is_empty());
}

/// What a scan of a granted project finds out of the grant's reach, and
/// the repair: a protected folder (and the file in it), a protected file,
/// a file moved in after the grant (its old folder's list) — each listed,
/// and each reached by the account after `unprotect` + `rewrite`; the
/// manifest's key file and `.streamscopeai` left alone; a project whose
/// manifest does not read listed as skipped, nothing below it listed. The
/// positive control: a file made after the grant is not listed.
#[test]
fn a_scan_finds_what_the_grant_misses_and_the_repair_reaches_it() {
    const GUESTS: &str = "S-1-5-32-546";
    let me = crate::win_acl::current_user_sid().unwrap();
    let base = crate::state::home_dir().unwrap().join(format!("ssai-acl-scan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("proj");
    let elsewhere = base.join("elsewhere");
    for d in [root.join("walled"), root.join(".streamscopeai"), root.join(".claude"), root.join("bad/.streamscopeai"), elsewhere.clone()] {
        std::fs::create_dir_all(d).unwrap();
    }
    let key_file = dunce::canonicalize(&root).unwrap().join(".claude").join("settings.json");
    std::fs::write(&key_file, "{}").unwrap();
    let mut manifest = crate::state::Manifest::default();
    let mut ws = crate::state::WorkspaceManifest::default();
    ws.clients.push(crate::state::ManagedClient {
        client_id: "claude-code".into(),
        workspace_id: None,
        gateway_origin: None,
        template_index: 0,
        mode: "gateway".into(),
        provider_id: None,
        key_id: None,
        mcp_server_ids: Vec::new(),
        mcp_local_servers: Vec::new(),
        mcp_local_commands: Default::default(),
        mcp_off_server_ids: Vec::new(),
        files: vec![crate::state::ManagedFile {
            path: key_file.to_string_lossy().into_owned(),
            format: "json".into(),
            owned: Vec::new(),
            file_hash: "x".into(),
        }],
        last_provisioned: chrono::Utc::now(),
        launch_command: None,
        sign_in: false,
        usable_as_tool: false,
        run_mcp: Default::default(),
    });
    manifest.hosts.insert("https://gw#t".into(), ws);
    std::fs::write(root.join(".streamscopeai/manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
    std::fs::write(root.join("bad/.streamscopeai/manifest.json"), "{ not json").unwrap();
    std::fs::write(root.join("bad/hidden"), "x").unwrap();
    std::fs::write(root.join("walled/in"), "x").unwrap();
    std::fs::write(root.join("locked"), "x").unwrap();
    std::fs::write(root.join("everyone"), "x").unwrap();
    let record_dir = std::env::temp_dir().join(format!("ssai-acl-scan-record-{}", std::process::id()));
    let record = record_dir.join("grants.json");
    let aces = vec![Ace { path: root.clone(), trustee: Trustee::Account, kind: Kind::Modify }];
    apply(&record, GUESTS, &root, &aces, &Progress::silent()).unwrap();
    // After the grant: a protected folder and file, the key file locked
    // as provisioning writes it, a file moved in, a file made.
    set_file_sddl(&root.join("walled"), &format!("D:P(A;OICI;FA;;;{me})"));
    set_file_sddl(&root.join("locked"), &format!("D:P(A;;FA;;;{me})"));
    // Every account's full control alone: dropping it must not leave a
    // list the developer may not change.
    set_file_sddl(&root.join("everyone"), "D:P(A;;FA;;;WD)");
    set_file_sddl(&key_file, &format!("D:P(A;;FA;;;{me})"));
    std::fs::write(elsewhere.join("moved"), "x").unwrap();
    std::fs::rename(elsewhere.join("moved"), root.join("moved")).unwrap();
    std::fs::write(root.join("made"), "x").unwrap();
    let found = scan(&root, Some(GUESTS), &Progress::silent()).unwrap();
    let mut protected = found.protected.clone();
    protected.sort();
    assert_eq!(protected, vec![root.join("everyone"), root.join("locked"), root.join("walled")]);
    assert_eq!(found.stale, vec![root.join("moved")], "the file in the walled folder is the protected one's");
    assert!(found.kept.contains(&root.join(".streamscopeai")), "{:?}", found.kept);
    assert!(found.kept.iter().any(|k| k.ends_with(".claude/settings.json") || k.ends_with(".claude\\settings.json")), "{:?}", found.kept);
    assert_eq!(found.skipped.len(), 1, "{:?}", found.skipped);
    assert!(found.skipped[0].0.ends_with("bad"));
    assert!(!found.stale.iter().chain(&found.protected).any(|p| p.starts_with(root.join("bad"))));

    let refused = unprotect(&found.protected, &me, &Progress::silent()).unwrap();
    assert!(refused.is_empty(), "{refused:?}");
    for tree in granted_trees(&record, &root).unwrap() {
        rewrite(&tree, &Progress::silent()).unwrap();
    }
    for p in [root.join("walled"), root.join("walled/in"), root.join("locked"), root.join("everyone"), root.join("moved"), root.join("made")] {
        assert_eq!(entries_for(&p, "BG").len(), 1, "{p:?}: {}", dacl_of(&p));
    }
    let everyone = dacl_of(&root.join("everyone"));
    assert!(entries_for(&root.join("everyone"), "WD").is_empty(), "{everyone}");
    assert!(everyone.contains(&format!("(A;;FA;;;{me})")), "{everyone}");
    let again = scan(&root, Some(GUESTS), &Progress::silent()).unwrap();
    assert!(again.protected.is_empty() && again.stale.is_empty(), "{again:?}");
    // The key file kept its own list, untouched.
    assert!(dacl_of(&key_file).starts_with("D:P"), "{}", dacl_of(&key_file));
    assert!(entries_for(&key_file, "BG").is_empty());
    revoke(&record, GUESTS, Some(&root), &Progress::silent()).unwrap();
    let _ = std::fs::remove_dir_all(&record_dir);
    let _ = std::fs::remove_dir_all(&base);
}

/// A by-name write counts every item it walks and leaves a protected
/// item's list as it is (a refusal cannot be staged for a test runner
/// holding restore privileges: `note` is tested on its own).
#[test]
fn a_by_name_write_counts_what_it_walks_and_keeps_what_is_protected() {
    let me = crate::win_acl::current_user_sid().unwrap();
    let base = crate::state::home_dir().unwrap().join(format!("ssai-acl-walk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("sub")).unwrap();
    for f in ["a", "b", "sub/c", "kept"] {
        std::fs::write(base.join(f), "x").unwrap();
    }
    set_file_sddl(&base.join("kept"), &format!("D:P(A;;FA;;;{me})"));
    let kept = dacl_of(&base.join("kept"));
    // A junction (as pnpm makes in node_modules) to a folder elsewhere:
    // never walked into, and no refusal.
    let target = crate::state::home_dir().unwrap().join(format!("ssai-acl-walk-target-{}", std::process::id()));
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("t"), "x").unwrap();
    let target_list = dacl_of(&target.join("t"));
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(base.join("link"))
        .arg(&target)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let progress = Progress::silent();
    // Positive control: every item walked (the folder, a, b, sub, sub/c),
    // none refused; the protected one is left as it was.
    assert!(rewrite(&base, &progress).unwrap() >= 5);
    assert_eq!(dacl_of(&base.join("kept")), kept);
    assert_eq!(dacl_of(&target.join("t")), target_list, "the walk went through the junction");
    let _ = std::fs::remove_dir(base.join("link"));
    let _ = std::fs::remove_dir_all(&target);
    let _ = std::fs::remove_dir_all(&base);
}

/// An item a walk named and no call set — Windows passes a refused item
/// by with no error — is kept; one set on its last call is not, a folder
/// set after its contents included; what is kept is what is unset, never
/// the whole walk.
#[test]
fn an_item_named_and_never_set_is_kept() {
    let mut unset = std::collections::HashSet::new();
    // The calls a walk of `d` (holding `a`, and `b` refused) makes.
    for (item, set) in [("d", false), ("a", false), ("a", true), ("b", false), ("b", false), ("d", true)] {
        note(&mut unset, item.to_string(), set);
    }
    assert_eq!(unset, std::collections::HashSet::from(["b".to_string()]));
    // Mid-walk only the folder being walked is held.
    let mut mid = std::collections::HashSet::new();
    for (item, set) in [("d", false), ("a", false), ("a", true)] {
        note(&mut mid, item.to_string(), set);
    }
    assert_eq!(mid, std::collections::HashSet::from(["d".to_string()]));
}

/// Grants for the built-in Guests group (present on every Windows, never
/// the test runner): the exact entries land, a deny carries no
/// SYNCHRONIZE, a second apply changes nothing, and revoke removes them.
#[test]
fn grants_land_exactly_once_and_revoke_removes_them() {
    const GUESTS: &str = "S-1-5-32-546";
    let base = std::env::temp_dir().join(format!("ssai-acl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("hooks")).unwrap();
    std::fs::write(base.join("config"), "x").unwrap();
    let aces = vec![
        Ace { path: base.clone(), trustee: Trustee::Account, kind: Kind::Modify },
        Ace { path: base.clone(), trustee: Trustee::Account, kind: Kind::DenyNode },
        Ace { path: base.join("hooks"), trustee: Trustee::Account, kind: Kind::DenyTree },
        Ace { path: base.join("config"), trustee: Trustee::Account, kind: Kind::DenyFile },
    ];
    // In a folder of its own: writing the record makes its folder owner-only.
    let record_dir = std::env::temp_dir().join(format!("ssai-acl-record-{}", std::process::id()));
    let record = record_dir.join("grants.json");
    let applied = apply(&record, GUESTS, &base, &aces, &Progress::silent()).unwrap();
    assert_eq!(applied.changed.len(), 3);
    // Guests is spelled `BG` in SDDL; SD = DELETE.
    let root = entries_for(&base, "BG");
    assert!(root.contains(&"(D;;SD;;;BG)".to_string()), "{root:?}");
    assert!(root.contains(&"(A;OICI;0x1301bf;;;BG)".to_string()), "{root:?}");
    // Deny 0x10156 (SDDL spells file rights with the directory-service
    // letters: DC write data, LC append, RP write EA, DT delete child,
    // CR write attributes, SD delete) — never SYNCHRONIZE.
    let hooks = entries_for(&base.join("hooks"), "BG");
    assert!(hooks.contains(&"(D;OICI;DCLCRPDTCRSD;;;BG)".to_string()), "{hooks:?}");
    let config = entries_for(&base.join("config"), "BG");
    assert!(config.contains(&"(D;;DCLCRPCRSD;;;BG)".to_string()), "{config:?}");
    // The deny leaves reading the file open.
    assert_eq!(std::fs::read_to_string(base.join("config")).unwrap(), "x");

    assert!(apply(&record, GUESTS, &base, &aces, &Progress::silent()).unwrap().changed.is_empty(), "a second apply rewrites nothing");

    let revoked = revoke(&record, GUESTS, Some(&base), &Progress::silent()).unwrap();
    assert_eq!(revoked.len(), 3);
    for p in [base.clone(), base.join("hooks"), base.join("config")] {
        assert_eq!(entries_for(&p, "BG"), Vec::<String>::new(), "{p:?}");
    }
    assert!(GrantRecord::load(&record).unwrap().projects.is_empty());
    let _ = std::fs::remove_dir_all(&record_dir);
    let _ = std::fs::remove_dir_all(&base);
}

/// Two projects share a folder (a client's config folder): revoking one
/// takes back its own project but keeps the shared folder's entry, which
/// the other still needs; revoking every project takes that back too.
#[test]
fn a_folder_another_project_shares_keeps_its_entry_until_that_one_is_revoked() {
    const GUESTS: &str = "S-1-5-32-546";
    let base = std::env::temp_dir().join(format!("ssai-acl-shared-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (a, b, shared) = (base.join("a"), base.join("b"), base.join("shared"));
    for d in [&a, &b, &shared] {
        std::fs::create_dir_all(d).unwrap();
    }
    let record_dir = std::env::temp_dir().join(format!("ssai-acl-shared-record-{}", std::process::id()));
    let record = record_dir.join("grants.json");
    let grant = |root: &Path| {
        let aces = vec![
            Ace { path: root.to_path_buf(), trustee: Trustee::Account, kind: Kind::Modify },
            Ace { path: shared.clone(), trustee: Trustee::Account, kind: Kind::Modify },
        ];
        apply(&record, GUESTS, root, &aces, &Progress::silent()).unwrap();
    };
    grant(&a);
    grant(&b);

    assert_eq!(revoke(&record, GUESTS, Some(&a), &Progress::silent()).unwrap(), vec![a.clone()]);
    assert!(entries_for(&a, "BG").is_empty());
    assert_eq!(entries_for(&shared, "BG").len(), 1, "b still needs it");
    assert_eq!(entries_for(&b, "BG").len(), 1);

    revoke(&record, GUESTS, None, &Progress::silent()).unwrap();
    for p in [&b, &shared] {
        assert!(entries_for(p, "BG").is_empty(), "{p:?}");
    }
    assert!(GrantRecord::load(&record).unwrap().projects.is_empty());
    let _ = std::fs::remove_dir_all(&record_dir);
    let _ = std::fs::remove_dir_all(&base);
}

/// A scratch folder holding `names`, a record beside it, both removed on
/// drop.
struct Shared {
    base: PathBuf,
    record: PathBuf,
}

/// The account of these tests: the built-in Guests group.
const GUESTS: &str = "S-1-5-32-546";

impl Shared {
    fn new(name: &str, names: &[&str]) -> Self {
        let base = std::env::temp_dir().join(format!("ssai-acl-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for n in names {
            std::fs::create_dir_all(base.join(n)).unwrap();
        }
        let record = std::env::temp_dir().join(format!("ssai-acl-{name}-record-{}", std::process::id())).join("grants.json");
        Self { base, record }
    }

    fn grant(&self, root: &str, entries: &[(&str, Trustee, Kind)]) {
        let aces: Vec<Ace> =
            entries.iter().map(|(p, trustee, kind)| Ace { path: self.base.join(p), trustee: *trustee, kind: *kind }).collect();
        apply(&self.record, GUESTS, &self.base.join(root), &aces, &Progress::silent()).unwrap();
    }

    fn revoke(&self, root: &str) -> Vec<PathBuf> {
        revoke(&self.record, GUESTS, Some(&self.base.join(root)), &Progress::silent()).unwrap()
    }

    /// The Guests and `OWNER RIGHTS` entries of `name`, in the list's order.
    fn held(&self, name: &str) -> Vec<String> {
        let dacl = dacl_of(&self.base.join(name));
        dacl.split_inclusive(')').filter_map(|a| a.find('(').map(|at| a[at..].to_string())).filter(|a| a.ends_with(";BG)") || a.ends_with(";OW)")).collect()
    }

    /// The record as an `ssai` that kept no needs wrote it.
    fn forget_needs(&self) {
        let mut doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&self.record).unwrap()).unwrap();
        for paths in doc["projects"].as_object_mut().unwrap().values_mut() {
            for p in paths.as_array_mut().unwrap() {
                p.as_object_mut().unwrap().remove("needs");
            }
        }
        std::fs::write(&self.record, serde_json::to_vec(&doc).unwrap()).unwrap();
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.record.parent().unwrap());
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

const OPENED: &str = "(A;;0x100080;;;BG)";
const LISTED: &str = "(A;;0x100081;;;BG)";
const MODIFIED: &str = "(A;OICI;0x1301bf;;;BG)";

/// A tool folder one project reads and another only opens, on the way
/// down: the first revoked, the folder opens and nothing below it is
/// read; another account's entries and the developer's stay as they were.
#[test]
fn a_shared_folder_is_left_with_what_the_other_project_needs() {
    let s = Shared::new("needs", &["a", "b", "tool/bin"]);
    let set = std::process::Command::new("icacls").arg(s.base.join("tool")).args(["/grant", "*S-1-5-32-551:(OI)(CI)R"]).output().unwrap();
    assert!(set.status.success(), "{set:?}");
    std::fs::write(s.base.join("tool/bin/f"), "x").unwrap();
    let before = dacl_of(&s.base.join("tool"));
    s.grant("a", &[("a", Trustee::Account, Kind::Modify), ("tool", Trustee::Account, Kind::ReadExecute)]);
    s.grant("b", &[("b", Trustee::Account, Kind::Modify), ("tool", Trustee::Account, Kind::OpenFolder)]);
    assert_eq!(s.held("tool/bin/f").len(), 1, "read by the first project");
    assert_eq!(s.revoke("a"), [s.base.join("a"), s.base.join("tool")]);
    assert_eq!(s.held("tool"), [OPENED]);
    assert!(s.held("tool/bin").is_empty() && s.held("tool/bin/f").is_empty(), "{}", dacl_of(&s.base.join("tool/bin/f")));
    assert_eq!(dacl_of(&s.base.join("tool")).replace(OPENED, ""), before);
    s.revoke("b");
    assert_eq!(dacl_of(&s.base.join("tool")), before);
}

/// The profile, listed for one project and opened for another: the first
/// revoked, it is opened only, and nothing below it is rewritten.
#[test]
fn a_listing_is_reduced_to_an_opening_on_the_folder_alone() {
    let me = crate::win_acl::current_user_sid().unwrap();
    let s = Shared::new("list", &["home/a", "home/b"]);
    let beside = s.base.join("home/f");
    std::fs::write(&beside, "x").unwrap();
    s.grant("home/a", &[("home", Trustee::Account, Kind::ListFolder)]);
    s.grant("home/b", &[("home", Trustee::Account, Kind::OpenFolder)]);
    assert_eq!(s.held("home"), [LISTED]);
    let marker = "(A;ID;FR;;;BO)";
    set_file_sddl(&beside, &format!("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;{me}){marker}"));
    s.revoke("home/a");
    assert_eq!(s.held("home"), [OPENED]);
    assert!(dacl_of(&beside).contains(marker), "the revoke rewrote what is below");
}

/// A project folder another one inside it lists: revoked, it keeps the
/// listing alone, never a right to its files, whatever the other's
/// record says of it.
#[test]
fn a_revoked_project_keeps_the_listing_a_project_inside_it_needs() {
    let s = Shared::new("inner", &["outer/in", "beside"]);
    let own = |p: &'static str| [(p, Trustee::Account, Kind::Modify), (p, Trustee::OwnerRights, Kind::Modify), (p, Trustee::Account, Kind::DenyNode)];
    s.grant("outer", &own("outer"));
    s.grant("outer/in", &[&own("outer/in")[..], &[("outer", Trustee::Account, Kind::ListFolder)]].concat());
    // One whose client keeps its files in that very folder.
    s.grant("beside", &[("outer", Trustee::Account, Kind::Modify)]);
    assert_eq!(s.held("outer").len(), 4, "{:?}", s.held("outer"));
    s.revoke("outer");
    assert_eq!(s.held("outer"), [LISTED]);
    // The inner project's own grant is untouched.
    assert_eq!(s.held("outer/in").iter().filter(|a| !a.contains("ID;")).count(), 3, "{:?}", s.held("outer/in"));
    // Nor does a later revoke give it back to the one that records it.
    s.revoke("outer/in");
    assert!(s.held("outer").is_empty(), "{:?}", s.held("outer"));
}

/// Denies and `OWNER RIGHTS` follow the same rule: the other project's
/// stay, this one's go.
#[test]
fn a_shared_folders_denies_and_owner_rights_are_the_other_projects() {
    let s = Shared::new("denies", &["a", "b", "git"]);
    let git = |kinds: &[(Trustee, Kind)]| kinds.iter().map(|(t, k)| ("git", *t, *k)).collect::<Vec<_>>();
    s.grant("a", &git(&[(Trustee::Account, Kind::Modify), (Trustee::OwnerRights, Kind::Modify), (Trustee::Account, Kind::DenyTree)]));
    s.grant("b", &git(&[(Trustee::Account, Kind::Modify), (Trustee::Account, Kind::DenyNode)]));
    s.revoke("a");
    assert_eq!(s.held("git"), ["(D;;SD;;;BG)", MODIFIED]);
    s.grant("a", &git(&[(Trustee::Account, Kind::Modify), (Trustee::OwnerRights, Kind::Modify)]));
    s.revoke("b");
    let mut left = s.held("git");
    left.sort();
    assert_eq!(left, [MODIFIED, "(A;OICI;0x1301bf;;;OW)"]);
}

/// A record that does not say what another project needs keeps that
/// folder's entries whole, until that project runs again.
#[test]
fn a_record_without_needs_keeps_a_shared_folder_whole_until_the_next_run() {
    let s = Shared::new("older", &["a", "b", "tool"]);
    let (reads, opens) = ([("tool", Trustee::Account, Kind::ReadExecute)], [("tool", Trustee::Account, Kind::OpenFolder)]);
    s.grant("a", &reads);
    s.grant("b", &opens);
    s.forget_needs();
    let whole = s.held("tool");
    assert_eq!(s.revoke("a"), Vec::<PathBuf>::new());
    assert_eq!(s.held("tool"), whole);
    s.grant("a", &reads);
    s.grant("b", &opens);
    s.revoke("a");
    assert_eq!(s.held("tool"), [OPENED]);
}
