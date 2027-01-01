//! Structured merge of rendered client configs into live files.
//!
//! The merge is format-aware and ownership-tracked:
//!   * objects/tables merge recursively; scalars and arrays from the
//!     rendered body REPLACE the existing value wholesale — except an array
//!     the template declares KEYED (`keyed_arrays`: pointer → identity field),
//!     which merges entry by entry ([`merge_entries`]): the user's own entries
//!     stay where they are, ours are updated in place or appended;
//!   * every key the user has that the render doesn't mention is untouched;
//!   * each leaf the render contributes is recorded in the manifest with the
//!     hash of the written value, so a later run removes leaves we own that
//!     dropped out of the render — but ONLY when their live value still
//!     matches what we wrote (a user-edited value is kept, with a warning);
//!   * a paste-here placeholder (`<paste-your-…-here>`) never overwrites a
//!     value we did not write: it replaces the live value only when that
//!     value is exactly what the last run wrote there;
//!   * a place the caller names as HELD (one that carries an MCP server's
//!     on/off state) is the developer's once they change it: while the file
//!     still holds the server's own definition as we wrote it, and no longer
//!     holds what the last run wrote at that place — another value, or
//!     nothing — the render does not put ours back ([`merge_holding`]);
//!   * nothing the user wrote is removed by a re-render. The one removal that
//!     takes their text is asked for by name ([`merge_withdrawing`]): an
//!     entry the caller recorded as created by us, withdrawn whole;
//!   * writes are atomic (same-dir temp + rename) with a pre-write backup.

pub(crate) mod envfile;
pub mod json;
mod toml;
mod yaml;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::state::{sha256_hex, EntryRoot, OwnedEntry, OwnedLeaf};
use streamscope_client_templates::{TemplateFormat, STRING_ENTRIES};

pub struct MergeOutcome {
    /// Final file contents (not yet written).
    pub contents: String,
    /// Leaves this render owns in the file, with written-value hashes.
    pub owned: Vec<OwnedLeaf>,
    /// Leaves we previously owned whose live value was user-edited — kept in
    /// place; surfaced so the caller can warn.
    pub kept_edited: Vec<String>,
    /// For each root [`merge_withdrawing`] was asked to withdraw, whether it
    /// stood in the file and was removed.
    pub withdrawn: Vec<bool>,
}

/// Merge `rendered` into the current contents of `existing` (None = file
/// absent) per `format`. `prev_owned` is what we wrote last time (empty on
/// first provision); `keyed_arrays` is the template's pointer → identity map.
pub fn merge(
    format: TemplateFormat,
    existing: Option<&str>,
    rendered: &str,
    prev_owned: &[OwnedLeaf],
    keyed_arrays: &BTreeMap<String, String>,
) -> Result<MergeOutcome> {
    merge_withdrawing(format, existing, rendered, prev_owned, keyed_arrays, &[])
}

/// [`merge`], after taking the entries at `withdraw` out of the file WHOLE —
/// whatever stands in them now, the user's pasted values included. The caller
/// names only entries it recorded as created by a previous write; one that
/// holds no leaf or entry `prev_owned` records is left alone (the record and
/// the file no longer agree), and so is a root naming the whole file. The
/// records under a withdrawn root go with it, so nothing in it is reported as
/// kept. [`MergeOutcome::withdrawn`] says which roots were removed.
pub fn merge_withdrawing(
    format: TemplateFormat,
    existing: Option<&str>,
    rendered: &str,
    prev_owned: &[OwnedLeaf],
    keyed_arrays: &BTreeMap<String, String>,
    withdraw: &[EntryRoot],
) -> Result<MergeOutcome> {
    merge_holding(format, existing, rendered, prev_owned, keyed_arrays, withdraw, &[])
}

/// A place in a file that carries an MCP server's on/off state, and what
/// says the server is still the one we wrote there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// A leaf (`entry: None`, a leaf at exactly `path`), or a keyed-array
    /// entry: a whole entry (a name in a list of servers held off), or — with
    /// `member` — the entry that defines the server, whose one member carries
    /// the state.
    pub state: EntryRoot,
    /// The top-level member of the `state` entry that carries the state
    /// (Mistral Vibe's `disabled`): the entry follows the render, and only
    /// that member is the developer's.
    pub member: Option<String>,
    /// The leaves and entries of the server's own definition in the same file
    /// (its URL, its command…), none of which carries its state. A leaf or
    /// whole-entry hold applies only while one of them is in the file as the
    /// last run wrote it: a file deleted, reset, or with the server's
    /// definition gone is written as the render says. Unused with `member`:
    /// the entry is the definition, and the hold needs it present.
    pub anchors: Vec<EntryRoot>,
    /// The server is defined in ANOTHER file the same render writes (Claude
    /// Code's `.mcp.json` beside the settings that hold it off), and the
    /// caller found that definition there as the last run wrote it
    /// ([`as_written`]): the hold applies as if anchored here — while this
    /// file still holds something of the last run's as it was written.
    pub anchored_elsewhere: bool,
}

/// Whether `existing` (a file of `format`, `None` when absent) holds at `root`
/// what `prev_owned` records the last run wrote there.
pub fn as_written(format: TemplateFormat, existing: Option<&str>, prev_owned: &[OwnedLeaf], root: &EntryRoot) -> bool {
    let Some(text) = existing.filter(|s| !s.trim().is_empty()) else { return false };
    let Some(recorded) = prev_owned.iter().find(|p| p.path == root.path && p.entry == root.entry) else { return false };
    let live = match format {
        TemplateFormat::Json => json::parse_jsonc(text).ok().and_then(|doc| json::live_hash(&doc, root)),
        TemplateFormat::Yaml => yaml_serde::from_str(text).ok().and_then(|doc| yaml::live_hash(&doc, root)),
        TemplateFormat::Toml => text.parse::<::toml_edit::DocumentMut>().ok().and_then(|doc| toml::live_hash(&doc, root)),
        TemplateFormat::Shell | TemplateFormat::Text => None,
    };
    live.as_deref() == Some(recorded.value_hash.as_str())
}

/// [`merge_withdrawing`], with `held` naming the places that carry the on/off
/// state of an MCP server the render writes ([`Held`]). Where the last run
/// recorded writing one, the file still holds the server's definition as we
/// wrote it, and the file no longer holds the value we wrote at that place —
/// the developer turned the server on or off in the client, by changing the
/// value or by taking it out — the render's value is not written: the
/// developer's choice stands, and is named in [`MergeOutcome::kept_edited`].
/// Anywhere else the render's value is written as usual.
pub fn merge_holding(
    format: TemplateFormat,
    existing: Option<&str>,
    rendered: &str,
    prev_owned: &[OwnedLeaf],
    keyed_arrays: &BTreeMap<String, String>,
    withdraw: &[EntryRoot],
    held: &[Held],
) -> Result<MergeOutcome> {
    match format {
        TemplateFormat::Json => json::merge(existing, rendered, prev_owned, keyed_arrays, withdraw, held),
        TemplateFormat::Toml => toml::merge(existing, rendered, prev_owned, keyed_arrays, withdraw, held),
        // Value-level YAML round-trip: the user's comments/formatting are NOT
        // preserved (yaml_serde has no in-place editor the way toml_edit
        // is for TOML) — the merge semantics are otherwise identical.
        TemplateFormat::Yaml => yaml::merge(existing, rendered, prev_owned, keyed_arrays, withdraw, held),
        // Env-style KEY=VALUE files are produced by tool quirks (Gemini's
        // ~/.gemini/.env), not by template formats — but the writer speaks
        // the format so quirks reuse the same pipeline. They have no arrays
        // and no entries: a variable is a leaf.
        TemplateFormat::Shell => {
            if !keyed_arrays.is_empty() {
                bail!("an env file has no arrays to merge by key");
            }
            let mut outcome = envfile::merge(existing, rendered, prev_owned)?;
            outcome.withdrawn = vec![false; withdraw.len()];
            Ok(outcome)
        }
        TemplateFormat::Text => {
            bail!("structured merge for {format:?} files is not supported")
        }
    }
}

/// Whether something stands at `root` in `existing` (None = file absent).
pub fn holds(format: TemplateFormat, existing: Option<&str>, root: &EntryRoot) -> Result<bool> {
    let Some(existing) = existing.filter(|s| !s.trim().is_empty()) else { return Ok(false) };
    match format {
        TemplateFormat::Json => json::holds(existing, root),
        TemplateFormat::Toml => toml::holds(existing, root),
        TemplateFormat::Yaml => yaml::holds(existing, root),
        TemplateFormat::Shell | TemplateFormat::Text => Ok(false),
    }
}

/// The provisioned file `text` reduced to what `owned` records of it: each
/// leaf it records, and each keyed-array entry it records (found by its
/// identity, as [`merge_entries`] finds it), at the same place and with the
/// value the file holds there now — nothing else of the file. A recorded leaf
/// or entry the file no longer holds is left out. What the container sandbox
/// gives a client as its gateway layer: the developer's other settings in
/// that file stay on the host.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "read by the container sandbox, Linux-only"))]
pub fn project(format: TemplateFormat, text: &str, owned: &[OwnedLeaf]) -> Result<String> {
    match format {
        TemplateFormat::Json => json::project(text, owned),
        TemplateFormat::Toml => toml::project(text, owned),
        TemplateFormat::Yaml => yaml::project(text, owned),
        TemplateFormat::Shell => Ok(envfile::project(text, owned)),
        TemplateFormat::Text => bail!("a projection of a {format:?} file is not supported"),
    }
}

/// A record path as its segments: dotted for TOML, pointer tokens (left
/// escaped) for JSON and YAML.
fn segments(format: TemplateFormat, path: &str) -> Vec<&str> {
    match format {
        TemplateFormat::Toml if path.is_empty() => Vec::new(),
        TemplateFormat::Toml => path.split('.').collect(),
        _ => path.split('/').skip(1).collect(),
    }
}

fn join_segments(format: TemplateFormat, segments: &[&str]) -> String {
    match format {
        TemplateFormat::Toml => segments.join("."),
        _ => segments.iter().map(|s| format!("/{s}")).collect(),
    }
}

/// Whether `record` lies in the entry at `root`: the same keyed-array entry,
/// or a leaf (or a keyed array's entry) at or below a subtree root.
fn in_root(format: TemplateFormat, record: &OwnedLeaf, root: &EntryRoot) -> bool {
    match &root.entry {
        Some(entry) => record.path == root.path && record.entry.as_ref() == Some(entry),
        None => {
            let root = segments(format, &root.path);
            !root.is_empty() && segments(format, &record.path).starts_with(&root)
        }
    }
}

/// `owned` split into the records that lie in one of `roots` and the rest —
/// what a caller withdrawing those entries passes to [`merge_withdrawing`]
/// (the first) and keeps as the file's record afterwards (the second).
pub fn records_in(
    format: TemplateFormat,
    owned: &[OwnedLeaf],
    roots: &[EntryRoot],
) -> (Vec<OwnedLeaf>, Vec<OwnedLeaf>) {
    owned.iter().cloned().partition(|record| roots.iter().any(|root| in_root(format, record, root)))
}

/// The withdrawal step every format's merge starts with: `remove` takes each
/// root out of `doc` and says whether it stood there. Returns the records
/// that are left to settle by the ordinary rules, and what was removed.
pub(crate) fn withdraw_from<D>(
    format: TemplateFormat,
    doc: &mut D,
    prev_owned: &[OwnedLeaf],
    roots: &[EntryRoot],
    remove: impl Fn(&mut D, &EntryRoot) -> bool,
) -> (Vec<OwnedLeaf>, Vec<bool>) {
    let ours = |root: &EntryRoot| prev_owned.iter().any(|p| in_root(format, p, root));
    let withdrawn: Vec<bool> = roots.iter().map(|root| ours(root) && remove(doc, root)).collect();
    let left = prev_owned
        .iter()
        .filter(|p| !roots.iter().any(|root| in_root(format, p, root)))
        .cloned()
        .collect();
    (left, withdrawn)
}

/// The entries a render holds that `base` does not: what ONE item of a
/// template's list contributed, when `with` is the records of the render and
/// `base` those of the same render with that item replaced by another of the
/// same kind under a different name.
///
/// An entry of a keyed array `base` lacks is a root by its identity. For the
/// leaves `base` lacks, a root is the highest subtree that holds some of them
/// and nothing `base` holds: the other item keeps every container the two
/// share (`mcpServers`) out of it. A root is never the whole file.
pub fn entry_roots(format: TemplateFormat, with: &[OwnedLeaf], base: &[OwnedLeaf]) -> Vec<EntryRoot> {
    let mut roots: Vec<EntryRoot> = with
        .iter()
        .filter(|w| w.entry.is_some())
        .filter(|w| !base.iter().any(|b| b.path == w.path && b.entry == w.entry))
        .map(|w| EntryRoot { path: w.path.clone(), entry: w.entry.clone() })
        .collect();
    let base_paths: Vec<Vec<&str>> = base.iter().map(|b| segments(format, &b.path)).collect();
    let own: Vec<Vec<&str>> = with
        .iter()
        .filter(|w| w.entry.is_none())
        .map(|w| segments(format, &w.path))
        .filter(|path| !base_paths.contains(path))
        .collect();
    let mut found: Vec<Vec<&str>> = Vec::new();
    exclusive_subtrees(&own.iter().collect::<Vec<_>>(), 0, &base_paths, &mut found);
    roots.extend(found.iter().map(|path| EntryRoot { path: join_segments(format, path), entry: None }));
    roots
}

/// `own` all share their first `depth` segments. That prefix is a root when
/// `base` holds nothing at or below it; otherwise each child subtree is tried.
fn exclusive_subtrees<'a>(own: &[&Vec<&'a str>], depth: usize, base: &[Vec<&str>], out: &mut Vec<Vec<&'a str>>) {
    let Some(first) = own.first() else { return };
    let prefix = &first[..depth];
    if depth > 0 && !base.iter().any(|b| b.starts_with(prefix)) {
        out.push(prefix.to_vec());
        return;
    }
    let mut children: BTreeMap<&str, Vec<&Vec<&'a str>>> = BTreeMap::new();
    for path in own {
        // A path that IS the prefix has `base` leaves below it (the two
        // renders give that key different shapes): no entry to name.
        if let Some(next) = path.get(depth) {
            children.entry(next).or_default().push(path);
        }
    }
    for group in children.values() {
        exclusive_subtrees(group, depth + 1, base, out);
    }
}

/// The leaf paths `held` names as carrying a server's state: the leaves a
/// render writes there are recorded as such ([`OwnedLeaf::state`]).
pub(crate) fn state_paths(held: &[Held]) -> Vec<String> {
    held.iter().filter(|h| h.member.is_none() && h.state.entry.is_none()).map(|h| h.state.path.clone()).collect()
}

/// The holds of `held` that apply to the file as it stands: a member hold
/// always (its entry is checked where it is merged), a leaf or whole-entry
/// hold only while one of its anchors is in the file as the last run wrote
/// it. `live_hash` reads the hash of what the file holds at a place, the
/// writer's own hash of a leaf or a keyed entry; it is read BEFORE the
/// render is merged in.
pub(crate) fn anchored(
    held: &[Held],
    prev_owned: &[OwnedLeaf],
    live_hash: impl Fn(&EntryRoot) -> Option<String>,
) -> Vec<Held> {
    let as_written = |anchor: &EntryRoot| {
        prev_owned
            .iter()
            .find(|p| p.path == anchor.path && p.entry == anchor.entry)
            .is_some_and(|p| live_hash(anchor).as_deref() == Some(p.value_hash.as_str()))
    };
    // A hold anchored in another file still needs THIS file to be the one
    // the last run wrote: deleted or reset, it holds nothing of ours as we
    // wrote it, and the render stands.
    let file_is_ours = || {
        prev_owned.iter().any(|p| as_written(&EntryRoot { path: p.path.clone(), entry: p.entry.clone() }))
    };
    held.iter()
        .filter(|h| h.member.is_some() || (h.anchored_elsewhere && file_is_ours()) || h.anchors.iter().any(as_written))
        .cloned()
        .collect()
}

/// Whether the developer holds the leaf at `path` against the render: it is
/// one of `held` (already [`anchored`]), the last run recorded writing it, and
/// the file no longer holds what it wrote there (`live_hash` is the hash of
/// the value it holds now, `None` when it holds none).
pub(crate) fn developer_holds_leaf(held: &[Held], prev_owned: &[OwnedLeaf], path: &str, live_hash: Option<&str>) -> bool {
    held.iter().any(|h| h.member.is_none() && h.state.entry.is_none() && h.state.path == path)
        && prev_owned
            .iter()
            .any(|p| p.entry.is_none() && p.path == path && Some(p.value_hash.as_str()) != live_hash)
}

/// The holds `held` names in the keyed array at `path` identified by `key`:
/// each entry's identity, with the member that carries its state (`None`:
/// the whole entry).
pub(crate) fn held_ids(held: &[Held], path: &str, key: &str) -> Vec<(String, Option<String>)> {
    held.iter()
        .filter(|h| h.state.path == path)
        .filter_map(|h| h.state.entry.as_ref().filter(|e| e.key == key).map(|e| (e.id.clone(), h.member.clone())))
        .collect()
}

/// Whether `live_hash` is the hash of the value the last run wrote at the
/// leaf `path` — the one live value a paste-here placeholder may replace.
pub(crate) fn is_what_we_wrote(prev_owned: &[OwnedLeaf], path: &str, live_hash: &str) -> bool {
    prev_owned.iter().any(|p| p.entry.is_none() && p.path == path && p.value_hash == live_hash)
}

/// One entry of a keyed array, as each format's writer reads it.
pub(crate) trait KeyedEntry: Clone {
    /// The entry's identity — `keyed_entry_identity` for JSON and YAML, the
    /// same reading the save-time check applies.
    fn identity(&self, key: &str) -> Option<String>;
    /// Hash of the entry's value — the hash the writer records for a leaf.
    fn entry_hash(&self) -> String;
    /// Replace the live entry of this identity with the rendered one: the
    /// entry is ours, so a field the render no longer carries goes with it (a
    /// capability a model lost must not stay advertised). The one exception,
    /// under `keep_filled`, is a paste sentinel the user filled in, which
    /// keeps their value — the rule every leaf follows.
    fn replace_with(&mut self, rendered: &Self, keep_filled: bool);
    /// Give this entry `from`'s top-level `member`: its value where `from`
    /// holds one — in place when this entry has the member, else at the
    /// place it has in `from` among the members both share — and none where
    /// `from` holds none (or there is no `from`).
    fn set_member_from(&mut self, from: Option<&Self>, member: &str);
}

/// A keyed array after the merge.
pub(crate) struct KeyedOutcome<E> {
    /// The array as it must now read.
    pub entries: Vec<E>,
    /// One record per entry the render contributed.
    pub owned: Vec<OwnedLeaf>,
    /// Entries of ours that left the render but were edited since — kept.
    pub kept_edited: Vec<String>,
    /// Whether an entry was removed: an array emptied by removals is dropped,
    /// one the user left empty is not.
    pub removed: bool,
}

/// Merge the `rendered` entries of the keyed array at `path` (the writer's own
/// record grammar) into the `existing` ones, identified by their `key` field.
///
/// The user's entries stay where they are; an entry of ours replaces the live
/// entry of the same identity ([`KeyedEntry::replace_with`]), or is appended; an entry we recorded that left
/// the render is removed only while its value is still what we wrote — the
/// same rule the writers apply to a leaf.
///
/// `whole_array` is set when `prev_owned` holds a record of the WHOLE array (a
/// manifest from before the array was keyed): `Some(true)` when the live array
/// is still exactly what we wrote, so every entry in it is ours and those the
/// render dropped go; `Some(false)` when it was edited since, so ours cannot be
/// told from the user's and nothing is removed.
/// How a message names one entry of a keyed array: `name=gw-a`, or the bare
/// name of a string entry (`ANTHROPIC_API_BASE`).
fn entry_label(key: &str, id: &str) -> String {
    if key == STRING_ENTRIES {
        id.to_string()
    } else {
        format!("{key}={id}")
    }
}

pub(crate) fn merge_entries<E: KeyedEntry>(
    path: &str,
    key: &str,
    existing: Vec<E>,
    rendered: Vec<E>,
    prev_owned: &[OwnedLeaf],
    whole_array: Option<bool>,
    held: &[(String, Option<String>)],
) -> Result<KeyedOutcome<E>> {
    let mut ids: Vec<String> = Vec::with_capacity(rendered.len());
    for entry in &rendered {
        let Some(id) = entry.identity(key) else {
            if key == STRING_ENTRIES {
                bail!("an entry of the keyed array `{path}` is not a string, so it has no name to identify it by");
            }
            bail!("an entry of the keyed array `{path}` has no `{key}` to identify it by");
        };
        if ids.contains(&id) {
            bail!("two entries of the keyed array `{path}` share {}", entry_label(key, &id));
        }
        ids.push(id);
    }
    let position = |entries: &[E], id: &str| {
        entries.iter().position(|e| e.identity(key).as_deref() == Some(id))
    };

    let mut kept_edited = Vec::new();
    // Every entry of an unedited whole-array record is ours.
    let mut ours_before: Vec<String> = match whole_array {
        Some(true) => existing.iter().filter_map(|e| e.identity(key)).collect(),
        Some(false) => {
            kept_edited.push(path.to_string());
            Vec::new()
        }
        None => Vec::new(),
    };

    // A rendered entry missing from the file goes right before the next
    // rendered entry the file already holds, else at the end: the render's
    // own entries keep the render's order, which matters where the client
    // reads the array in order (the last matching OpenCode policy wins).
    let mut entries = existing;
    for (n, (entry, id)) in rendered.iter().zip(&ids).enumerate() {
        // A held entry the developer changed or took out since the last run
        // wrote it stays as they left it.
        let recorded = prev_owned.iter().find(|p| {
            p.path == path && p.entry.as_ref().is_some_and(|e| e.key == key && e.id == *id)
        });
        let whole_held = held.iter().any(|(h, member)| h == id && member.is_none());
        if whole_held
            && let Some(recorded) = recorded
            && position(&entries, id).is_none_or(|i| entries[i].entry_hash() != recorded.value_hash)
        {
            kept_edited.push(format!("{path}[{}]", entry_label(key, id)));
            continue;
        }
        match position(&entries, id) {
            Some(i) => {
                // An entry still exactly as the last run wrote it holds
                // nothing of the user's: a placeholder the render now puts in
                // it stands, as it does at a leaf we wrote.
                let as_written = recorded.is_some_and(|p| p.value_hash == entries[i].entry_hash());
                // A member that carries the server's state is the
                // developer's when it alone explains how the entry differs
                // from what the last run wrote: the entry with that member as
                // we may have written it — absent, or as the render has it —
                // hashes back to the record. Anything else follows the render.
                let live = entries[i].clone();
                let kept: Vec<&str> = held
                    .iter()
                    .filter(|(h, _)| h == id)
                    .filter_map(|(_, member)| member.as_deref())
                    .filter(|member| {
                        let Some(recorded) = recorded.filter(|_| !as_written) else { return false };
                        [None, Some(entry)].into_iter().any(|written| {
                            let mut candidate = live.clone();
                            candidate.set_member_from(written, member);
                            candidate.entry_hash() == recorded.value_hash
                        })
                    })
                    .collect();
                entries[i].replace_with(entry, !as_written);
                for member in kept {
                    entries[i].set_member_from(Some(&live), member);
                    kept_edited.push(format!("{path}[{}].{member}", entry_label(key, id)));
                }
            }
            None => {
                let before = ids[n + 1..].iter().find_map(|later| position(&entries, later));
                entries.insert(before.unwrap_or(entries.len()), entry.clone());
            }
        }
    }
    let mut removed = false;
    for prev in prev_owned.iter().filter(|p| p.path == path) {
        let Some(OwnedEntry { key: prev_key, id }) = &prev.entry else { continue };
        if prev_key != key || ids.contains(id) {
            continue;
        }
        let Some(i) = position(&entries, id) else { continue };
        if entries[i].entry_hash() == prev.value_hash {
            entries.remove(i);
            removed = true;
        } else {
            kept_edited.push(format!("{path}[{}]", entry_label(key, id)));
        }
    }
    ours_before.retain(|id| !ids.contains(id));
    for id in &ours_before {
        if let Some(i) = position(&entries, id) {
            entries.remove(i);
            removed = true;
        }
    }

    let owned = rendered
        .iter()
        .zip(ids)
        .map(|(entry, id)| OwnedLeaf {
            path: path.to_string(),
            entry: Some(OwnedEntry { key: key.to_string(), id }),
            value_hash: entry.entry_hash(),
            state: false,
        })
        .collect();
    Ok(KeyedOutcome { entries, owned, kept_edited, removed })
}

/// Every keyed array a writer settles this run, as `(path, key, declared)`.
/// First each `(path, key)` a previous entry record names that the template no
/// longer declares — merged with no rendered entries, so ours are removed
/// while unedited instead of lingering untracked — then the declared ones.
/// That order matters when only the identity FIELD changed: the entries the
/// old field recorded go first, and the declared job then writes the render's
/// under the new one, rather than writing them and having the old field's job
/// remove them. A writer skips an undeclared job its render still carries as a
/// leaf: the array is then written whole, and its entries are the render's.
pub(crate) fn keyed_jobs(declared: &[(String, String)], prev_owned: &[OwnedLeaf]) -> Vec<(String, String, bool)> {
    let mut jobs: Vec<(String, String, bool)> = Vec::new();
    for prev in prev_owned {
        let Some(entry) = &prev.entry else { continue };
        let named = |(path, key): &(String, String)| *path == prev.path && *key == entry.key;
        if !declared.iter().any(named)
            && !jobs.iter().any(|(path, key, _)| *path == prev.path && *key == entry.key)
        {
            jobs.push((prev.path.clone(), entry.key.clone(), false));
        }
    }
    jobs.extend(declared.iter().map(|(path, key)| (path.clone(), key.clone(), true)));
    jobs
}

/// Whether a previous record belongs to a keyed array — an entry, or the whole
/// array as an older manifest recorded it — and so is settled by
/// [`merge_entries`], not by a writer's leaf removal.
pub(crate) fn is_keyed_record(prev: &OwnedLeaf, keyed_paths: &[String]) -> bool {
    prev.entry.is_some() || keyed_paths.contains(&prev.path)
}

/// JSON-pointer token escaping (RFC 6901) — the one grammar both the JSON
/// and YAML writers record ownership paths in. Paths persist in the
/// manifest, so the two writers MUST share these (a divergence would break
/// round-tripping of previously recorded owned leaves).
pub(crate) fn escape_token(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

pub(crate) fn unescape_token(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

/// Substitution sentinels the render leaves for the USER to fill in by hand
/// (BYOK upstream API keys, the headers an MCP server's client sends itself —
/// `<paste-your-…-here>`). When a
/// re-render carries one of these and the live file already holds a different
/// value, the user's pasted secret wins — overwriting it with the sentinel
/// would silently break the tool.
pub(crate) fn is_paste_sentinel(s: &str) -> bool {
    s.starts_with("<paste-your-") && s.ends_with("-here>")
}

/// Atomically install `contents` at `path`: backup the original (when the
/// caller passed a backup `(base, run_stamp)`), write a same-dir temp file,
/// fsync, rename. `base` is the scope's state dir, so a project install's
/// backups land under its `.streamscopeai/`. The temp file is CREATED 0600 (these
/// configs carry the gateway key — no default-umask window); an existing file
/// keeps its own owner bits after rename, with group and other always dropped.
pub fn write_atomic(path: &Path, contents: &str, backup: Option<(&Path, &str)>) -> Result<String> {
    if let Some((base, stamp)) = backup {
        crate::state::backup_file(base, stamp, path)
            .with_context(|| format!("backup of {}", path.display()))?;
    }
    let dir = path.parent().context("target path has no parent")?;
    std::fs::create_dir_all(dir)?;

    // Keep an existing file's mode, but never widen past the owner. These
    // configs hold a live gateway key, and a tool that shipped its own config
    // at 0644 — most do — would otherwise have that key made world-readable by
    // the act of provisioning it. Preserving the *narrowing* part of the mode
    // (setgid, sticky, an owner already restricted to read-only) while
    // dropping group and other is the honest reading of "keeps its own mode":
    // what the file's owner chose, minus what they cannot have meant.
    #[cfg(unix)]
    let mode: u32 = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o700)
            .unwrap_or(0o600)
    };

    let tmp = dir.join(format!(
        ".{}.streamscope-tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("config"),
        std::process::id()
    ));
    {
        use std::io::Write;
        let mut f = crate::state::create_private_file(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode & 0o777))?;
    }
    std::fs::rename(&tmp, path)
        .with_context(|| format!("install {}", path.display()))?;
    Ok(sha256_hex(contents.as_bytes()))
}

#[cfg(test)]
mod tests;
