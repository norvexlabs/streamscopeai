//! YAML deep-merge with JSON-pointer-style ownership tracking (Aider's
//! `~/.aider.conf.yml`, Continue's `~/.continue/config.yaml`).
//!
//! Mirrors the JSON writer's semantics: mappings merge recursively, scalars
//! and sequences from the render replace wholesale (a keyed sequence merges
//! entry by entry), paste-me sentinels never
//! clobber a user-filled value, and owned leaves that left the render are
//! removed only while unedited. One honest difference, surfaced in the docs:
//! the YAML round-trip is value-level (`yaml_serde`), so the user's
//! **comments and formatting are not preserved** — unlike the TOML writer,
//! which edits the document in place.

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use yaml_serde::{Mapping, Value};
use streamscope_client_templates::{composite_identity, scalar_identity, string_entry_identity, STRING_ENTRIES};

use super::{
    anchored, developer_holds_leaf, escape_token, held_ids, is_keyed_record, is_what_we_wrote, keyed_jobs, merge_entries,
    unescape_token, withdraw_from, Held, KeyedEntry, MergeOutcome,
};
use crate::state::{sha256_hex, EntryRoot, OwnedLeaf};

pub fn merge(
    existing: Option<&str>,
    rendered: &str,
    prev_owned: &[OwnedLeaf],
    keyed_arrays: &BTreeMap<String, String>,
    withdraw: &[EntryRoot],
    held: &[Held],
) -> Result<MergeOutcome> {
    let mut rendered_v: Value =
        yaml_serde::from_str(rendered).context("rendered config is not valid YAML")?;
    if !rendered_v.is_mapping() {
        bail!("rendered YAML config must be a mapping");
    }
    let mut doc: Value = match existing {
        Some(s) if !s.trim().is_empty() => yaml_serde::from_str(s).context(
            "the existing config file is not valid YAML — fix or remove it, then re-run",
        )?,
        _ => Value::Mapping(Mapping::new()),
    };
    if !doc.is_mapping() {
        bail!("the existing config file is not a YAML mapping");
    }
    let (prev_owned, withdrawn) =
        withdraw_from(streamscope_client_templates::TemplateFormat::Yaml, &mut doc, prev_owned, withdraw, remove_root);
    let prev_owned = prev_owned.as_slice();
    // Which holds apply, read from the file before the render touches it.
    let state_paths = super::state_paths(held);
    let held = &anchored(held, prev_owned, |root| live_hash(&doc, root));

    // A keyed sequence leaves the render before the leaf merge, exactly as in
    // the JSON writer.
    let declared: Vec<(String, String)> =
        keyed_arrays.iter().map(|(p, k)| (p.clone(), k.clone())).collect();
    let mut keyed = Vec::new();
    for (pointer, key, is_declared) in keyed_jobs(&declared, prev_owned) {
        let entries = if !is_declared {
            Vec::new()
        } else {
            match take_pointer(&mut rendered_v, &pointer) {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Sequence(entries)) => entries,
                Some(_) => bail!("the render puts something other than a sequence at `{pointer}`"),
            }
        };
        keyed.push((pointer, key, is_declared, entries));
    }
    let keyed_paths: Vec<String> = keyed_arrays.keys().cloned().collect();

    let mut owned: Vec<OwnedLeaf> = Vec::new();
    collect_leaves("", &rendered_v, &mut owned);
    for leaf in &mut owned {
        leaf.state = state_paths.contains(&leaf.path);
    }

    let mut kept_edited = Vec::new();
    merge_value(&mut doc, &rendered_v, "", prev_owned, held, &mut kept_edited);

    for prev in prev_owned {
        if is_keyed_record(prev, &keyed_paths) || owned.iter().any(|o| o.path == prev.path) {
            continue;
        }
        match lookup(&doc, &prev.path) {
            None => {}
            Some(cur) => {
                if prev.state || value_hash(cur) == prev.value_hash {
                    remove_pointer(&mut doc, &prev.path);
                } else {
                    kept_edited.push(prev.path.clone());
                }
            }
        }
    }

    for (pointer, key, is_declared, rendered_entries) in keyed {
        if !is_declared && owned.iter().any(|o| o.entry.is_none() && o.path == pointer) {
            continue;
        }
        let live = lookup(&doc, &pointer);
        let whole_array = prev_owned
            .iter()
            .find(|p| is_declared && p.path == pointer && p.entry.is_none())
            .and_then(|p| live.map(|v| value_hash(v) == p.value_hash));
        let existing_entries = match live {
            Some(Value::Sequence(entries)) => entries.clone(),
            // One string where a list of them is expected (`set-env: A=1`):
            // the user's single entry.
            Some(v @ Value::String(_)) if key == STRING_ENTRIES => vec![v.clone()],
            // The user's own value; with nothing of ours to place, it stays.
            Some(v) if !v.is_null() && rendered_entries.is_empty() => continue,
            _ => Vec::new(),
        };
        let was_sequence = matches!(live, Some(Value::Sequence(_)));
        let held = held_ids(held, &pointer, &key);
        let out = merge_entries(&pointer, &key, existing_entries, rendered_entries, prev_owned, whole_array, &held)?;
        owned.extend(out.owned);
        kept_edited.extend(out.kept_edited);
        if !out.entries.is_empty() {
            set_pointer(&mut doc, &pointer, Value::Sequence(out.entries));
        } else if was_sequence && out.removed {
            remove_pointer(&mut doc, &pointer);
        }
    }

    let contents =
        yaml_serde::to_string(&doc).context("failed to serialize the merged YAML")?;
    Ok(MergeOutcome {
        contents,
        owned,
        kept_edited,
        withdrawn,
    })
}

/// [`super::project`] for a YAML file.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "read by the container sandbox, Linux-only"))]
pub(super) fn project(text: &str, owned: &[OwnedLeaf]) -> Result<String> {
    let doc: Value = if text.trim().is_empty() {
        Value::Mapping(Mapping::new())
    } else {
        yaml_serde::from_str(text).context("the provisioned file is not valid YAML")?
    };
    let mut out = Value::Mapping(Mapping::new());
    for record in owned {
        let Some(live) = lookup(&doc, &record.path) else { continue };
        let Some(entry) = &record.entry else {
            set_pointer(&mut out, &record.path, live.clone());
            continue;
        };
        let Value::Sequence(entries) = live else { continue };
        let Some(found) = entries.iter().find(|e| e.identity(&entry.key).as_deref() == Some(entry.id.as_str())) else {
            continue;
        };
        match lookup_mut(&mut out, &record.path) {
            Some(Value::Sequence(projected)) => projected.push(found.clone()),
            _ => set_pointer(&mut out, &record.path, Value::Sequence(vec![found.clone()])),
        }
    }
    Ok(yaml_serde::to_string(&out)?)
}

fn lookup_mut<'a>(doc: &'a mut Value, pointer: &str) -> Option<&'a mut Value> {
    let mut cur = doc;
    for token in pointer.split('/').skip(1) {
        let key = Value::String(unescape_token(token));
        cur = cur.as_mapping_mut()?.get_mut(&key)?;
    }
    Some(cur)
}

/// Take the entry at `root` out of `doc`; `false` when nothing stood there.
/// A keyed sequence emptied by it goes too — same contract as the JSON
/// writer's.
fn remove_root(doc: &mut Value, root: &EntryRoot) -> bool {
    let Some(entry) = &root.entry else {
        if lookup(doc, &root.path).is_none() {
            return false;
        }
        remove_pointer(doc, &root.path);
        return true;
    };
    let Some(Value::Sequence(entries)) = lookup(doc, &root.path) else { return false };
    let Some(i) = entries.iter().position(|e| e.identity(&entry.key).as_deref() == Some(entry.id.as_str())) else {
        return false;
    };
    let mut entries = entries.clone();
    entries.remove(i);
    if entries.is_empty() {
        remove_pointer(doc, &root.path);
    } else {
        set_pointer(doc, &root.path, Value::Sequence(entries));
    }
    true
}

/// Whether something stands at `root` in the file `existing`.
pub(super) fn holds(existing: &str, root: &EntryRoot) -> Result<bool> {
    let mut doc: Value = yaml_serde::from_str(existing).context("the existing config file is not valid YAML")?;
    Ok(remove_root(&mut doc, root))
}

/// [`super::json::live_hash`] for a YAML document.
pub(super) fn live_hash(doc: &Value, root: &EntryRoot) -> Option<String> {
    let live = lookup(doc, &root.path)?;
    match &root.entry {
        None => Some(value_hash(live)),
        Some(e) => live.as_sequence()?.iter().find(|x| x.identity(&e.key).as_deref() == Some(e.id.as_str())).map(KeyedEntry::entry_hash),
    }
}

impl KeyedEntry for Value {
    fn identity(&self, key: &str) -> Option<String> {
        // Only the identity field is read: the rest of a user's entry may hold
        // YAML that JSON cannot express (a non-string mapping key).
        if key == STRING_ENTRIES {
            return self.as_str().map(|s| string_entry_identity(s).to_string());
        }
        let map = self.as_mapping()?;
        composite_identity(key, |field| scalar_identity(&serde_json::to_value(map.get(field)?).ok()?))
    }

    fn entry_hash(&self) -> String {
        value_hash(self)
    }

    fn replace_with(&mut self, rendered: &Self, keep_filled: bool) {
        let live = std::mem::replace(self, rendered.clone());
        if keep_filled {
            keep_filled_sentinels(self, &live);
        }
    }

    fn set_member_from(&mut self, from: Option<&Self>, member: &str) {
        let Value::Mapping(map) = self else { return };
        let key = Value::String(member.to_string());
        match from.and_then(|f| f.get(member)) {
            None => {
                map.shift_remove(&key);
            }
            Some(v) if map.contains_key(&key) => {
                map.insert(key, v.clone());
            }
            Some(v) => {
                // In `from`'s order among the members both hold.
                let order: Vec<Value> = from.and_then(Value::as_mapping).map(|f| f.keys().cloned().collect()).unwrap_or_default();
                let mut rest = std::mem::take(map);
                for k in order {
                    if k == key {
                        map.insert(k, v.clone());
                    } else if let Some(x) = rest.shift_remove(&k) {
                        map.insert(k, x);
                    }
                }
                for (k, x) in rest {
                    map.insert(k, x);
                }
            }
        }
    }
}

/// Put back, under `new`, every value the user filled in over a paste sentinel
/// that `new` still carries — same rule as the JSON writer's.
fn keep_filled_sentinels(new: &mut Value, live: &Value) {
    let (Value::Mapping(new), Value::Mapping(live)) = (new, live) else { return };
    for (k, nv) in new.iter_mut() {
        let Some(lv) = live.get(k) else { continue };
        if nv.as_str().is_some_and(super::is_paste_sentinel) {
            if lv != nv {
                *nv = lv.clone();
            }
        } else {
            keep_filled_sentinels(nv, lv);
        }
    }
}

fn value_hash(v: &Value) -> String {
    sha256_hex(yaml_serde::to_string(v).unwrap_or_default().as_bytes())
}

/// A mapping recurses only while every key is a string (real-world tool
/// configs are string-keyed; anything fancier is treated as one opaque leaf
/// and replaced wholesale).
fn string_keyed(map: &Mapping) -> bool {
    map.keys().all(|k| k.is_string())
}

/// Whether a value merges recursively (string-keyed mapping) rather than
/// replacing wholesale.
fn mergeable(v: &Value) -> bool {
    matches!(v, Value::Mapping(m) if string_keyed(m))
}

fn collect_leaves(prefix: &str, v: &Value, out: &mut Vec<OwnedLeaf>) {
    match v {
        Value::Mapping(map) if string_keyed(map) => {
            for (k, child) in map {
                let key = k.as_str().unwrap_or_default();
                let path = format!("{prefix}/{}", escape_token(key));
                collect_leaves(&path, child, out);
            }
        }
        leaf => out.push(OwnedLeaf {
            path: prefix.to_string(),
            entry: None,
            value_hash: value_hash(leaf),
            state: false,
        }),
    }
}

/// String-keyed mappings merge recursively; everything else (scalars,
/// sequences, null, exotic mappings) replaces the existing value wholesale —
/// EXCEPT a paste-me sentinel, which never overwrites a value the user
/// already filled in: it replaces only the value `prev_owned` records the
/// last run wrote at that path (`prefix` is the pointer of `dst`). A `held`
/// leaf the developer changed or took out since the last run wrote it is left
/// as they left it, and named in `kept`.
fn merge_value(dst: &mut Value, src: &Value, prefix: &str, prev_owned: &[OwnedLeaf], held: &[Held], kept: &mut Vec<String>) {
    match (dst, src) {
        (Value::Mapping(d), Value::Mapping(s)) if string_keyed(s) => {
            for (k, sv) in s {
                let path = format!("{prefix}/{}", escape_token(k.as_str().unwrap_or_default()));
                if !mergeable(sv) && developer_holds_leaf(held, prev_owned, &path, d.get(k).map(value_hash).as_deref()) {
                    kept.push(path);
                    continue;
                }
                match d.get_mut(k) {
                    Some(dv) if mergeable(dv) && mergeable(sv) => merge_value(dv, sv, &path, prev_owned, held, kept),
                    Some(dv)
                        if matches!(sv, Value::String(s) if super::is_paste_sentinel(s))
                            && dv != sv
                            && !is_what_we_wrote(prev_owned, &path, &value_hash(dv)) => {}
                    // Don't introduce an empty mapping the target lacks — it would
                    // linger untracked (`collect_leaves` records no leaf for it),
                    // mirroring the JSON writer's empty-object guard.
                    None if matches!(sv, Value::Mapping(m) if m.is_empty()) => {}
                    _ => {
                        d.insert(k.clone(), sv.clone());
                    }
                }
            }
        }
        (dst, src) => *dst = src.clone(),
    }
}

fn lookup<'a>(doc: &'a Value, pointer: &str) -> Option<&'a Value> {
    let mut cur = doc;
    for token in pointer.split('/').skip(1) {
        let key = Value::String(unescape_token(token));
        cur = cur.as_mapping()?.get(&key)?;
    }
    Some(cur)
}

/// Remove the leaf at `pointer`, then prune ancestor mappings the removal
/// emptied — same contract as the JSON writer.
fn remove_pointer(doc: &mut Value, pointer: &str) {
    let tokens: Vec<String> = pointer.split('/').skip(1).map(unescape_token).collect();
    if tokens.is_empty() {
        return;
    }
    remove_recursive(doc, &tokens);
}

fn remove_recursive(v: &mut Value, tokens: &[String]) -> bool {
    let Value::Mapping(map) = v else { return false };
    let key = Value::String(tokens[0].clone());
    if tokens.len() == 1 {
        map.remove(&key);
        return map.is_empty();
    }
    if let Some(child) = map.get_mut(&key)
        && remove_recursive(child, &tokens[1..])
    {
        map.remove(&key);
    }
    map.is_empty()
}

/// Detach and return the value at `pointer`, leaving its parents in place.
fn take_pointer(doc: &mut Value, pointer: &str) -> Option<Value> {
    let tokens: Vec<String> = pointer.split('/').skip(1).map(unescape_token).collect();
    let (last, parents) = tokens.split_last()?;
    let mut cur = doc;
    for token in parents {
        cur = cur.as_mapping_mut()?.get_mut(token.as_str())?;
    }
    cur.as_mapping_mut()?.remove(last.as_str())
}

/// Write `value` at `pointer`, creating the mappings above it — same contract
/// as the JSON writer's.
fn set_pointer(doc: &mut Value, pointer: &str, value: Value) {
    let tokens: Vec<String> = pointer.split('/').skip(1).map(unescape_token).collect();
    let Some((last, parents)) = tokens.split_last() else { return };
    let mut cur = doc;
    for token in parents {
        let Some(map) = cur.as_mapping_mut() else { return };
        let key = Value::String(token.clone());
        if !map.get(&key).is_some_and(Value::is_mapping) {
            map.insert(key.clone(), Value::Mapping(Mapping::new()));
        }
        let Some(child) = map.get_mut(&key) else { return };
        cur = child;
    }
    if let Some(map) = cur.as_mapping_mut() {
        map.insert(Value::String(last.clone()), value);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::{collect_leaves, merge, project, Value};

    fn leaf() -> impl Strategy<Value = serde_json::Value> {
        prop_oneof![
            Just(serde_json::Value::Null),
            any::<bool>().prop_map(serde_json::Value::Bool),
            (-1000i64..1000).prop_map(|n| json!(n)),
            "[a-z/*\" :#,-]{0,6}".prop_map(serde_json::Value::String),
        ]
    }

    fn tree() -> impl Strategy<Value = serde_json::Value> {
        leaf().prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..3).prop_map(serde_json::Value::Array),
                prop::collection::btree_map("[a-d]", inner, 0..4).prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
            ]
        })
    }

    fn object() -> impl Strategy<Value = serde_json::Value> {
        prop::collection::btree_map("[a-d]", tree(), 0..4).prop_map(|m| serde_json::Value::Object(m.into_iter().collect()))
    }

    /// A keyed list: entries named by `name` (one of a few, so the two sides
    /// share some), each with a value.
    fn keyed() -> impl Strategy<Value = serde_json::Value> {
        prop::collection::btree_map("[a-c]", leaf(), 0..3)
            .prop_map(|m| serde_json::Value::Array(m.into_iter().map(|(name, v)| json!({"name": name, "v": v})).collect()))
    }

    proptest! {
        /// Keyed entries too: the projection holds the render's entries of a
        /// keyed list, as the file holds them, and none of the developer's.
        #[test]
        fn a_yaml_projection_holds_the_renders_keyed_entries_and_none_of_the_developers(theirs in keyed(), ours in keyed()) {
            let keyed_arrays = [("/k".to_string(), "name".to_string())].into();
            let text = |v: &serde_json::Value| yaml_serde::to_string(&json!({"k": v})).unwrap();
            let merged = merge(Some(&text(&theirs)), &text(&ours), &[], &keyed_arrays, &[], &[]).unwrap();
            let projected: serde_json::Value = yaml_serde::from_str(&project(&merged.contents, &merged.owned).unwrap()).unwrap();
            let names = |v: &serde_json::Value| -> Vec<String> {
                v.as_array().into_iter().flatten().filter_map(|e| e["name"].as_str().map(str::to_string)).collect()
            };
            let mut want = names(&ours);
            want.sort();
            let mut got = names(&projected["k"]);
            got.sort();
            prop_assert_eq!(got, want.clone(), "projection {}", projected);
            for e in ours.as_array().into_iter().flatten() {
                let found = projected["k"].as_array().into_iter().flatten().find(|p| p["name"] == e["name"]);
                prop_assert_eq!(found, Some(e));
            }
            if want.is_empty() {
                prop_assert!(projected.get("k").is_none_or(|k| k.as_array().is_some_and(Vec::is_empty)), "{}", projected);
            }
        }

        /// A projection of a YAML file holds exactly the leaves the merge
        /// that wrote it recorded, each with the value it recorded — whatever
        /// the developer's own members around them, overlapping ones
        /// included. Not a property: a projection of a file edited since (it
        /// then carries the edited value, by design).
        #[test]
        fn a_yaml_projection_holds_exactly_the_recorded_leaves_with_their_values(theirs in object(), ours in object()) {
            let text = |v: &serde_json::Value| yaml_serde::to_string(v).unwrap();
            let merged = merge(Some(&text(&theirs)), &text(&ours), &[], &Default::default(), &[], &[]).unwrap();
            let projected: Value = yaml_serde::from_str(&project(&merged.contents, &merged.owned).unwrap()).unwrap();
            let mut leaves = Vec::new();
            collect_leaves("", &projected, &mut leaves);
            let mut got: Vec<(String, String)> = leaves.into_iter().map(|l| (l.path, l.value_hash)).collect();
            let mut want: Vec<(String, String)> = merged.owned.iter().map(|l| (l.path.clone(), l.value_hash.clone())).collect();
            got.sort();
            want.sort();
            prop_assert_eq!(got, want, "projection {:?}", projected);
        }
    }
}
