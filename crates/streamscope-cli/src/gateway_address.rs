//! The address a sandboxed run reaches the gateway at with a pass-through key.
//!
//! Such a key (`vk-`) is part of the address a client is configured with
//! (`/fwd/<key>/…`), beside the developer's own credential for the provider. A
//! client has no other place for it, so where a workspace accepts only
//! sandboxed runs the run's proof has to travel there too, and no client may
//! need to know. So the files written for such a workspace hold an address
//! that exists only inside a sandbox ([`HOST`]): the run's guard answers it,
//! puts the run's key in the place of the file's, and forwards to the gateway
//! ([`crate::sandbox::pass`]). The file never changes, and a client started
//! without the sandbox reaches nothing with it.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;

use streamscope_client_templates::render::Value;

use crate::api::{BundleResponse, ClientBundle, Requirement};

/// `.invalid` never resolves, so the name shadows no real destination.
pub const HOST: &str = "gateway.ssai.invalid";
/// The address as a configuration holds it: plain HTTP, for the guard alone.
pub const ORIGIN: &str = "http://gateway.ssai.invalid";

const MOUNT: &str = "/fwd/";

/// The origin of an address on the pass-through mount.
fn origin_of(text: &str) -> Option<&str> {
    let (origin, _) = text.split_once(MOUNT)?;
    let (scheme, authority) = origin.split_once("://")?;
    let plain = matches!(scheme, "http" | "https") && !authority.is_empty() && !authority.contains(['/', '@', ' ', '?', '#']);
    plain.then_some(origin)
}

/// Every address on the pass-through mount in `value` moved to [`ORIGIN`], and
/// the origins they had in `from`.
fn move_in(value: &mut Value, from: &mut Vec<String>) {
    match value {
        Value::String(text) => {
            if let Some(origin) = origin_of(text) {
                from.push(origin.to_string());
                *text = format!("{ORIGIN}{}", &text[origin.len()..]);
            }
        }
        Value::List(items) => items.iter_mut().flat_map(BTreeMap::values_mut).for_each(|v| move_in(v, from)),
        _ => {}
    }
}

/// Give each client of `bundle` that needs it the sandbox's address, and
/// record the gateway's own in [`ClientBundle::gateway_origin`]. `no_run`: the
/// key can have no run key — a service account's job, which is never asked for
/// a sandbox, or a key `ssai` was given and does not hold.
pub fn settle(bundle: &mut BundleResponse, no_run: bool) {
    if no_run || bundle.client_access.sandbox.settings.requirement != Requirement::Enforce {
        return;
    }
    bundle.clients.iter_mut().for_each(settle_client);
}

fn settle_client(cb: &mut ClientBundle) {
    // One `ssai run` cannot start keeps the real address, and the gateway says
    // why it refuses it.
    let pass_through = matches!(cb.placeholders.get("forward_auth"), Some(Value::Bool(true)));
    if !pass_through || cb.launch_command.is_none() {
        return;
    }
    let render = |placeholders: &BTreeMap<String, Value>| {
        streamscope_client_templates::render::render(&cb.template.body, cb.template.format, placeholders)
    };
    // A body this ssai renders otherwise than the gateway is refused when it is
    // written, for that reason: it is left as it came.
    if !render(&cb.placeholders).is_ok_and(|body| body == cb.rendered_body) {
        return;
    }
    let (mut placeholders, mut from) = (cb.placeholders.clone(), Vec::new());
    placeholders.values_mut().for_each(|v| move_in(v, &mut from));
    from.sort();
    from.dedup();
    // One gateway, one public address: a key is never sent to a guess.
    let [origin] = from.as_slice() else { return };
    let Ok(body) = render(&placeholders) else { return };
    if let Some(text) = &mut cb.rendered_instructions {
        *text = text.replace(&format!("{origin}{MOUNT}"), &format!("{ORIGIN}{MOUNT}"));
    }
    cb.gateway_origin = Some(origin.clone());
    (cb.placeholders, cb.rendered_body) = (placeholders, body);
}

/// Each address on the pass-through mount in the text of a file: where its
/// origin stands, and its key.
fn addresses(text: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
    text.match_indices(MOUNT).filter_map(|(at, _)| {
        let rest = &text[at + MOUNT.len()..];
        let key = &rest[..rest.find(|c: char| !(c.is_ascii_alphanumeric() || "-_".contains(c))).unwrap_or(rest.len())];
        let scheme = text[..at].rfind("://")?;
        let authority = &text[scheme + 3..at];
        let named = |c: char| c.is_ascii_alphanumeric() || "-._:[]".contains(c);
        if key.is_empty() || authority.is_empty() || !authority.chars().all(named) {
            return None;
        }
        let start = ["https", "http"].iter().find_map(|s| text[..scheme].ends_with(s).then(|| scheme - s.len()))?;
        Some((start..at, key))
    })
}

/// `merged`, a file's new text, with each address of a key of ours where
/// `rendered` has it. An entry the developer named, copied or filled in is theirs,
/// and the merge leaves it as it is: with the gateway's address it is refused once
/// only sandboxed runs are accepted, and with the sandbox's it reaches nothing once
/// they are not asked for. The key says that the address is ours.
pub fn follow(rendered: &str, merged: String) -> String {
    let mut ours: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    for (origin, key) in addresses(rendered) {
        let origin = &rendered[origin];
        ours.entry(key).and_modify(|o| *o = o.filter(|o| *o == origin)).or_insert(Some(origin));
    }
    let moved: Vec<(Range<usize>, &str)> =
        addresses(&merged).filter_map(|(at, key)| Some((at, (*ours.get(key)?)?))).collect();
    let mut text = merged.clone();
    for (at, origin) in moved.into_iter().rev() {
        text.replace_range(at, origin);
    }
    text
}

/// The mark of a written bundle: the gateway's, and whether its files hold the
/// sandbox's address, which the gateway does not know of.
pub fn etag(bundle: &BundleResponse) -> Cow<'_, str> {
    match bundle.clients.iter().any(|c| c.gateway_origin.is_some()) {
        true => Cow::Owned(format!("{}+sandbox", bundle.bundle_etag)),
        false => Cow::Borrowed(&bundle.bundle_etag),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Requirement::{Enforce, Observe, Off};

    fn bundle(requirement: Requirement, forward_auth: bool, launch: Option<&str>) -> BundleResponse {
        let url = if forward_auth { "https://gw.example.com:8443/fwd/KEY/v1" } else { "https://gw.example.com:8443/v1" };
        let body = format!("url = \"{url}\"\nvendor = \"{url}/vendor\"\nmcp = \"{url}/mcp/a\"\ndocs = \"https://docs.example.com/fwd\"\n");
        let mcp = serde_json::json!([{ "url": { "t": "string", "v": format!("{url}/mcp/a") } }]);
        let mut access = serde_json::json!({
            "clients": [],
            "sandbox": { "groups": [], "workspace": {"allow_lists": [], "block_lists": []}, "presets": [],
                         "settings": {"require_sandbox": false, "docker_tier": true, "local_profiles": true, "default_image": null} }
        });
        access["sandbox"]["settings"]["requirement"] = serde_json::to_value(requirement).unwrap();
        serde_json::from_value(serde_json::json!({
            "bundle_etag": "e", "key": null, "minted_secrets": {"api_key": null}, "client_access": access,
            "clients": [{
                "client_id": "a-tool-nobody-has-seen", "label": "A tool", "template_index": 0, "launch_command": launch,
                "template": { "title": "t", "kind": "llm", "format": "toml",
                              "body": "url = \"{{base_url}}\"\nvendor = \"{{base_url}}/vendor\"\n{{#each mcp_servers}}mcp = \"{{url}}\"\n{{/each}}docs = \"{{docs}}\"\n" },
                "placeholders": {
                    "base_url": {"t": "string", "v": url}, "docs": {"t": "string", "v": "https://docs.example.com/fwd"},
                    "forward_auth": {"t": "bool", "v": forward_auth}, "mcp_servers": {"t": "list", "v": mcp}
                },
                "rendered_body": body, "rendered_instructions": format!("open {url}"), "warnings": []
            }]
        }))
        .unwrap()
    }

    /// Whatever the client and wherever the address stands in its file.
    #[test]
    fn an_enforced_pass_through_client_is_written_with_the_sandboxs_address() {
        let mut b = bundle(Enforce, true, Some("tool"));
        settle(&mut b, false);
        let cb = &b.clients[0];
        assert_eq!(cb.gateway_origin.as_deref(), Some("https://gw.example.com:8443"));
        assert_eq!(
            cb.rendered_body,
            "url = \"http://gateway.ssai.invalid/fwd/KEY/v1\"\nvendor = \"http://gateway.ssai.invalid/fwd/KEY/v1/vendor\"\n\
             mcp = \"http://gateway.ssai.invalid/fwd/KEY/v1/mcp/a\"\ndocs = \"https://docs.example.com/fwd\"\n"
        );
        assert_eq!(cb.rendered_instructions.as_deref(), Some("open http://gateway.ssai.invalid/fwd/KEY/v1"));
        assert_eq!(etag(&b), "e+sandbox");
    }

    #[test]
    fn any_other_client_keeps_the_gateways_address() {
        for (requirement, forward_auth, launch, ci) in [
            (Off, true, Some("tool"), false),
            (Observe, true, Some("tool"), false),
            (Enforce, false, Some("tool"), false),
            // An editor, which `ssai run` cannot start; a CI job.
            (Enforce, true, None, false),
            (Enforce, true, Some("tool"), true),
        ] {
            let (mut b, before) = (bundle(requirement, forward_auth, launch), bundle(requirement, forward_auth, launch));
            settle(&mut b, ci);
            assert_eq!(b.clients[0].rendered_body, before.clients[0].rendered_body, "{requirement:?} {forward_auth} {launch:?} {ci}");
            assert_eq!((b.clients[0].gateway_origin.as_deref(), etag(&b).as_ref()), (None, "e"));
        }
    }

    /// Two gateways in one file, or a body rendered otherwise: nothing is moved.
    #[test]
    fn what_is_unclear_is_left_as_it_came() {
        let mut two = bundle(Enforce, true, Some("tool"));
        two.clients[0].placeholders.insert("other".into(), Value::String("https://else.example.com/fwd/KEY".into()));
        settle(&mut two, false);
        assert_eq!(two.clients[0].gateway_origin, None);
        let mut skewed = bundle(Enforce, true, Some("tool"));
        skewed.clients[0].rendered_body.push('x');
        settle(&mut skewed, false);
        assert_eq!(skewed.clients[0].gateway_origin, None);
    }

    /// Both ways, whatever the format: what the developer named or copied follows,
    /// another key's address and any other text stay.
    #[test]
    fn an_entry_of_the_developers_own_follows_the_address_of_our_key() {
        let file = |origin: &str| {
            format!(
                "- name: <your-model-name>\n  url: {origin}/fwd/vk-a/v1\n- {{name: mine, url: \"{origin}/fwd/vk-a/v1/\"}}\nX={origin}/fwd/vk-a\n\
                 other: https://gw.example.com/fwd/vk-ab/v1\nnote: see /fwd/vk-a and ftp://h/fwd/vk-a\nproxy: https://p.example.com/?to=/fwd/vk-a\n"
            )
        };
        let (gateway, sandbox) = ("https://gw.example.com:8443", ORIGIN);
        for (now, before) in [(sandbox, gateway), (gateway, sandbox), (gateway, "http://[::1]:80")] {
            let rendered = format!("url: {now}/fwd/vk-a/v1\nmcp: {now}/fwd/vk-a/mcp/x");
            assert_eq!(follow(&rendered, file(before)), file(now));
        }
        // A key the render gives two addresses, or none: nothing is ours to move.
        for rendered in [format!("{gateway}/fwd/vk-a {sandbox}/fwd/vk-a {gateway}/fwd/vk-a"), format!("{gateway}/v1")] {
            assert_eq!(follow(&rendered, file("https://old")), file("https://old"));
        }
    }

    #[test]
    fn only_an_origin_right_before_the_mount_is_moved() {
        for (text, origin) in [
            ("https://gw/fwd/k/v1", Some("https://gw")),
            ("http://127.0.0.1:8080/fwd/", Some("http://127.0.0.1:8080")),
            ("https://gw/v1", None),
            ("https://gw/a/fwd/k", None),
            ("https://u@gw/fwd/k", None),
            ("see https://gw/fwd/k", None),
            ("ftp://gw/fwd/k", None),
            ("/fwd/k", None),
        ] {
            assert_eq!(origin_of(text), origin, "{text}");
        }
    }
}
