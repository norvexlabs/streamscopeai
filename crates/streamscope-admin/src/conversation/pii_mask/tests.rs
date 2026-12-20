use proptest::prelude::*;
use serde_json::json;

use super::*;

fn mask(v: &mut Value) -> bool {
    super::mask(v, &[7; 32])
}

/// Two calls stay two, and a result still names its call, where an id reads as
/// a national id.
#[test]
fn a_calls_id_stays_the_calls() {
    let mut v = json!([{ "id": "365174485" }, { "id": "412903377" }, { "tool_call_id": "365174485" }, { "id": "call_0" }]);
    assert!(!findings("id", "365174485").is_empty(), "the control");
    assert!(mask(&mut v));
    assert_eq!(left(&v), vec![]);
    assert_ne!(v[0]["id"], v[1]["id"]);
    assert_eq!((&v[0]["id"], &v[3]["id"]), (&v[2]["tool_call_id"], &json!("call_0")));

    // One that only some of the names make a phone number.
    let phone = "212-555-0143";
    assert!(findings("id", phone).is_empty() && !findings("tool_call_id", phone).is_empty(), "the control");
    let mut v = json!({ "id": phone, "tool_call_id": phone, "call_id": phone, "tool_use_id": phone });
    mask(&mut v);
    assert!(v.as_object().unwrap().values().all(|id| *id == v["id"] && id != phone), "{v}");
}

/// Every text of `v` with the key it stands under, as [`mask`] reads them.
fn texts(key: &str, v: &Value, written: bool, out: &mut Vec<(String, String)>) {
    match v {
        Value::String(s) => match serde_json::from_str::<Value>(s) {
            Ok(inner @ (Value::Object(_) | Value::Array(_))) => texts(key, &inner, true, out),
            _ => out.push((key.into(), s.clone())),
        },
        Value::Number(n) if written => out.push((key.into(), n.to_string())),
        Value::Array(items) => items.iter().for_each(|i| texts(key, i, written, out)),
        Value::Object(map) => map.iter().for_each(|(k, v)| {
            out.push((String::new(), k.clone()));
            texts(k, v, written || WRITTEN.contains(&k.as_str()), out);
        }),
        _ => {}
    }
}

fn left(v: &Value) -> Vec<(String, String)> {
    let mut all = Vec::new();
    texts("", v, false, &mut all);
    all.into_iter().filter(|(k, t)| !is_opaque(t) && !findings(k, t).is_empty()).collect()
}

const MAIL: &str = "dana@example.com";
const CARD: &str = "4111 1111 1111 1111";

#[test]
fn personal_data_is_masked_wherever_it_stands() {
    let mut v = json!({
        "content": format!("write to {MAIL} about card {CARD}"),
        "arguments": { "to": [MAIL], "card": 4111111111111111u64 },
        "result": format!("{{\"rows\":[{{\"mail\":\"{MAIL}\"}}]}}"),
        "by_mail": { MAIL: 1, "other@example.com": 2 },
    });
    // The control: the detector finds each of them before.
    assert!(left(&v).len() >= 6, "{:?}", left(&v));
    assert!(mask(&mut v));
    assert_eq!(left(&v), vec![]);
    let text = v.to_string();
    assert!(!text.contains("@example.com") && !text.contains("4111"), "{text}");
    assert_eq!(v["by_mail"].as_object().unwrap().len(), 2, "keys masked alike are both kept");
    assert!(v["content"].as_str().unwrap().starts_with("write to [REDACTED:"), "{text}");
    assert!(serde_json::from_str::<Value>(v["result"].as_str().unwrap()).is_ok(), "still a JSON document");
}

#[test]
fn ids_instants_and_counts_are_left() {
    let before = json!({
        "request_id": "01890000-1111-7222-8333-444455556666",
        "hash": "4".repeat(64),
        "timestamp": "2026-12-20T10:11:12.123456Z",
        "tokens": 12345678,
        // The size of a social security number, and the gateway's own.
        "summary": { "total_cache_read_tokens": 120000000u64, "duration_ms": 129600000u64 },
        "model": "gpt-5-2026-01-01",
        "content": "nothing personal",
    });
    let mut v = before.clone();
    assert!(!mask(&mut v));
    assert_eq!(v, before);
}

/// A phone number is too weak a sign alone: the word beside it decides, in
/// prose as under a key.
#[test]
fn a_key_says_what_its_value_is() {
    let phone = "212-555-0143";
    assert!(findings("", phone).is_empty() && !findings("", &format!("phone: {phone}")).is_empty(), "the control");
    let mut v = json!({ "phone": phone, "part": phone });
    assert!(mask(&mut v));
    assert_eq!(v, json!({ "phone": "[REDACTED:PHONE_NUMBER]", "part": phone }));
}

proptest! {
    /// The claim: nothing the detector finds is left, whatever surrounds it.
    /// Not claimed: that the detector finds all personal data.
    #[test]
    fn nothing_the_detector_finds_is_left(
        noise in proptest::collection::vec("[ -~é]{0,24}", 1..4),
        user in "[a-z]{1,8}", area in 100u32..665, group in 1u32..100, serial in 1u32..10000,
        key in "[a-z_]{1,10}",
    ) {
        let secrets = [format!("{user}@example.com"), format!("{area:03}-{group:02}-{serial:04}"), CARD.to_string(), "+33 6 12 34 56 78".into()];
        let text: String = noise.iter().enumerate().map(|(i, n)| format!("{n}{}", secrets[i % secrets.len()])).collect();
        let mut v = json!({ key.clone(): text, "list": secrets, "doc": json!({ key: secrets }).to_string() });
        mask(&mut v);
        prop_assert_eq!(left(&v), vec![]);
        prop_assert!(!v["list"].to_string().contains("@example.com"));
        // A second pass finds nothing to do.
        let again = v.clone();
        prop_assert!(!mask(&mut v));
        prop_assert_eq!(again, v);
    }
}
