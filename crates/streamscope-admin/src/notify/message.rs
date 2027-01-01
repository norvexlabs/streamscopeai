//! What a channel is sent, in its own format.
//!
//! A notification's text holds names other people chose (a key, a server, a
//! workspace). Each format therefore escapes it: a name never mentions a whole
//! channel, never makes a link and never loads an image.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

/// The most notifications one message lists. The rest are counted.
pub const LISTED: usize = 20;
/// The most characters of a title and of a summary in a chat message: with
/// [`LISTED`] of them a message stays under the limits of both products.
const TITLE_CHARS: usize = 150;
const SUMMARY_CHARS: usize = 400;
/// The most characters of a chat message. Slack cuts a longer text.
const MESSAGE_CHARS: usize = 3800;

/// What a channel is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// A Slack incoming webhook.
    Slack,
    /// A Mattermost incoming webhook.
    Mattermost,
    /// Any address that takes a signed JSON message.
    Webhook,
}

impl ChannelKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Mattermost => "mattermost",
            Self::Webhook => "webhook",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Slack, Self::Mattermost, Self::Webhook].into_iter().find(|v| v.as_str() == s)
    }
}

/// One notification, as a message carries it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Notice {
    pub id: Uuid,
    pub kind: String,
    pub severity: i16,
    pub title: String,
    pub summary: String,
    pub workspace_id: Option<Uuid>,
    pub target_kind: Option<String>,
    pub target_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

impl Notice {
    /// The text that may leave the console. An expert's note is written by a
    /// model about a conversation and can repeat it, so it stays behind the
    /// console's sign-in.
    fn summary(&self) -> &str {
        match self.kind.as_str() {
            "session_major_alert" => "Open the session to read what was found.",
            _ => &self.summary,
        }
    }

    /// The page it is about, under the console's address for the organisation.
    fn url(&self, console: Option<&str>) -> Option<String> {
        let base = console?;
        let path = match (self.kind.as_str(), self.target_kind.as_deref(), self.target_id) {
            ("access_requested", ..) => "/access-requests".to_string(),
            (_, Some("session"), Some(id)) => format!("/sessions/{id}"),
            (_, Some("workspace"), Some(id)) => format!("/workspaces/{id}"),
            (_, Some("api_key" | "automation_key" | "user"), _) => "/users".to_string(),
            ("credential_expiring", Some("upstream_server"), Some(id)) => format!("/gateways/llm/servers/{id}"),
            (_, Some("upstream_server"), _) => "/gateways/llm".to_string(),
            (_, Some("mcp_upstream_server"), _) => "/gateways/mcp?tab=upstream-servers".to_string(),
            (_, Some("guardrail"), _) => "/dashboard/guardrail".to_string(),
            (_, Some("agent_experts" | "expert_questions"), _) => "/experts?tab=experts".to_string(),
            (_, Some("tenant"), _) => "/settings?tab=budget".to_string(),
            _ => "/dashboard".to_string(),
        };
        Some(format!("{base}{path}"))
    }

    fn severity_word(&self) -> &'static str {
        match self.severity {
            2.. => "critical",
            1 => "warning",
            _ => "info",
        }
    }
}

/// `text` on one line, at most `max` characters.
fn one_line(text: &str, max: usize) -> String {
    let mut words = String::new();
    for word in text.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()) {
        if !words.is_empty() {
            words.push(' ');
        }
        words.push_str(word);
    }
    if words.chars().count() <= max {
        return words;
    }
    words.chars().take(max.saturating_sub(1)).chain(['…']).collect()
}

/// A character with no width: it splits what a product would read as one word.
const SPLIT: char = '\u{200B}';

/// `text` with no address and no emoji name that a product makes one of by
/// itself: a host (`example.com`, `www1.example.com`) is split before its dots,
/// a scheme and a `:name:` after their colon. A number keeps its dot.
fn unlinked(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for word in text.split_inclusive(char::is_whitespace) {
        let host = word.contains(char::is_alphabetic);
        let mut chars = word.chars().peekable();
        while let Some(c) = chars.next() {
            let followed = chars.peek().is_some_and(|n| !n.is_whitespace());
            if c == '.' && host && followed {
                out.push(SPLIT);
            }
            out.push(c);
            if c == ':' && followed {
                out.push(SPLIT);
            }
        }
    }
    out
}

/// Slack's three control characters: a mention needs a `<`, and a link that or
/// an address.
fn slack_text(text: &str) -> String {
    unlinked(text).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Markdown made plain. Mattermost shows the backslash before a character it
/// has no escape for, and reads some even when escaped (`@channel`, `~channel`,
/// `#tag`): those are split from what follows. A `$` opens a formula, escaped or
/// split, but not as an entity. The first character starts a line, where `- ` or
/// `1. ` would be a list.
fn mattermost_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    out.push(SPLIT);
    for c in unlinked(text).chars() {
        match c {
            '$' => out.push_str("&#36;"),
            '@' | '<' | '&' | '\\' => out.extend([c, SPLIT]),
            '~' | '#' => out.extend(['\\', c, SPLIT]),
            '`' | '*' | '_' | '[' | ']' | '(' | ')' | '!' | '|' | '>' => out.extend(['\\', c]),
            _ => out.push(c),
        }
    }
    out
}

/// One chat line of `notice`.
fn chat_line(kind: ChannelKind, notice: &Notice, console: Option<&str>) -> String {
    let title = one_line(&notice.title, TITLE_CHARS);
    let summary = one_line(notice.summary(), SUMMARY_CHARS);
    let mark = match notice.severity {
        2.. => ":red_circle:",
        1 => ":warning:",
        _ => ":information_source:",
    };
    let url = notice.url(console);
    if kind == ChannelKind::Slack {
        let link = url.map(|u| format!(" <{}|Open>", u.replace('&', "&amp;"))).unwrap_or_default();
        return format!("{mark} *{}*\n{}{link}", slack_text(&title), slack_text(&summary));
    }
    let link = url.map(|u| format!(" [Open](<{u}>)")).unwrap_or_default();
    format!("{mark} **{}**\n{}{link}", mattermost_text(&title), mattermost_text(&summary))
}

/// The body of one message for `notices`, the most serious first. `at` is when
/// it is sent.
pub fn body(kind: ChannelKind, notices: &[Notice], console: Option<&str>, at: DateTime<Utc>) -> serde_json::Value {
    let mut notices: Vec<&Notice> = notices.iter().collect();
    notices.sort_by_key(|n| (std::cmp::Reverse(n.severity), n.created_at, n.id));
    if kind == ChannelKind::Webhook {
        let listed: Vec<_> = notices
            .iter()
            .map(|n| {
                json!({
                    "id": n.id,
                    "kind": n.kind,
                    "severity": n.severity_word(),
                    "title": n.title,
                    "summary": n.summary(),
                    "workspace_id": n.workspace_id,
                    "url": n.url(console),
                    "created_at": n.created_at.to_rfc3339_opts(SecondsFormat::Secs, true),
                })
            })
            .collect();
        return json!({
            "type": "notifications",
            "timestamp": at.to_rfc3339_opts(SecondsFormat::Secs, true),
            "data": { "notifications": listed },
        });
    }
    let mut text = String::new();
    if notices.len() > 1 {
        text.push_str(&format!("{} notifications\n", notices.len()));
    }
    let mut left = notices.len();
    for notice in notices.iter().take(LISTED) {
        let line = chat_line(kind, notice, console);
        // The first is always listed; it fits by its own limits.
        if left < notices.len() && text.chars().count() + line.chars().count() > MESSAGE_CHARS {
            break;
        }
        text.push_str(&line);
        text.push('\n');
        left -= 1;
    }
    if left > 0 {
        text.push_str(&format!("…and {left} more in the console."));
    }
    let mut body = json!({ "text": text.trim_end() });
    if kind == ChannelKind::Slack {
        // The console's own links are behind a sign-in: a preview shows nothing.
        (body["unfurl_links"], body["unfurl_media"]) = (false.into(), false.into());
    }
    body
}

/// The message **Send a test** sends.
pub fn test_notice(now: DateTime<Utc>) -> Notice {
    Notice {
        id: Uuid::new_v4(),
        kind: "test".to_string(),
        severity: 0,
        title: "Test from Streamscope".to_string(),
        summary: "This channel can receive notifications.".to_string(),
        workspace_id: None,
        target_kind: None,
        target_id: None,
        created_at: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn notice(title: &str, summary: &str) -> Notice {
        Notice { title: title.into(), summary: summary.into(), kind: "upstream_unhealthy".into(), severity: 1, ..test_notice(DateTime::UNIX_EPOCH) }
    }

    fn text(kind: ChannelKind, notices: &[Notice]) -> String {
        body(kind, notices, Some("https://ai.example.com/t/acme"), DateTime::UNIX_EPOCH)["text"].as_str().expect("a text").to_string()
    }

    proptest! {
        /// Nobody is mentioned by a name and no name is a link: Slack's need a `<`
        /// of the text's own or an address, Mattermost's a letter right after an
        /// `@`, or an address.
        /// Not claimed: that the text looks the same as in the console.
        #[test]
        fn a_name_mentions_nobody(name in r"([ -~\n<>&@!|\[\]()]|https?://|[wW]{3}[0-9]{0,3}\.|[a-z]{2,6}\.(com|io)/|:[a-z]+:){0,30}", words in ".{0,80}") {
            let n = [notice(&name, &words)];
            let slack = text(ChannelKind::Slack, &n);
            let ours = " <https://ai.example.com/t/acme/dashboard|Open>";
            prop_assert_eq!(slack.matches(ours).count(), 1);
            let theirs = slack.replace(ours, "");
            prop_assert!(!theirs.contains(['<', '>']) && !is_address(&theirs), "{}", slack);
            let mattermost = text(ChannelKind::Mattermost, &n);
            prop_assert!(!is_address(&mattermost.replace(" [Open](<https://ai.example.com/t/acme/dashboard>)", "")), "{}", mattermost);
            let mut after_at = mattermost.split('@').skip(1);
            prop_assert!(after_at.all(|rest| rest.starts_with('\u{200B}')), "{}", mattermost);
        }

        /// Every message fits, whatever waits.
        #[test]
        fn a_message_is_bounded(count in 1usize..80, name in ".{0,400}") {
            let many = vec![notice(&name, &name.repeat(3)); count];
            for kind in [ChannelKind::Slack, ChannelKind::Mattermost] {
                prop_assert!(text(kind, &many).chars().count() <= MESSAGE_CHARS + 100);
            }
        }
    }

    /// An address or an emoji name of the text's own, as either product finds
    /// one: a scheme, a dot between a letter and a letter or a digit, `:name:`.
    fn is_address(text: &str) -> bool {
        let chars: Vec<char> = text.replacen(":red_circle:", "", 1).replacen(":warning:", "", 1).chars().collect();
        text.contains("://")
            || chars.windows(3).any(|w| w[1] == '.' && w[0].is_alphanumeric() && w[2].is_alphabetic())
            || chars.windows(2).any(|w| w[0] == ':' && w[1].is_alphanumeric())
    }

    #[test]
    fn an_address_in_a_name_is_no_link_and_nothing_is_previewed() {
        let n = [notice("https://evil.example/a.png", "see WWW.evil.example")];
        let slack = text(ChannelKind::Slack, &n);
        assert!(slack.contains("https:\u{200B}//evil\u{200B}.example/a\u{200B}.png") && slack.contains("WWW\u{200B}.evil\u{200B}.example"), "{slack}");
        // The positive control: the console's own link is whole.
        assert!(slack.contains("<https://ai.example.com/t/acme/dashboard|Open>"), "{slack}");
        let sent = body(ChannelKind::Slack, &n, None, DateTime::UNIX_EPOCH);
        assert_eq!((&sent["unfurl_links"], &sent["unfurl_media"]), (&json!(false), &json!(false)));
    }

    /// What a Mattermost server was seen to show as written.
    #[test]
    fn a_name_reads_as_it_was_written_in_mattermost() {
        for (name, sent) in [
            ("Guardrail: pii", "\u{200B}Guardrail: pii"),
            ("12.50 of 80.00 EUR.", "\u{200B}12.50 of 80.00 EUR."),
            ("www1.evil.com", "\u{200B}www1\u{200B}.evil\u{200B}.com"),
            ("(evil.com/login)", "\u{200B}\\(evil\u{200B}.com/login\\)"),
            (":smile:", "\u{200B}:\u{200B}smile:"),
            ("~alerts #tag", "\u{200B}\\~\u{200B}alerts \\#\u{200B}tag"),
            ("$x$", "\u{200B}&#36;x&#36;"),
            ("R&D", "\u{200B}R&\u{200B}D"),
            ("a\\b", "\u{200B}a\\\u{200B}b"),
        ] {
            assert_eq!(mattermost_text(name), sent, "{name}");
        }
    }

    #[test]
    fn a_known_mention_is_plain_text() {
        let n = [notice("key <!channel> @channel", "[x](https://evil.example) ![i](https://evil.example/i.png)")];
        assert!(text(ChannelKind::Slack, &n).contains("key &lt;!channel&gt; @channel"));
        let m = text(ChannelKind::Mattermost, &n);
        assert!(m.contains("@\u{200B}channel") && !m.contains("](https") && !m.contains("!["), "{m}");
    }

    /// What an expert wrote about a conversation never leaves, in any format.
    #[test]
    fn an_experts_note_stays_in_the_console() {
        let id = Uuid::from_u128(7);
        let n = [Notice { kind: "session_major_alert".into(), severity: 2, target_kind: Some("session".into()), target_id: Some(id), ..notice("Major alert: security", "SECRET words") }];
        for kind in [ChannelKind::Slack, ChannelKind::Mattermost, ChannelKind::Webhook] {
            let sent = body(kind, &n, Some("https://ai.example.com/t/acme"), DateTime::UNIX_EPOCH).to_string();
            assert!(!sent.contains("SECRET") && sent.contains("Major alert"), "{sent}");
            assert!(sent.contains(&format!("https://ai.example.com/t/acme/sessions/{id}")), "{sent}");
        }
        assert!(body(ChannelKind::Webhook, &[notice("t", "kept")], None, DateTime::UNIX_EPOCH).to_string().contains("kept"));
    }

    #[test]
    fn a_burst_is_one_message_that_counts_what_it_does_not_list() {
        let many: Vec<Notice> = (0..LISTED + 5).map(|i| notice(&format!("server {i}"), "down")).collect();
        let sent = text(ChannelKind::Slack, &many);
        assert!(sent.starts_with("25 notifications\n") && sent.ends_with("…and 5 more in the console."), "{sent}");
        assert!(!text(ChannelKind::Slack, &many[..1]).contains("notifications"));
        assert!(!text(ChannelKind::Slack, &many[..LISTED]).contains("more in the console"));
        // A webhook gets them all.
        let all = body(ChannelKind::Webhook, &many, None, DateTime::UNIX_EPOCH);
        assert_eq!(all["data"]["notifications"].as_array().map(Vec::len), Some(LISTED + 5));
    }

    #[test]
    fn the_most_serious_comes_first() {
        let n = [notice("small", "x"), Notice { severity: 2, ..notice("big", "x") }];
        let sent = text(ChannelKind::Slack, &n);
        assert!(sent.find("big") < sent.find("small"), "{sent}");
    }
}
