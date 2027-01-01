//! The requests of a conversation that got no answer, in its timeline: a limit,
//! a budget or a policy refused them, or no provider served them. None is a
//! turn: each is a row of the audit log that names the conversation it was sent
//! in.

use super::ConversationEvent;
use crate::audit_store::timeline::UnansweredRow;

/// `events` with `rows` (oldest first) in it, each before the first turn that
/// ended at its time or later, and after the last turn when none did. What
/// introduces that turn (its time gap, a compaction, a context reset) stays next
/// to it. Rows that follow one another with no turn between them and say the same
/// thing are one event.
pub(crate) fn place(events: Vec<ConversationEvent>, rows: Vec<UnansweredRow>) -> Vec<ConversationEvent> {
    let mut placed: Vec<ConversationEvent> = Vec::with_capacity(events.len() + rows.len());
    let mut rows = rows.into_iter().peekable();
    let mut turn_before = None;
    for event in events {
        if let ConversationEvent::TurnBoundary { turn, timestamp: Some(at), .. } = &event
            && let Ok(at) = chrono::DateTime::parse_from_rfc3339(at)
        {
            let due = grouped(std::iter::from_fn(|| rows.next_if(|r| r.timestamp <= at)), turn_before);
            let introduced = placed.iter().rev().take_while(|e| introduces_a_turn(e)).count();
            let here = placed.len() - introduced;
            placed.splice(here..here, due);
            turn_before = Some(*turn);
        }
        placed.push(event);
    }
    placed.extend(grouped(rows, turn_before));
    placed
}

fn introduces_a_turn(event: &ConversationEvent) -> bool {
    matches!(event, ConversationEvent::TimeGap { .. } | ConversationEvent::Compaction { .. } | ConversationEvent::ContextReset { .. })
}

/// One event for each run of `rows` that say the same thing.
fn grouped(rows: impl Iterator<Item = UnansweredRow>, turn: Option<i32>) -> Vec<ConversationEvent> {
    let mut runs: Vec<Vec<UnansweredRow>> = Vec::new();
    for row in rows {
        match runs.last_mut() {
            Some(run) if run.last().is_some_and(|last| last.says_the_same(&row)) => run.push(row),
            _ => runs.push(vec![row]),
        }
    }
    runs.into_iter().filter_map(|run| event_of(run, turn)).collect()
}

fn event_of(run: Vec<UnansweredRow>, turn: Option<i32>) -> Option<ConversationEvent> {
    let request_ids = run.iter().map(|r| r.request_id).collect();
    let until = (run.len() > 1).then(|| run.last().map(|r| r.timestamp.to_rfc3339())).flatten();
    let first = run.into_iter().next()?;
    Some(ConversationEvent::UnansweredRequest {
        request_ids,
        timestamp: first.timestamp.to_rfc3339(),
        until,
        error_category: first.error_category,
        status_code: first.status_code,
        error_detail: first.error_detail,
        model_requested: Some(first.model_requested).filter(|m| !m.is_empty()),
        turn,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::DateTime;
    use uuid::Uuid;

    fn row(secs: i64, category: &str) -> UnansweredRow {
        UnansweredRow {
            request_id: Uuid::from_u128(u128::try_from(secs).expect("a positive time")),
            timestamp: DateTime::from_timestamp(secs, 0).expect("an instant"),
            error_category: category.into(),
            status_code: Some(429),
            error_detail: Some("over".into()),
            model_requested: "m".into(),
        }
    }

    fn boundary(turn: i32, secs: i64) -> ConversationEvent {
        let at = DateTime::from_timestamp(secs, 0).expect("an instant").to_rfc3339();
        ConversationEvent::TurnBoundary { turn, timestamp: Some(at), metadata: None }
    }

    fn gap(before_turn: i32) -> ConversationEvent {
        ConversationEvent::TimeGap { gap_ms: 5_000, before_turn }
    }

    /// The timeline in short: `t1` a turn, `gap`, `reset`, and an unanswered
    /// request as its category, how many, and the turn before it.
    fn told(events: &[ConversationEvent]) -> Vec<String> {
        events
            .iter()
            .map(|e| match e {
                ConversationEvent::TurnBoundary { turn, .. } => format!("t{turn}"),
                ConversationEvent::TimeGap { .. } => "gap".into(),
                ConversationEvent::ContextReset { .. } => "reset".into(),
                ConversationEvent::UnansweredRequest { error_category, request_ids, turn, .. } => {
                    let after = turn.map_or("none".into(), |t| t.to_string());
                    format!("{error_category} x{} after {after}", request_ids.len())
                }
                _ => "other".into(),
            })
            .collect()
    }

    #[test]
    fn a_request_stands_between_the_turns_it_was_sent_between() {
        let events = vec![boundary(0, 100), boundary(1, 200)];
        let rows = vec![row(50, "auth"), row(150, "rate_limit"), row(250, "budget_exceeded")];
        assert_eq!(
            told(&place(events, rows)),
            ["auth x1 after none", "t0", "rate_limit x1 after 0", "t1", "budget_exceeded x1 after 1"]
        );
    }

    #[test]
    fn one_at_the_very_time_of_a_turn_stands_before_it_and_one_just_after_does_not() {
        let events = || vec![boundary(1, 100)];
        assert_eq!(told(&place(events(), vec![row(100, "auth")])), ["auth x1 after none", "t1"]);
        assert_eq!(told(&place(events(), vec![row(101, "auth")])), ["t1", "auth x1 after 1"]);
    }

    #[test]
    fn what_introduces_a_turn_stays_next_to_it() {
        let events = vec![boundary(1, 100), gap(2), ConversationEvent::ContextReset { turn: 2, message_count: 1 }, boundary(2, 200)];
        assert_eq!(told(&place(events, vec![row(150, "rate_limit")])), ["t1", "rate_limit x1 after 1", "gap", "reset", "t2"]);
    }

    #[test]
    fn repeats_are_one_event_with_every_request_and_both_times() {
        let placed = place(vec![boundary(1, 100)], vec![row(110, "rate_limit"), row(120, "rate_limit"), row(130, "rate_limit")]);
        assert_eq!(told(&placed), ["t1", "rate_limit x3 after 1"]);
        let ConversationEvent::UnansweredRequest { request_ids, timestamp, until, .. } = &placed[1] else {
            panic!("an unanswered request");
        };
        assert_eq!(request_ids.iter().map(|id| id.as_u128()).collect::<Vec<_>>(), [110, 120, 130]);
        assert_eq!(timestamp, "1970-01-01T00:01:50+00:00");
        assert_eq!(until.as_deref(), Some("1970-01-01T00:02:10+00:00"));
        // One alone has one time.
        let alone = place(Vec::new(), vec![row(110, "rate_limit")]);
        std::assert_matches!(&alone[0], ConversationEvent::UnansweredRequest { until: None, .. });
    }

    #[test]
    fn a_turn_or_another_reason_ends_a_group() {
        let across = place(vec![boundary(1, 100)], vec![row(90, "rate_limit"), row(110, "rate_limit")]);
        assert_eq!(told(&across), ["rate_limit x1 after none", "t1", "rate_limit x1 after 1"]);
        let other = |change: fn(&mut UnansweredRow)| {
            let mut second = row(120, "rate_limit");
            change(&mut second);
            place(Vec::new(), vec![row(110, "rate_limit"), second]).len()
        };
        assert_eq!(other(|_| ()), 1, "the same thing said twice");
        assert_eq!(other(|r| r.error_category = "capacity".into()), 2);
        assert_eq!(other(|r| r.status_code = Some(503)), 2);
        assert_eq!(other(|r| r.error_detail = None), 2);
        assert_eq!(other(|r| r.model_requested = "n".into()), 2);
        let between = place(Vec::new(), vec![row(1, "rate_limit"), row(2, "capacity"), row(3, "rate_limit")]);
        assert_eq!(told(&between), ["rate_limit x1 after none", "capacity x1 after none", "rate_limit x1 after none"]);
    }

    #[test]
    fn a_timeline_with_none_is_unchanged() {
        let events = vec![boundary(1, 100), gap(2), boundary(2, 200)];
        assert_eq!(told(&place(events, Vec::new())), ["t1", "gap", "t2"]);
    }
}
