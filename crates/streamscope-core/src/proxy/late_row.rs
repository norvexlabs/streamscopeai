//! The rows that wait for what the guardrail reads beside their request.
//!
//! A row is finished, charged and reported before it comes here; what is left
//! is to add what the guardrail found ([`Scan::write_on`]) and to send it. A
//! row that must wait does so on a task of its own (`audit_task_tracker`), so
//! neither the client's answer nor the endpoint's slot waits with it.
//!
//! INVARIANT: a turn's row leaves after its parent's. The ingest tells what a
//! turn added from its parent's row, once: a turn landing first counts its
//! whole history as new, for good. So a row whose parent is still here waits
//! for it, whether or not it has a scan of its own. A parent waits only for its
//! own scan and its own parent, both older: there is no cycle.
//!
//! A row carries its request's share of the request memory, and a client that
//! waits for nothing sends its next turn: behind a detector that does not
//! answer, rows would fill the budget. They have a quarter of it; when the
//! next finds no room there, all that wait leave with what is known. One that
//! would take more than half of that is not worth their findings: it waits only
//! where there is room for it, counted as the whole quarter at most, and
//! leaves alone otherwise — unless its parent waits: it cannot leave before it.

use std::sync::{Arc, Mutex};

use dashmap::DashMap;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::request_memory::WAITING_ROWS;
use super::{AppState, send_audit};
use crate::audit::AuditRecord;
use crate::memory_budget::{Hold, MemoryBudget};
use crate::pipeline::inbound_scan::Scan;

/// The rows waiting, and when they no longer may.
pub struct LateRows {
    /// By request; its sender is dropped once the row is sent.
    waiting: DashMap<uuid::Uuid, watch::Receiver<()>>,
    /// Cancelled when the process stops: a row then leaves with what is known.
    pub due: CancellationToken,
    /// What the rows waiting hold of the request memory.
    held: Arc<MemoryBudget>,
    /// Cancelled, and replaced, when `held` has no room for another.
    full: Mutex<CancellationToken>,
}

impl Default for LateRows {
    fn default() -> Self {
        Self::within(WAITING_ROWS.clone())
    }
}

impl LateRows {
    fn within(held: Arc<MemoryBudget>) -> Self {
        let due = CancellationToken::new();
        let full = Mutex::new(due.child_token());
        Self { waiting: DashMap::new(), due, held, full }
    }

    /// Room for a row that holds `bytes`, and when it must leave; `follows` when
    /// its parent's row waits, which must leave before it.
    fn room(&self, bytes: u64, follows: bool) -> (Hold, CancellationToken) {
        let mut full = self.full.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut hold = self.held.hold();
        let whole = self.held.limit_bytes();
        if !hold.grow_if_free(bytes.min(whole)) {
            if bytes > whole / 2 && !follows {
                let now = self.due.child_token();
                now.cancel();
                return (hold, now);
            }
            full.cancel();
            // The next ones wait again; this one leaves with the others.
            return (hold, std::mem::replace(&mut *full, self.due.child_token()));
        }
        (hold, full.clone())
    }
}

/// A row's place among the waiting ones, given up when dropped.
struct Waiting {
    rows: Arc<LateRows>,
    request: uuid::Uuid,
    _sent: watch::Sender<()>,
    _room: Hold,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.rows.waiting.remove(&self.request);
    }
}

/// Send a finished row, once what `scan` found is on it and its parent's is
/// sent. Nothing is awaited before a row that must wait is on its own task, so
/// a caller whose client leaves cannot take it along.
pub(crate) async fn send(state: &AppState, mut record: AuditRecord, scan: Option<Scan>) {
    let rows = &state.late_rows;
    let parent = record.parent_request_id.and_then(|p| rows.waiting.get(&p).map(|r| r.value().clone()));
    let request = record.request_id;
    if parent.is_none() && scan.as_ref().is_none_or(Scan::is_done) {
        if let Some(scan) = scan {
            scan.write_on(&mut record, state.proxy_stats.as_ref(), &rows.due).await;
        }
        send_audit(&state.audit_tx, record, &request.to_string()).await;
        return;
    }
    let held = record.request_memory.as_ref().map_or(0, |share| share.0.held_bytes());
    // Before its place is seen: a row that follows this one sends it away too.
    let (room, leave) = rows.room(held, parent.is_some());
    let (sent, waiting) = watch::channel(());
    rows.waiting.insert(request, waiting);
    let place = Waiting { rows: rows.clone(), request, _sent: sent, _room: room };
    let (stats, audit_tx) = (state.proxy_stats.clone(), state.audit_tx.clone());
    state.audit_task_tracker.spawn(async move {
        if let Some(scan) = scan {
            scan.write_on(&mut record, stats.as_ref(), &leave).await;
        }
        if let Some(mut parent) = parent {
            // Ends when the parent's place is dropped, its row sent or lost.
            while parent.changed().await.is_ok() {}
        }
        send_audit(&audit_tx, record, &request.to_string()).await;
        drop(place);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditBadge, AuditReceiver};
    use crate::pipeline::inbound_scan::{InboundScan, Outcome};
    use crate::proxy::pending_row::tests::state;

    fn record(parent: Option<uuid::Uuid>) -> AuditRecord {
        let id = uuid::Uuid::new_v4();
        let error = crate::error::AppError::Internal("x".to_string());
        let mut record = AuditRecord::error_record(id, crate::ids::UserId::new(id), crate::config::TenantId::from_credential(id), crate::ids::WorkspaceId::new(id), None, crate::pricing::Currency::USD, &error);
        record.badges.clear();
        record.parent_request_id = parent;
        record
    }

    /// A scan that ends when told to, or dies when its sender is dropped.
    async fn held() -> (tokio::sync::oneshot::Sender<()>, Option<Scan>) {
        let (tell, told) = tokio::sync::oneshot::channel();
        let scan = InboundScan::start(crate::pipeline::inbound_scan::Room::of(&[&crate::memory_budget::MemoryBudget::exactly(1 << 20)], 1), Vec::new(), async move {
            told.await.expect("told");
            let badge = AuditBadge::GuardrailError { reason: "found".to_string(), withheld: false };
            Outcome { badges: vec![badge], ..Default::default() }
        })
        .await;
        (tell, scan.take())
    }

    fn reasons(record: &AuditRecord) -> Vec<&str> {
        let mut reasons = Vec::new();
        for badge in &record.badges {
            if let AuditBadge::GuardrailError { reason, .. } = badge {
                reasons.push(reason.as_str());
            }
        }
        reasons
    }

    async fn next(rx: &mut AuditReceiver<AuditRecord>) -> AuditRecord {
        tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.expect("a row").expect("open")
    }

    #[tokio::test]
    async fn a_row_waits_for_its_scan_on_a_task_that_is_counted() {
        let (state, mut rx) = state(8);
        send(&state, record(None), None).await;
        assert_eq!((reasons(&next(&mut rx).await).len(), state.audit_task_tracker.len()), (0, 0));
        let (tell, scan) = held().await;
        send(&state, record(None), scan).await;
        assert_eq!(state.audit_task_tracker.len(), 1, "shutdown waits for it");
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err(), "sent before its verdict");
        tell.send(()).unwrap();
        assert_eq!(reasons(&next(&mut rx).await), ["found"]);
        state.audit_task_tracker.close();
        state.audit_task_tracker.wait().await;
        assert!(rx.try_recv().is_err() && state.late_rows.waiting.is_empty());
    }

    /// The row waits for its answer's calls to be judged, and says of each why
    /// not when it must leave first or there is no memory. Never a row without them.
    #[tokio::test]
    async fn a_row_carries_a_verdict_for_each_call_whenever_it_leaves() {
        use crate::decision::NoReading;
        use crate::guardrail::call_check::{CallCheck, ProposedCall};
        use crate::guardrail::question::testing::Scripted;
        use crate::guardrail::{settings::fixture, CheckKind, CheckMode, Checkpoint, GuardrailFailMode, Unchecked};
        use crate::pipeline::inbound_scan::Judging;
        use crate::proxy::decide::Undecided;
        let on = [(CheckKind::Question(uuid::Uuid::from_u128(1)), Checkpoint::ToolCalls, CheckMode::Observe, GuardrailFailMode::Open)];
        let check: CallCheck = fixture::only(&fixture::at("http://m.test"), &on).tool_calls().unwrap();
        // The model says nothing for a while, then that it had no time.
        let model = Scripted::after(std::time::Duration::from_millis(700), |_, _, _| Err(Undecided::NoAnswer(NoReading::Late)));
        let reader = model.reader(crate::config::TenantId::from_credential(uuid::Uuid::new_v4()), crate::ids::UserId::new(uuid::Uuid::new_v4()));
        let room = crate::memory_budget::MemoryBudget::exactly(1 << 20);
        let start = |budget: &crate::memory_budget::MemoryBudget| {
            let call = ProposedCall { index: 0, id: "c".into(), tool: "bash".into(), arguments: "{}".into(), incomplete: false };
            Scan::judging(None, Judging::start(&[budget], check.clone(), reader.clone(), Some("Fix it.".into()), vec![call]))
        };
        let (state, mut rx) = state(8);
        // The row waits for the model.
        let began = std::time::Instant::now();
        send(&state, record(None), Some(start(&room))).await;
        assert!(began.elapsed() < std::time::Duration::from_millis(500), "whoever sends it does not wait");
        assert!(rx.try_recv().is_err());
        let row = next(&mut rx).await;
        assert_eq!(row.detector_results.all().iter().map(|v| v.unchecked).collect::<Vec<_>>(), [Some(Unchecked::Timeout)]);
        assert!(row.badges.is_empty(), "it is no finding of the guardrail's");
        assert_eq!(room.held_bytes(), 0, "its texts' memory is given back");
        // No memory: at once, on this task.
        let full = crate::memory_budget::MemoryBudget::exactly(1);
        let mut taken = full.hold();
        assert!(taken.grow_if_free(1));
        send(&state, record(None), Some(start(&full))).await;
        assert_eq!(rx.try_recv().unwrap().detector_results.all()[0].unchecked, Some(Unchecked::Busy));
        // The row must leave.
        send(&state, record(None), Some(start(&room))).await;
        tokio::task::yield_now().await;
        state.late_rows.due.cancel();
        assert_eq!(next(&mut rx).await.detector_results.all()[0].unchecked, Some(Unchecked::Busy));
    }

    #[tokio::test]
    async fn a_row_leaves_after_its_parents() {
        let (state, mut rx) = state(8);
        let first = record(None);
        let second = record(Some(first.request_id));
        let third = record(Some(second.request_id));
        let ids = [first.request_id, second.request_id, third.request_id];
        let (tell, scan) = held().await;
        send(&state, first, scan).await;
        let (tell_second, scan) = held().await;
        send(&state, second, scan).await;
        send(&state, third, None).await;
        tell_second.send(()).unwrap();
        // Another conversation's row does not wait.
        let other = record(None);
        let id = other.request_id;
        send(&state, other, None).await;
        assert_eq!(next(&mut rx).await.request_id, id);
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(rx.try_recv().is_err(), "a child before its parent");
        // A reading that died says so, and frees the ones behind it.
        drop(tell);
        let mut sent = Vec::new();
        for _ in 0..3 {
            sent.push(next(&mut rx).await);
        }
        assert_eq!(sent.iter().map(|r| r.request_id).collect::<Vec<_>>(), ids);
        assert_eq!(reasons(&sent[0]), ["transport"]);
        assert_eq!(reasons(&sent[1]), ["found"]);
    }

    #[tokio::test]
    async fn a_row_leaves_with_what_is_known_when_the_process_stops() {
        #[derive(Default)]
        struct Scans(Mutex<Vec<bool>>);
        impl crate::proxy::ProxyStatsTrait for Scans {
            fn inc_errors(&self) {}
            fn inc_active_streams(&self) {}
            fn dec_active_streams(&self) {}
            fn inc_http2(&self) {}
            fn inc_http11(&self) {}
            fn record_guardrail_scan(&self, _: std::time::Duration, read: bool) {
                self.0.lock().unwrap().push(read);
            }
        }
        let scans = Arc::new(Scans::default());
        let (state, mut rx) = state(8);
        let state = AppState { proxy_stats: scans.clone(), ..Arc::into_inner(state).unwrap() };
        let (_tell, scan) = held().await;
        send(&state, record(None), scan).await;
        state.late_rows.due.cancel();
        assert_eq!(reasons(&next(&mut rx).await), ["timeout"]);
        assert_eq!(*scans.0.lock().unwrap(), [false], "counted as unread");
    }

    /// Behind a detector that does not answer, the rows waiting hold their
    /// share and no more: the one that finds no room sends them all.
    #[tokio::test]
    async fn rows_that_wait_leave_when_they_hold_too_much() {
        let (state, mut rx) = state(8);
        let state = AppState { late_rows: Arc::new(LateRows::within(Arc::new(MemoryBudget::exactly(10 << 10)))), ..Arc::into_inner(state).unwrap() };
        let memory = MemoryBudget::exactly(1 << 20);
        let of = |kib: u64| {
            let mut hold = memory.hold();
            hold.grow_to(kib << 10).unwrap();
            AuditRecord { request_memory: Some(crate::proxy::request_memory::shared(hold, None)), ..record(None) }
        };
        let mut scans = Vec::new();
        for _ in 0..2 {
            let (tell, scan) = held().await;
            scans.push(tell);
            send(&state, of(4), scan).await;
        }
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err(), "there is room for two");
        let (_tell, scan) = held().await;
        send(&state, of(4), scan).await;
        for _ in 0..3 {
            assert_eq!(reasons(&next(&mut rx).await), ["timeout"]);
        }
        assert_eq!(memory.held_bytes(), 0);
        // The next one waits as any did.
        let (tell, scan) = held().await;
        send(&state, of(4), scan).await;
        tell.send(()).unwrap();
        assert_eq!(reasons(&next(&mut rx).await), ["found"]);

        // One larger than all of them may hold leaves alone while others wait,
        // and waits when there is none.
        let (tell, scan) = held().await;
        send(&state, of(4), scan).await;
        let (_never, scan) = held().await;
        send(&state, of(64), scan).await;
        assert_eq!(reasons(&next(&mut rx).await), ["timeout"]);
        assert!(rx.try_recv().is_err(), "the other still waits");
        tell.send(()).unwrap();
        assert_eq!(reasons(&next(&mut rx).await), ["found"]);
        while !state.late_rows.waiting.is_empty() {
            tokio::task::yield_now().await;
        }
        let (tell, scan) = held().await;
        send(&state, of(64), scan).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(rx.try_recv().is_err(), "it waits");
        tell.send(()).unwrap();
        assert_eq!(reasons(&next(&mut rx).await), ["found"]);

        // One whose parent waits takes the others with it: it cannot leave first.
        while !state.late_rows.waiting.is_empty() {
            tokio::task::yield_now().await;
        }
        let (_never, scan) = held().await;
        let parent = of(8);
        let child = AuditRecord { parent_request_id: Some(parent.request_id), ..of(8) };
        let ids = [parent.request_id, child.request_id];
        send(&state, parent, scan).await;
        let (_never, scan) = held().await;
        send(&state, child, scan).await;
        for id in ids {
            let row = next(&mut rx).await;
            assert_eq!((row.request_id, reasons(&row)), (id, vec!["timeout"]));
        }
    }
}
