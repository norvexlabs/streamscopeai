//! What a request's checks come to, in two words: how serious it is, and
//! whether something was stopped for it.
//!
//! [`Signal::of`] is the one place that decides it, from what the checks
//! recorded. It is stamped on the audit row when the row is stored; a list, a
//! filter and a count read the stamp and never decide it again.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::badge::{AlertLevel, AuditBadge, GuardrailAction, Phase};
use crate::guardrail::{ExpertAction, ExpertResult, GuardrailCategory};

/// How serious a finding is. The names are stored: append only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingLevel {
    #[default]
    Minor,
    Major,
}

impl From<FindingLevel> for AlertLevel {
    fn from(level: FindingLevel) -> Self {
        match level {
            FindingLevel::Minor => Self::Minor,
            FindingLevel::Major => Self::Major,
        }
    }
}

impl FindingLevel {
    /// How serious it is that a detector found `category`.
    pub fn of_category(category: GuardrailCategory) -> Self {
        match category {
            GuardrailCategory::Pii => Self::Minor,
            GuardrailCategory::PromptInjection | GuardrailCategory::Jailbreak | GuardrailCategory::Policy => Self::Major,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minor => "minor",
            Self::Major => "major",
        }
    }

    pub fn named(name: &str) -> Option<Self> {
        [Self::Minor, Self::Major].into_iter().find(|level| level.as_str() == name)
    }
}

/// The most serious thing the checks of one request found. The order is by
/// level, then by whether it was stopped: something major that went on is not
/// hidden behind something minor that did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
pub struct Signal {
    pub level: FindingLevel,
    /// Refused, replaced or masked; else only recorded.
    pub blocked: bool,
}

impl Signal {
    /// As it is stored: 1 to 4 in the type's own order, so the worst of several
    /// is the greatest.
    pub fn rank(self) -> i16 {
        match (self.level, self.blocked) {
            (FindingLevel::Minor, false) => 1,
            (FindingLevel::Minor, true) => 2,
            (FindingLevel::Major, false) => 3,
            (FindingLevel::Major, true) => 4,
        }
    }

    /// What `rank` stands for; `None` for a number no signal has.
    pub fn ranked(rank: i16) -> Option<Self> {
        Self::ALL.into_iter().find(|signal| signal.rank() == rank)
    }

    pub const ALL: [Self; 4] = [
        Self { level: FindingLevel::Minor, blocked: false },
        Self { level: FindingLevel::Minor, blocked: true },
        Self { level: FindingLevel::Major, blocked: false },
        Self { level: FindingLevel::Major, blocked: true },
    ];

    /// `None`: nothing was found, and nothing was stopped. A check that could
    /// not read something is no finding, unless the text was withheld for it.
    /// `turn`: the request is a model's turn, not a call to a tool or an agent.
    pub fn of(badges: &[AuditBadge], experts: &[ExpertResult], turn: bool) -> Option<Self> {
        Self::of_badges(badges, turn).map(|(_, signal)| signal).chain(experts.iter().filter_map(Self::of_expert)).max()
    }

    /// The same for the one who made the request, who is told nothing of what an
    /// expert only recorded: what an expert stopped they know already, for they
    /// got a refusal or a notice in its place.
    pub fn of_own(badges: &[AuditBadge], experts: &[ExpertResult], turn: bool) -> Option<Self> {
        let stopped = experts.iter().filter_map(Self::of_expert).filter(|signal| signal.blocked);
        Self::of_badges(badges, turn).map(|(_, signal)| signal).chain(stopped).max()
    }

    /// The badges that are a finding, and what each comes to: what [`Self::of`]
    /// is the worst of, for a reader that names them one by one.
    pub fn of_badges(badges: &[AuditBadge], turn: bool) -> impl Iterator<Item = (&AuditBadge, Self)> {
        // Of a turn's request the policy only took a declared tool out: nobody
        // called it.
        let only_removed = move |badge: &&AuditBadge| {
            turn && matches!(
                badge,
                AuditBadge::ToolBlocked { phase: Phase::Request, .. }
                    | AuditBadge::ToolBlockedOverflow { phase: Phase::Request, .. }
                    | AuditBadge::ToolBlockNotApplied { phase: Phase::Request, .. }
            )
        };
        badges.iter().filter(move |b| !only_removed(b)).filter_map(|badge| Some((badge, Self::of_badge(badge)?)))
    }

    /// Every code is named, with no catch-all arm: a new one does not build until
    /// it is a finding of a level, or a detail.
    fn of_badge(badge: &AuditBadge) -> Option<Self> {
        let major = |blocked| Some(Self { level: FindingLevel::Major, blocked });
        match badge {
            AuditBadge::Guardrail { categories, action, .. } => Some(Self {
                level: categories.iter().map(|c| FindingLevel::of_category(*c)).max().unwrap_or_default(),
                blocked: *action == GuardrailAction::Block,
            }),
            // Told on the row that first found it, unless it was withheld again.
            AuditBadge::GuardrailRepeat { described: true, .. } => major(true),
            AuditBadge::GuardrailError { withheld: true, .. } => Some(Self { level: FindingLevel::Minor, blocked: true }),
            AuditBadge::ToolBlocked { .. } | AuditBadge::ToolBlockedOverflow { .. } => major(true),
            AuditBadge::ToolBlockNotApplied { .. } => major(false),
            AuditBadge::GuardrailRepeat { described: false, .. }
            | AuditBadge::GuardrailError { withheld: false, .. }
            // One stopped for nobody could be asked has the badge of the block beside it.
            | AuditBadge::ToolAsked { .. } => None,
            // A detail of the request, no finding.
            AuditBadge::Modified
            | AuditBadge::ModifiedNotApplied
            | AuditBadge::Compressed
            | AuditBadge::JsonHealed
            | AuditBadge::Refusal
            | AuditBadge::BlockOverflow { .. }
            | AuditBadge::ScriptError { .. }
            | AuditBadge::ProtocolTranslated { .. }
            | AuditBadge::CapabilityRerouted { .. }
            | AuditBadge::Catchall
            | AuditBadge::SanitizedToolNames { .. }
            | AuditBadge::ResponseSanitizedToolNames { .. }
            | AuditBadge::AgentAlert { .. }
            | AuditBadge::McpRpcError { .. }
            | AuditBadge::McpLegacySse
            | AuditBadge::McpSamplingIntercepted
            | AuditBadge::McpToolSearch
            | AuditBadge::LlmSyntheticSampling
            | AuditBadge::WebBlocked
            | AuditBadge::WebUrlFiltered { .. }
            | AuditBadge::WebAllResultsFiltered
            | AuditBadge::WebRateLimited
            | AuditBadge::WebContentStripped { .. }
            | AuditBadge::RecordStripped { .. }
            | AuditBadge::ContentUnavailable
            | AuditBadge::WebSsrfRefused
            | AuditBadge::WebSchemeRefused
            | AuditBadge::WebSubstitutedServer { .. }
            | AuditBadge::WebSubstitutedClient { .. }
            | AuditBadge::WebSubstitutionMaxIter
            | AuditBadge::WebSubstitutionToolError
            | AuditBadge::WebSubstitutionTruncatedStream
            | AuditBadge::WebSubstitutionMixedPending
            | AuditBadge::WebSubstitutionForwardFailed
            | AuditBadge::WebSubstitutionSerializeFailed
            | AuditBadge::WebSubstitutionNonStreaming
            | AuditBadge::WebSubstitutionHistoryCap
            | AuditBadge::WebSubstitutionCancelled
            | AuditBadge::WebSubstitutionMixedPendingSpliced { .. }
            | AuditBadge::WebSubstitutionMixedPendingSpliceFailed { .. }
            | AuditBadge::WebReplayFolded { .. }
            | AuditBadge::WebSubstitutionWithheld
            | AuditBadge::CacheHit { .. }
            | AuditBadge::CacheObserveHit { .. }
            | AuditBadge::CacheStoreSkipped { .. }
            | AuditBadge::CacheSemanticSkipped { .. }
            | AuditBadge::Queued { .. }
            | AuditBadge::Spilled
            | AuditBadge::OverLimitAdmitted { .. }
            | AuditBadge::Unpriced
            | AuditBadge::CostEstimated
            | AuditBadge::Unattested
            | AuditBadge::UpstreamAdapted { .. }
            | AuditBadge::SessionAlert { .. }
            | AuditBadge::ToolLoop { .. } => None,
        }
    }

    pub fn of_expert(result: &ExpertResult) -> Option<Self> {
        let blocked = matches!(result.action, ExpertAction::Refused | ExpertAction::Replaced | ExpertAction::ReplacedAgain);
        let found = result.flagged && result.action != ExpertAction::Repeated;
        (found || blocked).then_some(Self { level: result.level, blocked })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guardrail::{Checkpoint, Expert, StoredExpert, Unchecked};

    fn signal(level: FindingLevel, blocked: bool) -> Option<Signal> {
        Some(Signal { level, blocked })
    }

    fn guardrail(category: GuardrailCategory, action: GuardrailAction) -> AuditBadge {
        AuditBadge::Guardrail { categories: vec![category], max_confidence: 0.9, action }
    }

    fn result(level: FindingLevel, flagged: bool, action: ExpertAction) -> ExpertResult {
        let expert = Expert::open(&StoredExpert {
            id: uuid::Uuid::nil(),
            name: "Billing".into(),
            kind: "noul".into(),
            instructions: "Is it?".into(),
            criteria: None,
            counts: None,
            flag_from: 0.5,
            level,
            model: None,
        });
        ExpertResult { flagged, action, ..expert.unread(Checkpoint::UserMessages, Unchecked::Timeout) }
    }

    #[test]
    fn a_rank_is_its_place_in_the_order_and_reads_back() {
        for (at, signal) in Signal::ALL.into_iter().enumerate() {
            assert_eq!(usize::try_from(signal.rank()), Ok(at + 1));
            assert_eq!(Signal::ranked(signal.rank()), Some(signal));
        }
        assert!(Signal::ALL.is_sorted());
        assert_eq!((Signal::ranked(0), Signal::ranked(5)), (None, None));
    }

    #[test]
    fn something_major_that_went_on_is_not_hidden_by_something_minor_that_did_not() {
        let badges = [guardrail(GuardrailCategory::Pii, GuardrailAction::Block), guardrail(GuardrailCategory::Jailbreak, GuardrailAction::Flag)];
        assert_eq!(Signal::of(&badges, &[], true), signal(FindingLevel::Major, false));
        assert_eq!(Signal::of(&badges[..1], &[], true), signal(FindingLevel::Minor, true));
    }

    #[test]
    fn who_made_a_request_is_told_what_an_expert_stopped_and_not_what_it_only_recorded() {
        let recorded = result(FindingLevel::Major, true, ExpertAction::Passed);
        assert_eq!(Signal::of(&[], std::slice::from_ref(&recorded), true), signal(FindingLevel::Major, false));
        assert_eq!(Signal::of_own(&[], std::slice::from_ref(&recorded), true), None);
        for action in [ExpertAction::Refused, ExpertAction::Replaced, ExpertAction::ReplacedAgain] {
            let stopped = result(FindingLevel::Minor, true, action);
            assert_eq!(Signal::of_own(&[], &[recorded.clone(), stopped], true), signal(FindingLevel::Minor, true));
        }
        let badge = [guardrail(GuardrailCategory::Jailbreak, GuardrailAction::Flag)];
        assert_eq!(Signal::of_own(&badge, &[recorded], true), signal(FindingLevel::Major, false));
    }

    #[test]
    fn a_tool_taken_out_of_a_turn_is_no_finding_and_a_refused_call_is() {
        let blocked = |phase| [AuditBadge::ToolBlocked { phase, count: 1, names: vec![] }];
        assert_eq!(Signal::of(&blocked(Phase::Request), &[], true), None);
        assert_eq!(Signal::of(&blocked(Phase::Response), &[], true), signal(FindingLevel::Major, true));
        assert_eq!(Signal::of(&blocked(Phase::Request), &[], false), signal(FindingLevel::Major, true));
    }

    #[test]
    fn a_call_stopped_for_nobody_could_be_asked_is_one_finding() {
        let blocked = AuditBadge::ToolBlocked { phase: Phase::Request, count: 1, names: vec!["deploy".into()] };
        let asked = AuditBadge::ToolAsked { outcome: crate::audit::AskOutcome::CannotAsk };
        let both = [blocked, asked];
        assert_eq!(Signal::of_badges(&both, false).count(), 1);
        assert_eq!(Signal::of(&both, &[], false), signal(FindingLevel::Major, true));
    }

    #[test]
    fn what_could_not_be_checked_is_a_finding_only_when_it_was_withheld() {
        let failed = |withheld| [AuditBadge::GuardrailError { reason: "timeout".into(), withheld }];
        assert_eq!(Signal::of(&failed(false), &[], true), None);
        assert_eq!(Signal::of(&failed(true), &[], true), signal(FindingLevel::Minor, true));
        assert_eq!(Signal::of(&[], &[result(FindingLevel::Major, false, ExpertAction::NotChecked)], true), None);
        assert_eq!(Signal::of(&[], &[result(FindingLevel::Major, false, ExpertAction::Refused)], true), signal(FindingLevel::Major, true));
    }

    #[test]
    fn what_an_earlier_request_reports_is_no_finding_of_this_one() {
        let again = result(FindingLevel::Major, true, ExpertAction::Repeated);
        assert_eq!(Signal::of(&[], std::slice::from_ref(&again), true), None);
        let first = result(FindingLevel::Minor, true, ExpertAction::Recorded);
        assert_eq!(Signal::of(&[], &[again, first], true), signal(FindingLevel::Minor, false));
    }

    #[test]
    fn an_expert_s_finding_has_the_expert_s_level() {
        assert_eq!(Signal::of(&[], &[result(FindingLevel::Major, false, ExpertAction::Passed)], true), None);
        for level in [FindingLevel::Minor, FindingLevel::Major] {
            assert_eq!(Signal::of(&[], &[result(level, true, ExpertAction::Recorded)], true), signal(level, false));
            assert_eq!(Signal::of(&[], &[result(level, true, ExpertAction::Replaced)], true), signal(level, true));
        }
    }
}
