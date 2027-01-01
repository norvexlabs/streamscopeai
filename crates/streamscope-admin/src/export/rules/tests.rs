use streamscope_core::audit::{FindingLevel, Signal};

use super::*;

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

const DEFAULT: u128 = 1;
const LAYERED: u128 = 2;
const ALONE: u128 = 3;
const PHOENIX: u128 = 10;
const SOC: u128 = 11;

fn rule(n: u128, profile: u128, destination: u128, trigger: ExportTrigger, level: ExportLevel) -> Rule {
    Rule {
        id: id(n),
        profile_id: id(profile),
        destination_id: id(destination),
        trigger,
        sends: ExportSends::Session,
        level,
        at_once: false,
        created_at: chrono::DateTime::UNIX_EPOCH,
    }
}

/// Workspaces 100 (none assigned), 101 layered, 102 standalone, 103 Off, 104
/// the Agent's — assigned a profile all the same.
fn tenant() -> TenantRules {
    TenantRules {
        default_profile: Some(id(DEFAULT)),
        standalone: [(id(DEFAULT), true), (id(LAYERED), false), (id(ALONE), true)].into(),
        assigned: [
            (id(101), Assigned::Profile(id(LAYERED))),
            (id(102), Assigned::Profile(id(ALONE))),
            (id(103), Assigned::Off),
            (id(104), Assigned::Profile(id(ALONE))),
        ]
        .into(),
        never: vec![id(104)],
        rules: vec![
            rule(20, DEFAULT, PHOENIX, ExportTrigger::Sample { percent: 10.0 }, ExportLevel::Metadata),
            rule(21, LAYERED, PHOENIX, ExportTrigger::ToolBlocked {}, ExportLevel::Full),
            rule(22, ALONE, SOC, ExportTrigger::Manual {}, ExportLevel::Redacted),
        ],
    }
}

#[test]
fn a_workspace_gets_the_rules_of_its_profile() {
    let t = tenant();
    let ids = |w: u128| t.of(id(w)).iter().map(|r| r.id).collect::<Vec<_>>();
    assert_eq!(ids(100), [id(20)], "none assigned: the Default's");
    assert_eq!(ids(0), [id(20)], "no workspace: the Default's");
    assert_eq!(ids(101), [id(20), id(21)], "layered: the Default's and its own");
    assert_eq!(ids(102), [id(22)], "standalone: its own alone");
    assert!(ids(103).is_empty(), "Off");
    assert!(ids(104).is_empty(), "the Agent workspace, whatever is assigned");
    assert!(t.automatic());
}

#[test]
fn the_rules_that_still_apply_decide_the_level() {
    let t = tenant();
    let asked = [id(20), id(21)];
    let at = |w: u128, d: u128, asked: &[Uuid], manual| t.level(WorkspaceId::new(id(w)), id(d), asked, manual).map(|(l, _)| l);
    assert_eq!(at(101, PHOENIX, &asked, false), Some(ExportLevel::Full), "the highest of the two");
    assert_eq!(at(101, PHOENIX, &asked[..1], false), Some(ExportLevel::Metadata), "only what asked for it counts");
    assert_eq!(at(100, PHOENIX, &asked, false), Some(ExportLevel::Metadata), "the other rule is not this workspace's");
    assert_eq!(at(103, PHOENIX, &asked, false), None, "turned Off since");
    assert_eq!(at(101, SOC, &asked, false), None, "no rule sends it there");
    // By hand only where a manual rule offers it, and never without being asked.
    assert_eq!(at(102, SOC, &[], true), Some(ExportLevel::Redacted));
    assert_eq!(at(102, SOC, &[id(22)], false), None);
    assert_eq!(at(101, PHOENIX, &[], true), None);
    assert_eq!(t.level(WorkspaceId::new(id(101)), id(PHOENIX), &asked, false).map(|(_, why)| why), Some(vec!["sample".into(), "tool_blocked".into()]));
}

#[test]
fn a_linked_session_travels_only_where_its_own_workspace_sends() {
    let t = tenant();
    assert_eq!(t.linked_level(WorkspaceId::new(id(100)), id(PHOENIX), ExportLevel::Full), Some(ExportLevel::Metadata), "its own level is lower");
    assert_eq!(t.linked_level(WorkspaceId::new(id(101)), id(PHOENIX), ExportLevel::Redacted), Some(ExportLevel::Redacted), "never over the parent's");
    for (workspace, destination) in [(102, PHOENIX), (103, PHOENIX), (104, SOC)] {
        assert_eq!(t.linked_level(WorkspaceId::new(id(workspace)), id(destination), ExportLevel::Full), None, "{workspace}");
    }
}

#[test]
fn an_alert_matches_by_level_and_expert() {
    use AlertLevel::{Info, Major, Minor};
    const QUALITY: Uuid = Uuid::from_u128(1);
    const SECURITY: Uuid = Uuid::from_u128(2);
    let minor = ExportTrigger::Alert { min_level: Minor, raisers: vec![] };
    assert_eq!([Info, Minor, Major].map(|l| minor.on_alert(Some(QUALITY), l)), [false, true, true]);
    let quality = ExportTrigger::Alert { min_level: Info, raisers: vec![ExportRaiser { kind: RaiserKind::Expert, id: QUALITY, name: "quality".into() }] };
    assert!(quality.on_alert(Some(QUALITY), Info) && !quality.on_alert(Some(SECURITY), Major));
    // An administrator's own alert is of no expert.
    assert!(minor.on_alert(None, Major) && !quality.on_alert(None, Major));
    // What an expert found while a request passed is one of its alerts.
    let live = |id, level| Finding::Question { id, name: "any".into(), signal: Signal { level, blocked: true } };
    assert!(quality.on_finding(&live(QUALITY, FindingLevel::Minor)) && !quality.on_finding(&live(SECURITY, FindingLevel::Major)));
    assert!(!ExportTrigger::ToolBlocked {}.on_alert(Some(QUALITY), Major));
    // The same raiser under another name is the same choice.
    let renamed = ExportTrigger::Alert { min_level: Info, raisers: vec![ExportRaiser { kind: RaiserKind::Expert, id: QUALITY, name: "other".into() }] };
    assert_eq!(quality, renamed);
}

#[test]
fn a_finding_matches_by_category_and_outcome() {
    use GuardrailCategory::{Jailbreak, Pii, PromptInjection};
    let hit = |category, blocked| Finding::Guardrail { category, signal: Signal { level: FindingLevel::of_category(category), blocked } };
    let any = ExportTrigger::Guardrail { categories: vec![], blocked_only: false };
    let injection = ExportTrigger::Guardrail { categories: vec![PromptInjection, Jailbreak], blocked_only: false };
    let blocked = ExportTrigger::Guardrail { categories: vec![], blocked_only: true };
    assert!(any.on_finding(&hit(Pii, false)) && injection.on_finding(&hit(Jailbreak, false)) && !injection.on_finding(&hit(Pii, true)));
    assert!(blocked.on_finding(&hit(Pii, true)) && !blocked.on_finding(&hit(Pii, false)));
    assert!(ExportTrigger::ToolBlocked {}.on_finding(&Finding::ToolBlocked) && !any.on_finding(&Finding::ToolBlocked));
    assert!(!ExportTrigger::ToolBlocked {}.on_finding(&hit(Pii, true)));
}

#[test]
fn a_sample_is_its_share_and_never_changes_its_mind() {
    let chosen = |percent| {
        let t = ExportTrigger::Sample { percent };
        (0..20_000u128).filter(|s| t.samples(id(7), id(*s))).count()
    };
    assert_eq!((chosen(0.0), chosen(100.0)), (0, 20_000));
    let tenth = chosen(10.0);
    assert!((1_700..2_300).contains(&tenth), "{tenth} of 20000");
    // A larger share keeps the sessions of a smaller one.
    let (ten, twenty) = (ExportTrigger::Sample { percent: 10.0 }, ExportTrigger::Sample { percent: 20.0 });
    assert!((0..2_000u128).all(|s| !ten.samples(id(7), id(s)) || twenty.samples(id(7), id(s))));
    assert!((0..2_000u128).any(|s| ten.samples(id(7), id(s)) != ten.samples(id(8), id(s))), "two rules draw apart");
}

#[test]
fn a_trigger_is_read_strictly() {
    let read = |v| serde_json::from_value::<ExportTrigger>(v);
    assert!(read(serde_json::json!({ "type": "tool_blocked" })).is_ok());
    assert!(read(serde_json::json!({ "type": "alert", "min_level": "minor" })).is_ok());
    for wrong in [serde_json::json!({ "type": "other" }), serde_json::json!({ "type": "alert" }), serde_json::json!({ "type": "guardrail", "category": ["pii"] })] {
        assert!(read(wrong.clone()).is_err(), "{wrong}");
    }
}

/// An organisation whose only rule is on alerts is sent what an expert finds while
/// a request passes: each trigger that can name one detection has them read.
#[test]
fn every_rule_about_one_detection_has_them_read() {
    let since = |trigger: ExportTrigger| {
        TenantRules { rules: vec![rule(1, DEFAULT, SOC, trigger, ExportLevel::Metadata)], ..tenant() }.looking_since().is_some()
    };
    assert!(since(ExportTrigger::Alert { min_level: AlertLevel::Minor, raisers: Vec::new() }));
    assert!(since(ExportTrigger::ToolBlocked {}));
    assert!(since(ExportTrigger::Guardrail { categories: Vec::new(), blocked_only: false }));
    assert!(!since(ExportTrigger::Manual {}));
}
