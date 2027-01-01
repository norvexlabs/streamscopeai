//! The rules of the export profiles, and which apply to a workspace.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use streamscope_core::audit::AlertLevel;
use streamscope_core::guardrail::GuardrailCategory;
use streamscope_core::ids::WorkspaceId;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit_store::exports::Finding;
use crate::conversation::export::ExportLevel;
use crate::db::tenant::Scoped;

/// Who raises an alert: an expert, or a question of the guardrail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RaiserKind {
    Expert,
    Question,
}

/// One that a rule names. It is the same whatever its name: `name` is what it is
/// called now, or was called last when it no longer exists.
#[derive(Debug, Clone, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportRaiser {
    pub kind: RaiserKind,
    pub id: Uuid,
    /// Read only.
    #[serde(default)]
    pub name: String,
}

impl PartialEq for ExportRaiser {
    fn eq(&self, other: &Self) -> bool {
        (self.kind, self.id) == (other.kind, other.id)
    }
}

/// What a rule sends on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExportTrigger {
    /// An expert, or an administrator, raised an alert on the session.
    Alert {
        /// This level or a more severe one.
        min_level: AlertLevel,
        /// Only those these raise; empty for every one, an administrator's
        /// included.
        #[serde(default)]
        raisers: Vec<ExportRaiser>,
    },
    /// The guardrail found something in a request, an answer or fetched
    /// content of the session.
    Guardrail {
        /// Only these categories; empty for every one.
        #[serde(default)]
        categories: Vec<GuardrailCategory>,
        /// Only where the guardrail blocked or masked it.
        #[serde(default)]
        blocked_only: bool,
    },
    /// The tool policy blocked a call of the session.
    ToolBlocked {},
    /// A share of all sessions, chosen at random; a session is chosen once and
    /// for all.
    Sample {
        /// Over 0, up to 100.
        percent: f64,
    },
    /// An administrator sends a session or a request by hand.
    Manual {},
}

impl ExportTrigger {
    /// As the `type` tag spells it.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Alert { .. } => "alert",
            Self::Guardrail { .. } => "guardrail",
            Self::ToolBlocked {} => "tool_blocked",
            Self::Sample { .. } => "sample",
            Self::Manual {} => "manual",
        }
    }

    /// Whether it can name one detection, which a security event is about.
    pub fn detects(&self) -> bool {
        matches!(self, Self::Alert { .. } | Self::Guardrail { .. } | Self::ToolBlocked {})
    }

    /// Whether an alert of `level` raised by the expert, or the question of the
    /// guardrail, `raiser` is one it sends on. One an administrator raised has
    /// none: a rule that names its raisers leaves it out.
    pub fn on_alert(&self, raiser: Option<Uuid>, level: AlertLevel) -> bool {
        match self {
            Self::Alert { min_level, raisers } => {
                severity(level) >= severity(*min_level) && (raisers.is_empty() || raiser.is_some_and(|id| raisers.iter().any(|r| r.id == id)))
            }
            _ => false,
        }
    }

    /// Whether `found` is one it sends on.
    pub(crate) fn on_finding(&self, found: &Finding) -> bool {
        match (self, found) {
            (Self::Guardrail { categories, blocked_only }, Finding::Guardrail { category, signal }) => {
                (signal.blocked || !blocked_only) && (categories.is_empty() || categories.contains(category))
            }
            (Self::ToolBlocked {}, Finding::ToolBlocked) => true,
            (Self::Alert { .. }, Finding::Question { id, signal, .. }) => self.on_alert(Some(*id), signal.level.into()),
            _ => false,
        }
    }

    /// Whether `session` is in the rule's sample. Decided by the two ids
    /// alone, so every reader of the session says the same at any time.
    pub fn samples(&self, rule: Uuid, session: Uuid) -> bool {
        use sha2::{Digest, Sha256};
        let Self::Sample { percent } = self else { return false };
        let mut hash = Sha256::new();
        hash.update(rule.as_bytes());
        hash.update(session.as_bytes());
        let digest = hash.finalize();
        let drawn = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        f64::from(drawn) / (f64::from(u32::MAX) + 1.0) * 100.0 < *percent
    }
}

pub(crate) fn severity(level: AlertLevel) -> u8 {
    match level {
        AlertLevel::Info => 0,
        AlertLevel::Minor => 1,
        AlertLevel::Major => 2,
    }
}

/// What a rule sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExportSends {
    /// The session so far, its sub-agents included, and its later turns.
    Session,
    /// One small log record per detection, at once, with no conversation text.
    Event,
    Both,
}

impl ExportSends {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Event => "event",
            Self::Both => "both",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Session, Self::Event, Self::Both].into_iter().find(|v| v.as_str() == s)
    }

    pub fn session(self) -> bool {
        self != Self::Event
    }

    pub fn event(self) -> bool {
        self != Self::Session
    }
}

pub fn parse_level(s: &str) -> Option<ExportLevel> {
    [ExportLevel::Metadata, ExportLevel::Redacted, ExportLevel::Full].into_iter().find(|l| l.as_str() == s)
}

/// One rule, as it applies.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub id: Uuid,
    pub profile_id: Uuid,
    pub destination_id: Uuid,
    pub trigger: ExportTrigger,
    pub sends: ExportSends,
    pub level: ExportLevel,
    pub at_once: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Which profile a workspace's assignment row names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Assigned {
    Off,
    Profile(Uuid),
}

/// The organisation's export rules and the workspaces they apply to, read
/// once.
#[derive(Debug, Default)]
pub struct TenantRules {
    default_profile: Option<Uuid>,
    /// Whether each profile owns its whole content.
    standalone: HashMap<Uuid, bool>,
    assigned: HashMap<Uuid, Assigned>,
    /// The workspaces that never export: the Agent's.
    never: Vec<Uuid>,
    rules: Vec<Rule>,
}

impl TenantRules {
    pub async fn load(conn: &mut Scoped) -> sqlx::Result<Self> {
        let kind = streamscope_core::config::ProfileKind::Export.as_str();
        type Row = (Uuid, Uuid, Uuid, sqlx::types::Json<serde_json::Value>, String, String, bool, chrono::DateTime<chrono::Utc>);
        let stored: Vec<Row> = sqlx::query_as(
            "SELECT id, profile_id, destination_id, trigger, sends, content_level, at_once, created_at \
             FROM export_rules WHERE tenant_id = current_tenant_id() ORDER BY position, id",
        )
        .fetch_all(&mut *conn)
        .await?;
        if stored.is_empty() {
            return Ok(Self::default());
        }
        let rules = stored
            .into_iter()
            .filter_map(|(id, profile_id, destination_id, trigger, sends, level, at_once, created_at)| {
                let read = || {
                    Some(Rule {
                        id,
                        profile_id,
                        destination_id,
                        trigger: serde_json::from_value(trigger.0).ok()?,
                        sends: ExportSends::parse(&sends)?,
                        level: parse_level(&level)?,
                        at_once,
                        created_at,
                    })
                };
                let rule = read();
                if rule.is_none() {
                    tracing::error!(%id, "an export rule does not read — it sends nothing");
                }
                rule
            })
            .collect();
        let profiles: Vec<(Uuid, bool, bool)> =
            sqlx::query_as("SELECT id, is_default, standalone FROM profiles WHERE tenant_id = current_tenant_id() AND kind = $1")
                .bind(kind)
                .fetch_all(&mut *conn)
                .await?;
        let assigned: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
            "SELECT workspace_id, profile_id FROM workspace_profile_assignments \
             WHERE tenant_id = current_tenant_id() AND kind = $1",
        )
        .bind(kind)
        .fetch_all(&mut *conn)
        .await?;
        let never: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM workspaces WHERE tenant_id = current_tenant_id() AND role = 'agent'")
                .fetch_all(&mut *conn)
                .await?;
        Ok(Self {
            default_profile: profiles.iter().find(|p| p.1).map(|p| p.0),
            standalone: profiles.into_iter().map(|(id, _, standalone)| (id, standalone)).collect(),
            assigned: assigned.into_iter().map(|(w, p)| (w, p.map_or(Assigned::Off, Assigned::Profile))).collect(),
            never,
            rules,
        })
    }

    /// The rules of `workspace`: its profile's, under the Default's where it
    /// is layered on it; the Default's where none is assigned, as for a
    /// session of no workspace; none where it is Off.
    pub fn of(&self, workspace: Uuid) -> Vec<&Rule> {
        if self.never.contains(&workspace) {
            return Vec::new();
        }
        let (own, base) = match self.assigned.get(&workspace) {
            Some(Assigned::Off) => return Vec::new(),
            Some(Assigned::Profile(p)) if self.standalone.get(p) == Some(&false) => (Some(*p), self.default_profile),
            Some(Assigned::Profile(p)) => (Some(*p), None),
            None => (None, self.default_profile),
        };
        self.rules.iter().filter(|r| Some(r.profile_id) == own || Some(r.profile_id) == base).collect()
    }

    /// When the first of the rules that look for a finding was made, if there
    /// is one: nothing before it is of interest.
    pub fn looking_since(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        self.rules.iter().filter(|r| r.trigger.detects()).map(|r| r.created_at).min()
    }

    /// Whether any rule sends by itself.
    pub fn automatic(&self) -> bool {
        self.rules.iter().any(|r| r.trigger != ExportTrigger::Manual {})
    }

    /// What a session of `workspace` is sent to `destination` at: the highest
    /// level among its rules that asked for it — those of `asked` and, when
    /// `manual`, the manual ones — with the names of their triggers; `None`
    /// when none of them applies any more.
    pub fn level(&self, workspace: WorkspaceId, destination: Uuid, asked: &[Uuid], manual: bool) -> Option<(ExportLevel, Vec<String>)> {
        let matching: Vec<&Rule> = self
            .of(workspace.uuid())
            .into_iter()
            .filter(|r| r.destination_id == destination && r.sends.session())
            .filter(|r| if r.trigger == (ExportTrigger::Manual {}) { manual } else { asked.contains(&r.id) })
            .collect();
        let level = matching.iter().map(|r| r.level).max_by_key(|l| l.rank())?;
        let mut reasons: Vec<String> = matching.iter().map(|r| r.trigger.name().to_string()).collect();
        reasons.sort_unstable();
        reasons.dedup();
        Some((level, reasons))
    }

    /// The level a session of `workspace` linked to one sent to `destination`
    /// at `level` travels at: its own workspace's highest there, and never
    /// more than `level`; `None` when its own workspace sends nothing there.
    pub fn linked_level(&self, workspace: WorkspaceId, destination: Uuid, level: ExportLevel) -> Option<ExportLevel> {
        let own = self
            .of(workspace.uuid())
            .into_iter()
            .filter(|r| r.destination_id == destination && r.sends.session())
            .map(|r| r.level)
            .max_by_key(|l| l.rank())?;
        Some(if own.rank() < level.rank() { own } else { level })
    }
}

#[cfg(test)]
mod tests;
