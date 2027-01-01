//! A question put to a decision model, as it is written, stored and checked:
//! the same for one a guardrail profile asks while a request passes
//! ([`super::detectors`]) and for an expert's about finished sessions
//! ([`super::expert_questions`]).
//!
//! Each of the two has its own default model ([`Area`]), for a question that
//! names none.

use std::collections::HashSet;

use serde_json::{json, Value};
use streamscope_core::decision::{Answers, ChoiceOption, ScoreLevel, Wording};

use super::{ApiError, ApiErrorCode};
use crate::db::tenant::{Scoped, TenantId};

const MAX_MODEL: usize = 200;

/// Who asks: each area has a default decision model of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Area {
    Guardrail,
    Experts,
}

impl Area {
    /// The `system_settings` key of its default model.
    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::Guardrail => "guardrail_decision_model",
            Self::Experts => "decision_models",
        }
    }
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::bad_request(message).code(ApiErrorCode::ValidationFailed)
}

/// What a question asks and whom, as its row holds it.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub(crate) struct AskedRow {
    #[sqlx(rename = "type")]
    pub kind: String,
    pub instructions: String,
    /// Its answers, each with its limit ([`Answers::criteria`]).
    pub criteria: Value,
    pub model: Option<String>,
}

impl AskedRow {
    /// A question as an administrator writes it, checked. The model is judged by
    /// its use ([`refuse_unusable`]), here only by its form.
    pub(crate) fn settled(instructions: &str, answer: &Answers, model: Option<&str>) -> Result<Self, ApiError> {
        let wording = valid_wording(instructions, answer)?;
        Ok(Self {
            kind: wording.answers.kind().to_string(),
            criteria: wording.answers.criteria(),
            instructions: wording.instructions,
            model: model.map_or(Ok(None), valid_model)?,
        })
    }

    /// What the model is asked; `None` when this version cannot read what is stored.
    pub(crate) fn wording(&self) -> Option<Wording> {
        let answers = Answers::stored(&self.kind, &self.criteria)?;
        answers.check(&self.instructions).ok()?;
        Some(Wording { instructions: self.instructions.clone(), answers })
    }
}

/// An alias, trimmed; a blank one is none.
pub(crate) fn valid_model(model: &str) -> Result<Option<String>, ApiError> {
    let model = model.trim();
    if model.chars().count() > MAX_MODEL || model.chars().any(char::is_control) {
        return Err(invalid(format!("model must be at most {MAX_MODEL} characters")));
    }
    Ok((!model.is_empty()).then(|| model.to_string()))
}

/// The wording as it is stored and asked: each text trimmed, a blank
/// description none.
pub(crate) fn valid_wording(instructions: &str, answer: &Answers) -> Result<Wording, ApiError> {
    let trimmed = |text: &str| text.trim().to_string();
    let answers = match answer {
        Answers::Noul { problem_from } => Answers::Noul { problem_from: *problem_from },
        Answers::Choice { options } => Answers::Choice {
            options: options
                .iter()
                .map(|o| ChoiceOption {
                    name: trimmed(&o.name),
                    description: o.description.as_deref().map(trimmed).filter(|d| !d.is_empty()),
                    problem_from: o.problem_from,
                })
                .collect(),
        },
        Answers::Score { levels } => Answers::Score {
            levels: levels.iter().map(|l| ScoreLevel { text: trimmed(&l.text), problem_from: l.problem_from }).collect(),
        },
    };
    let instructions = trimmed(instructions);
    answers.check(&instructions).map_err(invalid)?;
    // Postgres stores no NUL, in a text nor in JSON.
    if instructions.contains('\0') || holds_nul(&answers.criteria()) {
        return Err(invalid("the question holds a NUL character"));
    }
    Ok(Wording { instructions, answers })
}

fn holds_nul(v: &Value) -> bool {
    match v {
        Value::String(text) => text.contains('\0'),
        Value::Array(all) => all.iter().any(holds_nul),
        Value::Object(fields) => fields.values().any(holds_nul),
        _ => false,
    }
}

/// The model a question that names none asks, and those that can be asked.
pub(crate) struct Models {
    pub default: Option<String>,
    pub usable: HashSet<String>,
}

impl Models {
    pub(crate) async fn load(conn: &mut Scoped, tenant_id: TenantId, area: Area) -> Result<Self, ApiError> {
        Ok(Self { default: default_model(conn, tenant_id, area).await?, usable: super::usable_decision_models(conn).await? })
    }

    /// The model a question with `own` asks, and whether it still needs one it
    /// can ask.
    pub(crate) fn asked(&self, own: Option<&str>) -> (Option<String>, bool) {
        let asks = own.map(str::to_string).or_else(|| self.default.clone());
        let needs = asks.as_ref().is_none_or(|alias| !self.usable.contains(alias));
        (asks, needs)
    }

    /// The default is chosen, and can no longer be asked.
    pub(crate) fn default_unusable(&self) -> bool {
        self.default.as_ref().is_some_and(|alias| !self.usable.contains(alias))
    }
}

/// The default decision model of an area.
pub(crate) async fn default_model(conn: &mut Scoped, tenant_id: TenantId, area: Area) -> Result<Option<String>, ApiError> {
    let stored: Option<Option<String>> =
        sqlx::query_scalar("SELECT value ->> 'default_model' FROM system_settings WHERE tenant_id = $1 AND key = $2")
            .bind(tenant_id.as_uuid())
            .bind(area.key())
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| {
                tracing::error!(?area, "load the default decision model: {e}");
                ApiError::internal("failed to load the default decision model")
            })?;
    Ok(stored.flatten())
}

/// Store it; `None`: there is none.
pub(crate) async fn set_default_model(conn: &mut Scoped, tenant_id: TenantId, area: Area, model: Option<&str>) -> Result<(), ApiError> {
    let patch = json!({ "default_model": model });
    super::merge_settings_blob(conn, area.key(), tenant_id, &patch, &patch).await?;
    Ok(())
}

/// Refuse a decision model the Agent workspace cannot ask. A write asks this only
/// of a model it changes: one whose grant went away later stays, and what asks
/// it says that it needs a model.
pub(crate) async fn refuse_unusable(conn: &mut Scoped, model: &str) -> Result<(), ApiError> {
    if super::usable_decision_models(conn).await?.contains(model) {
        return Ok(());
    }
    Err(ApiError::bad_request(format!(
        "{model} is not a decision model the Agent workspace can use: grant a provider that serves one on that workspace's \
         Access tab, or choose another model"
    ))
    .code(ApiErrorCode::JudgeModelNotGranted))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settle(instructions: &str, answer: Value, model: Option<&str>) -> Result<AskedRow, ApiErrorCode> {
        let answer = serde_json::from_value(answer).expect("the answer parses");
        AskedRow::settled(instructions, &answer, model).map_err(|e| e.code)
    }

    #[test]
    fn a_question_that_cannot_be_asked_is_refused() {
        let noul = || json!({ "type": "noul", "problem_from": 0.5 });
        let level = |text: &str, from: Option<f32>| json!({ "text": text, "problem_from": from });
        for (instructions, answer) in [
            (" ", noul()),
            ("a\u{0}b", noul()),
            ("ok", json!({ "type": "score", "levels": [level("a", None), level("b", None)] })),
            ("ok", json!({ "type": "score", "levels": [level("a", Some(0.5)), level("b", Some(0.5))] })),
            ("ok", json!({ "type": "score", "levels": [level("a\u{0}", Some(0.5)), level("b", None)] })),
            ("ok", json!({ "type": "choice", "options": [{ "name": "a", "problem_from": 0.5 }] })),
        ] {
            assert_eq!(settle(instructions, answer.clone(), None).map(|_| ()), Err(ApiErrorCode::ValidationFailed), "{instructions:?} {answer}");
        }
        let choice = json!({ "type": "choice", "options": [
            { "name": " rude", "description": " ", "problem_from": 0.45 }, { "name": "kind", "description": " Warm " },
        ] });
        let choice = settle(" Is it rude? ", choice, None).unwrap();
        assert_eq!(choice.instructions, "Is it rude?");
        assert_eq!(choice.criteria, json!([{ "name": "rude", "problem_from": 0.45 }, { "name": "kind", "description": "Warm" }]));
        assert!(choice.wording().is_some());
        let broken = AskedRow { kind: "score".into(), criteria: json!(["a", "b"]), ..choice };
        assert!(broken.wording().is_none(), "what this version cannot read is said, not guessed");
    }

    #[test]
    fn a_probability_and_a_model_are_held_on_both_sides() {
        for (from, good) in [(0.0, false), (0.01, true), (1.0, true), (1.01, false), (-0.1, false), (0.0001, true)] {
            assert_eq!(settle("ok", json!({ "type": "noul", "problem_from": from }), None).is_ok(), good, "{from}");
            let options = json!([{ "name": "a", "problem_from": from }, { "name": "b" }]);
            assert_eq!(settle("ok", json!({ "type": "choice", "options": options }), None).is_ok(), good, "{from}");
        }
        assert_eq!(valid_model(" ").unwrap(), None, "a blank model is none");
        assert_eq!(valid_model(" d-1 ").unwrap().as_deref(), Some("d-1"));
        assert!(valid_model(&"x".repeat(MAX_MODEL)).is_ok() && valid_model(&"x".repeat(MAX_MODEL + 1)).is_err());
        assert!(valid_model("a\nb").is_err());
    }

    #[test]
    fn a_question_says_whom_it_asks_and_when_it_can_ask_nobody() {
        for (own, default, asks, needs) in [
            (None, None, None, true),
            (None, Some("a"), Some("a"), false),
            (Some("b"), Some("a"), Some("b"), false),
            (Some("b"), None, Some("b"), false),
            (Some("gone"), Some("a"), Some("gone"), true),
            (None, Some("gone"), Some("gone"), true),
        ] {
            let models = Models { default: default.map(String::from), usable: HashSet::from(["a".to_string(), "b".to_string()]) };
            assert_eq!(models.asked(own), (asks.map(String::from), needs), "{own:?} {default:?}");
            assert_eq!(models.default_unusable(), default == Some("gone"));
        }
    }

    #[test]
    fn each_area_has_a_default_of_its_own() {
        assert_ne!(Area::Guardrail.key(), Area::Experts.key());
    }
}
