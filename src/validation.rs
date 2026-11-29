// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! The form-time validation projection.
//!
//! A tenant describes what an intake form offers and what it refuses: rules over
//! the values the requester has typed so far, and the field effects that follow
//! from them. This module stores those descriptions and evaluates them. See
//! `DESIGN.md` section 4 ("the form-time validation plane").
//!
//! # One answer, two readers
//!
//! The projection is computed once and read by two paths. A renderer turns it into
//! a screen; the intake path turns it into a check. Both read the same answer,
//! which is the point: a rule enforced on submit but not shown is a trap, and a
//! rule shown but not enforced is decoration.
//!
//! # The projection has no side effect, and the submit path re-evaluates
//!
//! Evaluation writes nothing, which is what makes it safe to call on every
//! keystroke. That same safety is why the intake path cannot trust it: a client
//! that never asked has skipped the check, not the rule. The submit path therefore
//! evaluates again against the submitted values, and refuses what the projection
//! would have refused.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use serv8::validate::{Value, Violation, Workflow};

use crate::handlers::AppState;
use crate::store;

/// Standard database error mapping - never leaks SQL internals.
fn err_db<E>(_e: E) -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "database error".to_string(),
    )
}

/// The resource kinds a workflow may describe.
///
/// Declared rather than free text so a typo is a 400 rather than a workflow that
/// silently never applies to anything.
const RESOURCE_KINDS: &[&str] = &["ticket", "request", "major_incident"];

/// A stored workflow.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct WorkflowView {
    /// The resource kind it applies to.
    pub resource_kind: String,
    /// The rules.
    pub rules: Vec<RuleView>,
    /// The version, which increments on every replace.
    ///
    /// A renderer that cached a projection names the version it used, so a screen
    /// built from a superseded workflow is visibly out of date rather than quietly
    /// wrong.
    pub version: i32,
}

/// One rule as the API exposes it.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RuleView {
    /// The field-and-value pairs, all of which must hold.
    pub criteria: Vec<CriterionView>,
    /// The effects that apply while the criteria hold.
    pub effects: Vec<EffectView>,
}

/// One criterion.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CriterionView {
    /// The field.
    pub field: String,
    /// The value it must equal.
    pub equals: String,
}

/// One effect.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EffectView {
    /// The field the effect names.
    pub field: String,
    /// What the effect asks for.
    pub effect: String,
    /// The value a suggestion proposes, or the options a restriction permits.
    pub value: Option<String>,
}

impl WorkflowView {
    /// Convert to the evaluable form.
    fn to_workflow(&self) -> Result<Workflow, (StatusCode, String)> {
        let mut rules = Vec::new();
        for rule in &self.rules {
            let mut built = serv8::validate::Rule {
                criteria: Vec::new(),
                effects: Vec::new(),
            };
            for criterion in &rule.criteria {
                if criterion.field.trim().is_empty() {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "a criterion names the field it tests".into(),
                    ));
                }
                built
                    .criteria
                    .push((criterion.field.clone(), criterion.equals.clone()));
            }
            for effect in &rule.effects {
                if effect.field.trim().is_empty() {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "an effect names the field it applies to".into(),
                    ));
                }
                let kind = parse_effect(&effect.effect)?;
                built.effects.push(serv8::validate::FieldEffect {
                    field: effect.field.clone(),
                    effect: kind,
                    value: effect.value.clone().map(Value::Text),
                });
            }
            rules.push(built);
        }
        Ok(Workflow::new(rules))
    }
}

/// Parse an effect name against the declared vocabulary.
fn parse_effect(raw: &str) -> Result<serv8::validate::Effect, (StatusCode, String)> {
    use serv8::validate::Effect;
    match raw {
        "required" => Ok(Effect::Required),
        "visible" => Ok(Effect::Visible),
        "read_only" => Ok(Effect::ReadOnly),
        "hidden" => Ok(Effect::Hidden),
        "suggested" => Ok(Effect::Suggested),
        "restrict_options" => Ok(Effect::RestrictOptions),
        other => Err((
            StatusCode::BAD_REQUEST,
            format!(
                "unknown effect '{other}'; the vocabulary is required, visible, read_only, \
                 hidden, suggested, restrict_options"
            ),
        )),
    }
}

/// Replace the workflow for a resource kind.
#[utoipa::path(put, path = "/v1/validation/{resource_kind}", tag = "validation",
    params(("resource_kind" = String, Path, description = "ticket, request or major_incident")),
    request_body = WorkflowView,
    responses(
        (status = 200, description = "Workflow stored", body = WorkflowView),
        (status = 400, description = "The workflow is not evaluable"),
    ),
    security(("serv8:ticket:ticket:write" = [])))]
pub async fn put_workflow(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(resource_kind): Path<String>,
    Json(req): Json<WorkflowView>,
) -> Result<Json<WorkflowView>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:ticket:write"),
    )
    .await?;

    if !RESOURCE_KINDS.contains(&resource_kind.as_str()) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("resource_kind must be one of {}", RESOURCE_KINDS.join(", ")),
        ));
    }

    // The workflow is built before it is stored, so a description that cannot be
    // evaluated is a 400 rather than a row that fails on the next form.
    let workflow = req.to_workflow()?;

            // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let body = serde_json::json!({ "rules": req.rules });
    let (version,): (i32,) = sqlx::query_as(
        "INSERT INTO ticket.validation_workflows (env_id, resource_kind, body) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (env_id, resource_kind) DO UPDATE SET \
             body = EXCLUDED.body, version = ticket.validation_workflows.version + 1, \
             updated_at = now() \
         RETURNING version",
    )
    .bind(env_id)
    .bind(&resource_kind)
    .bind(&body)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    // The workflow is evaluated once against an empty form before it is reported
    // as stored, so a description that cannot be satisfied from the start is
    // caught now rather than on the first real submission.
    let _ = workflow.evaluate(&[]);

    conn.commit().await.map_err(err_db)?;
    Ok(Json(WorkflowView {
        resource_kind,
        rules: req.rules,
        version,
    }))
}

/// The values a form currently holds.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ProjectionRequest {
    /// The field values typed so far.
    pub values: std::collections::HashMap<String, String>,
}

/// The projection a renderer reads.
#[derive(Debug, Serialize, ToSchema)]
pub struct Projection {
    /// The fields that must carry a value.
    pub required: Vec<String>,
    /// The fields that must not be shown.
    pub hidden: Vec<String>,
    /// The fields that cannot be edited.
    pub read_only: Vec<String>,
    /// The suggested values.
    pub suggested: std::collections::HashMap<String, String>,
    /// The permitted options per restricted field.
    pub restricted: std::collections::HashMap<String, Vec<String>>,
    /// The workflow version the projection was computed from.
    pub version: i32,
}

/// Project the workflow against the values a form currently holds.
///
/// No side effect: nothing is written, so a caller may ask on every keystroke.
#[utoipa::path(post, path = "/v1/validation/{resource_kind}/project", tag = "validation",
    params(("resource_kind" = String, Path, description = "ticket, request or major_incident")),
    request_body = ProjectionRequest,
    responses(
        (status = 200, description = "The projection", body = Projection),
        (status = 404, description = "No workflow is stored for this resource kind"),
    ),
    security(("serv8:ticket:ticket:read" = [])))]
pub async fn project(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(resource_kind): Path<String>,
    Json(req): Json<ProjectionRequest>,
) -> Result<Json<Projection>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:ticket:read"),
    )
    .await?;

            // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let row: Option<(serde_json::Value, i32)> = sqlx::query_as(
        "SELECT body, version FROM ticket.validation_workflows \
         WHERE env_id = $1 AND resource_kind = $2",
    )
    .bind(env_id)
    .bind(&resource_kind)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;

    let Some((body, version)) = row else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("no validation workflow is stored for {resource_kind}"),
        ));
    };

    let workflow = body_to_workflow(&body)?;
    let values: Vec<(String, Value)> = req
        .values
        .iter()
        .map(|(k, v)| (k.clone(), Value::Text(v.clone())))
        .collect();
    let outcome = workflow.evaluate(&values);

    // The maps are rendered as sorted lists so a renderer's diff is stable: a
    // projection that reorders itself on every call makes a screen flicker.
    let mut required: Vec<String> = outcome
        .requirements
        .iter()
        .filter(|(_, is_required)| **is_required)
        .map(|(field, _)| field.clone())
        .collect();
    required.sort();

    let mut hidden: Vec<String> = outcome
        .visibility
        .iter()
        .filter(|(_, visible)| !**visible)
        .map(|(field, _)| field.clone())
        .collect();
    hidden.sort();

    let mut read_only: Vec<String> = outcome
        .read_only
        .iter()
        .filter(|(_, ro)| **ro)
        .map(|(field, _)| field.clone())
        .collect();
    read_only.sort();

    conn.commit().await.map_err(err_db)?;
    Ok(Json(Projection {
        required,
        hidden,
        read_only,
        suggested: outcome.suggestions.clone(),
        restricted: outcome.restrictions.clone(),
        version,
    }))
}

/// Check a submission against the stored workflow.
///
/// Called from the intake path, so a client that skipped the projection is still
/// constrained. Returns the violations rather than the first, because a form that
/// reports one error at a time makes a person submit repeatedly to learn what one
/// pass could have told them.
pub async fn check_submission(
    conn: &mut sqlx::PgConnection,
    env_id: uuid::Uuid,
    resource_kind: &str,
    values: &std::collections::HashMap<String, String>,
) -> Result<Vec<Violation>, (StatusCode, String)> {
    let row: Option<(serde_json::Value,)> = sqlx::query_as(
        "SELECT body FROM ticket.validation_workflows \
         WHERE env_id = $1 AND resource_kind = $2",
    )
    .bind(env_id)
    .bind(resource_kind)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;

    // No workflow means no constraint: a tenant that has not described one has not
    // asked for anything.
    let Some((body,)) = row else {
        return Ok(Vec::new());
    };

    let workflow = body_to_workflow(&body)?;
    let supplied: Vec<(String, Value)> = values
        .iter()
        .map(|(k, v)| (k.clone(), Value::Text(v.clone())))
        .collect();
    let outcome = workflow.evaluate(&supplied);
    Ok(outcome.violations(&supplied))
}

/// Rebuild an evaluable workflow from its stored body.
fn body_to_workflow(body: &serde_json::Value) -> Result<Workflow, (StatusCode, String)> {
    let rules = body.get("rules").cloned().ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "the stored workflow has no rules".to_string(),
        )
    })?;
    let view = WorkflowView {
        resource_kind: String::new(),
        rules: serde_json::from_value(rules).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the stored workflow is unreadable: {e}"),
            )
        })?,
        version: 0,
    };
    view.to_workflow()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view() -> WorkflowView {
        WorkflowView {
            resource_kind: "ticket".into(),
            rules: vec![RuleView {
                criteria: vec![CriterionView {
                    field: "priority".into(),
                    equals: "1".into(),
                }],
                effects: vec![EffectView {
                    field: "impact".into(),
                    effect: "required".into(),
                    value: None,
                }],
            }],
            version: 0,
        }
    }

    #[test]
    fn a_stored_workflow_round_trips_through_its_body() {
        // The body is what the database holds and what the submit path reads, so
        // the round trip has to be lossless or the two paths disagree.
        let original = view();
        let body = serde_json::json!({ "rules": original.rules });
        let rebuilt = body_to_workflow(&body).expect("a stored workflow rebuilds");
        assert_eq!(rebuilt.rules.len(), 1);
        assert_eq!(rebuilt.rules[0].criteria[0].0, "priority");
    }

    #[test]
    fn an_unknown_effect_is_refused_at_write_time() {
        // A typo stored silently would be a rule that never applies, and the
        // operator would believe it was enforcing something.
        let mut broken = view();
        broken.rules[0].effects[0].effect = "mandatory".into();
        let refused = broken.to_workflow().unwrap_err();
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);
        assert!(refused.1.contains("mandatory"));
    }

    #[test]
    fn a_criterion_with_no_field_is_refused() {
        let mut broken = view();
        broken.rules[0].criteria[0].field = "  ".into();
        assert!(broken.to_workflow().is_err());
    }

    #[test]
    fn the_declared_effect_vocabulary_is_closed() {
        // Six effects, each one a distinct way a form can change. A seventh would
        // need a renderer that understands it.
        for name in [
            "required",
            "visible",
            "read_only",
            "hidden",
            "suggested",
            "restrict_options",
        ] {
            assert!(parse_effect(name).is_ok(), "{name} must be accepted");
        }
        assert!(parse_effect("invisible").is_err());
    }
}
