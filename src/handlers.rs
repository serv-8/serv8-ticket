// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! HTTP surface for Serv8:Ticket (`DESIGN.md` section 4).
//!
//! Three families: intake, the ticket lifecycle, and the gated writes. Every
//! gated write asks Serv8:Agent before applying, and a park leaves the ticket in
//! a state the agent cannot advance.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use serv8::agent::contracts::GateVerdict;
use serv8::ticket::contracts::{events, ClockState, TicketState};

use crate::store;

/// Shared handler state.
#[derive(Clone)]
pub struct AppState {
    /// The capped pool, owned by the shell.
    pub pool: PgPool,
    /// The ShellConfig, needed for token verification and outbound calls.
    pub shell_config: Arc<sentin8::shell::ShellConfig>,
    /// Workload registry for the certificate-first path.
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
    /// The Shield policy engine.
    pub policy: Arc<sentin8::shield::PolicyEngine>,
    /// The shared policy admin surface.
    pub admin: sentin8::shield::admin::SharedAdminState,
    /// Where Serv8:Agent listens. Empty disables gating, which fails closed.
    pub agent_url: String,
    /// Where Serv8:Catalog listens.
    pub catalog_url: String,
    /// The transport used for service-to-service calls (cert-presenting).
    pub m2m_http: reqwest::Client,
    /// Where Serv8:Problem listens, for link validation.
    pub problem_url: String,
    /// Where Serv8:Change listens, for link validation.
    pub change_url: String,
    /// Where Serv8:CMDB listens, for link validation.
    pub cmdb_url: String,
    /// A client for the link checks and the request contract.
    ///
    /// Short timeout, low volume: both calls sit on an administrator's or a
    /// responder's write path, which is not what the gated ticket path wants.
    pub http: reqwest::Client,
}

impl sentin8::shield::admin::HasPolicyAdmin for AppState {
    fn policy_admin(&self) -> &sentin8::shield::admin::SharedAdminState {
        &self.admin
    }
}

/// Standard database error mapping - never leaks SQL internals.
pub(crate) fn err_db<E>(e: E) -> (StatusCode, String)
where
    E: std::fmt::Display,
{
    // The wire response must not leak SQL internals, but a generic 500 with no
    // log is unoperable: the operator gets "database error" and no way to find
    // out which statement failed. The detail goes to the service log.
    tracing::error!(error = %e, "database error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "database error".to_string(),
    )
}

/// Liveness probe.
#[utoipa::path(get, path = "/v1/health", tag = "health",
    responses((status = 200, description = "Service is alive")))]
pub async fn health() -> Json<serde_json::Value> {
    // Report the build identity so captain's VERSION column is
    // populated and an operator can verify WHICH binary runs
    // (sentin8-build-info README §2). `id()` is version+git-hash;
    // `build_hash()` is the raw hash captain collapses against.
    Json(serde_json::json!({
        "status": "ok",
        "service": "serv8:ticket",
        "version": sentin8::build_info::id(),
        "build": sentin8::build_info::build_hash(),
    }))
}

// ---------------------------------------------------------------------------
// Intake
// ---------------------------------------------------------------------------

/// One inbound message, as a channel adapter sends it.
#[derive(Debug, Deserialize, ToSchema)]
pub struct IntakeBody {
    /// The channel's own identifier for the message.
    pub external_id: String,
    /// The sender, as the channel knows them.
    pub sender: String,
    /// The subject line, when the channel has one.
    pub subject: Option<String>,
    /// The message body.
    pub body: String,
    /// Whether it is a service request rather than an incident.
    #[serde(default)]
    pub is_request: bool,
}

/// The intake result.
#[derive(Debug, Serialize, ToSchema)]
pub struct IntakeResult {
    /// The ticket the message produced, or the one it already produced.
    pub id: Uuid,
    /// Whether this call created it.
    pub created: bool,
    /// Whether the sender matched a known address.
    pub requester_known: bool,
}

/// Accept a message from a channel.
///
/// Intake is idempotent per `(channel, external_id)`: a redelivered webhook
/// returns the ticket it already opened rather than creating a second one.
#[utoipa::path(post, path = "/v1/intake/{channel}", tag = "intake",
    request_body = IntakeBody,
    params(("channel" = String, Path, description = "The channel code")),
    responses(
        (status = 201, description = "Ticket opened"),
        (status = 200, description = "The message was already ingested"),
    ),
    security(("serv8:ticket:intake:create" = [])))]
pub async fn intake(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(channel): Path<String>,
    Json(req): Json<IntakeBody>,
) -> Result<(StatusCode, Json<IntakeResult>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:intake:create"),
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
    // Idempotency first: the redelivery path must not depend on a constraint
    // violation to be correct.
    if let Some(existing) =
        store::find_by_external_id(&mut conn, env_id, &channel, &req.external_id)
            .await
            .map_err(err_db)?
    {
        // A replay writes nothing, so the read-only transaction is closed
        // cleanly rather than left to the pool's rollback.
        conn.commit().await.map_err(err_db)?;
        return Ok((
            StatusCode::OK,
            Json(IntakeResult {
                id: existing,
                created: false,
                requester_known: true,
            }),
        ));
    }

    // One person, many addresses: a matched address resolves to its subject, so
    // a second address from a known customer is recognised.
    //
    // AUTHENTICATED callers come first. When the request carries a session, the
    // session subject IS the requester - it is the strongest identity available
    // and it is the one the row's SELECT policy compares against
    // (`requester_sub = sentin8_current_subject_id()`). Consulting the address
    // register first wrote tickets under the address hint (the portal asserts
    // `portal-user`), so the person who raised the ticket could never read it
    // back. The register exists for channels with NO session - inbound email, a
    // call the desk logs.
    let session_sub = a
        .claims
        .acting_user_uuid()
        .map(|u| u.to_string())
        .filter(|s| !s.is_empty());

    let matched = store::match_address(&mut conn, env_id, &req.sender)
        .await
        .map_err(err_db)?;
    let (requester_sub, address_id, known) = if let Some(subject) = session_sub {
        // Register the address against the real subject so a later message from
        // the same address matches instead of opening a pending-identity ticket.
        let id: Uuid = sqlx::query_scalar(
            r#"INSERT INTO ticket.requester_addresses (env_id, subject, address, address_kind)
               VALUES ($1, $2, $3, 'email')
               ON CONFLICT (env_id, address) DO UPDATE SET subject = EXCLUDED.subject
               RETURNING id"#,
        )
        .bind(env_id)
        .bind(&subject)
        .bind(&req.sender)
        .fetch_one(&mut *conn)
        .await
        .map_err(err_db)?;
        (subject, Some(id), true)
    } else {
        match matched {
            Some((address_id, subject)) => (subject, Some(address_id), true),
            None => {
                // No session and an unknown sender: a pending-identity ticket a
                // desk agent resolves, never an anonymous record.
                let id: Uuid = sqlx::query_scalar(
                    r#"INSERT INTO ticket.requester_addresses (env_id, subject, address, address_kind)
                       VALUES ($1, $2, $2, 'email')
                       ON CONFLICT (env_id, address) DO UPDATE SET address = EXCLUDED.address
                       RETURNING id"#,
                )
                .bind(env_id)
                .bind(&req.sender)
                .fetch_one(&mut *conn)
                .await
                .map_err(err_db)?;
                (format!("pending_identity:{id}"), Some(id), false)
            }
        }
    };

    let title = req
        .subject
        .clone()
        .unwrap_or_else(|| req.body.chars().take(80).collect());
    let ticket_type = if req.is_request {
        "request"
    } else {
        "incident"
    };

    let id = store::insert_ticket(
        &mut conn,
        env_id,
        ticket_type,
        &title,
        &req.body,
        &requester_sub,
        address_id,
        &channel,
        None,
        Some(&req.external_id),
    )
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.is_unique_violation() => (
            StatusCode::CONFLICT,
            "this message was already ingested".to_string(),
        ),
        other => err_db(other),
    })?;

    // Intake emits the same event for an incident and a service request: both
    // are demand entering the system, and the ticket type is in the payload.
    let event = events::INCIDENT_CREATED;
    let payload = serde_json::json!({
        "ticket_id": id,
        "ticket_type": ticket_type,
        "channel": channel,
        "requester_sub": requester_sub,
    });
    sentin8::bus::outbox::insert_outbox_row(&mut *conn, env_id, "serv8-ticket", event, &payload)
        .await
        .map_err(err_db)?;

    // Commit before returning: the ticket row and its outbox event are one unit
    // of work, and an uncommitted transaction is rolled back when the
    // connection returns to the pool.
    conn.commit().await.map_err(err_db)?;

    Ok((
        StatusCode::CREATED,
        Json(IntakeResult {
            id,
            created: true,
            requester_known: known,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Tickets
// ---------------------------------------------------------------------------

/// A ticket as the API exposes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct TicketView {
    /// The ticket.
    pub id: Uuid,
    /// Incident or request.
    pub ticket_type: String,
    /// Where it is.
    pub state: String,
    /// Its summary.
    pub title: String,
    /// Its body.
    pub body: String,
    /// Who raised it.
    pub requester_sub: String,
    /// Priority.
    pub priority: Option<i16>,
    /// The channel.
    pub channel: String,
    /// The applied commitment.
    pub service_level_id: Option<Uuid>,
    /// The applied selection rule.
    pub commitment_rule_id: Option<Uuid>,
    /// The minimum live clock.
    pub next_escalation_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The response promise was missed.
    pub tto_passed: bool,
    /// The update promise was missed.
    pub ttu_passed: bool,
    /// The resolution promise was missed.
    pub ttr_passed: bool,
    /// Whether the ticket has escalated.
    pub escalated: bool,
    /// Whether a gated write is parked.
    pub awaiting_approval: bool,
    /// The accumulated customer-held minutes.
    pub pending_total_minutes: i32,
    /// Whether the clock is currently paused.
    pub clock_paused: bool,
    /// When it opened.
    pub opened_at: chrono::DateTime<chrono::Utc>,
}

impl From<store::TicketRow> for TicketView {
    fn from(r: store::TicketRow) -> Self {
        Self {
            id: r.id,
            ticket_type: r.ticket_type,
            state: r.state,
            title: r.title,
            body: r.body,
            requester_sub: r.requester_sub,
            priority: r.priority,
            channel: r.channel,
            service_level_id: r.service_level_id,
            commitment_rule_id: r.commitment_rule_id,
            next_escalation_at: r.next_escalation_at,
            tto_passed: r.tto_passed,
            ttu_passed: r.ttu_passed,
            ttr_passed: r.ttr_passed,
            escalated: r.escalated,
            awaiting_approval: r.awaiting_approval,
            pending_total_minutes: r.pending_total_minutes,
            clock_paused: r.pending_since.is_some(),
            opened_at: r.opened_at,
        }
    }
}

/// The ticket list query.
#[derive(Debug, Deserialize)]
pub struct TicketQuery {
    /// Filter to one state.
    pub state: Option<String>,
    /// Page size, capped.
    pub limit: Option<i64>,
}

/// List tickets.
#[utoipa::path(get, path = "/v1/incidents", tag = "tickets",
    params(
        ("state" = Option<String>, Query, description = "State filter"),
        ("limit" = Option<i64>, Query, description = "Page size"),
    ),
    responses((status = 200, description = "Tickets visible to the caller")),
    security(("serv8:ticket:incident:read" = [])))]
pub async fn list_tickets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TicketQuery>,
) -> Result<Json<Vec<TicketView>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:incident:read"),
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

    let ids = sqlx::query_scalar::<_, Uuid>(
        r#"SELECT id FROM ticket.tickets
           WHERE env_id = $1
             AND ($2::text IS NULL OR state = $2)
           ORDER BY next_escalation_at NULLS LAST, opened_at DESC
           LIMIT $3"#,
    )
    .bind(env_id)
    .bind(q.state.as_deref())
    .bind(q.limit.unwrap_or(100).clamp(1, 500))
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(row) = store::find_ticket(&mut conn, env_id, id)
            .await
            .map_err(err_db)?
        {
            out.push(TicketView::from(row));
        }
    }
    conn.commit().await.map_err(err_db)?;
    Ok(Json(out))
}

/// Read one ticket.
#[utoipa::path(get, path = "/v1/incidents/{id}", tag = "tickets",
    params(("id" = Uuid, Path, description = "Ticket id")),
    responses(
        (status = 200, description = "The ticket"),
        (status = 404, description = "Not visible to this caller"),
    ),
    security(("serv8:ticket:incident:read" = [])))]
pub async fn get_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
) -> Result<Json<TicketView>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:incident:read"),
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
    let Some(row) = store::find_ticket(&mut conn, env_id, ticket_id)
        .await
        .map_err(err_db)?
    else {
        return Err((StatusCode::NOT_FOUND, "no such ticket".to_string()));
    };
    conn.commit().await.map_err(err_db)?;
    Ok(Json(TicketView::from(row)))
}

/// The body for triaging a ticket.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TriageBody {
    /// `incident` or `request`.
    pub ticket_type: Option<String>,
    /// Priority 1 to 4.
    pub priority: Option<u8>,
    /// The catalogue item to classify against.
    pub item_id: Option<Uuid>,
    /// The urgency.
    pub urgency: Option<String>,
    /// The impact.
    pub impact: Option<String>,
    /// The human assignee.
    pub assigned_sub: Option<String>,
}

/// Classify and route a ticket, resolving its commitment in the same act.
///
/// The commitment resolution is one call to the catalogue's resolver, and the
/// matched rule is recorded on the ticket so the choice is auditable. No caller
/// reimplements the selection precedence.
#[utoipa::path(patch, path = "/v1/incidents/{id}", tag = "tickets",
    request_body = TriageBody,
    params(("id" = Uuid, Path, description = "Ticket id")),
    responses(
        (status = 200, description = "Triaged"),
        (status = 409, description = "Illegal transition"),
    ),
    security(("serv8:ticket:incident:update" = [])))]
pub async fn triage_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    Json(req): Json<TriageBody>,
) -> Result<Json<TicketView>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:incident:update"),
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
    let Some(current) = store::find_ticket(&mut conn, env_id, ticket_id)
        .await
        .map_err(err_db)?
    else {
        return Err((StatusCode::NOT_FOUND, "no such ticket".to_string()));
    };

    let from = parse_state(&current.state);
    if !matches!(from, TicketState::New) {
        return Err((
            StatusCode::CONFLICT,
            format!("a ticket in state '{}' is already triaged", current.state),
        ));
    }

    // Resolve the commitment through the definition plane. A failure here parks
    // the ticket as unclassified rather than guessing a contract.
    let mut commitment: Option<(Option<Uuid>, Option<Uuid>)> = None;
    if let Some(item_id) = req.item_id {
        match resolve_commitment(
            &state,
            env_id,
            &a,
            &headers,
            item_id,
            req.priority.unwrap_or(3),
            req.ticket_type.as_deref().unwrap_or("incident"),
        )
        .await
        {
            Ok((sl, rule)) => commitment = Some((sl, rule)),
            Err(e) => {
                tracing::warn!(error = %e, "commitment resolution unavailable; ticket stays unclassified")
            }
        }
    }

    // The UPDATE's row count is the authority on whether the triage landed: an
    // RLS `USING` clause filters the row out SILENTLY (no error, zero rows), so
    // an unchecked `execute` reports success for a write that changed nothing -
    // the desk saw a 200 and the ticket stayed `new`. Reporting the affected
    // count turns that into an honest refusal.
    let updated = sqlx::query(
        r#"UPDATE ticket.tickets
           SET state = 'triaged',
               ticket_type = COALESCE($3, ticket_type),
               priority = COALESCE($4, priority),
               item_id = COALESCE($5, item_id),
               urgency = COALESCE($6, urgency),
               impact = COALESCE($7, impact),
               assigned_sub = COALESCE($8, assigned_sub),
               service_level_id = COALESCE($9, service_level_id),
               commitment_rule_id = COALESCE($10, commitment_rule_id)
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(ticket_id)
    .bind(req.ticket_type.as_deref())
    .bind(req.priority.map(i16::from))
    .bind(req.item_id)
    .bind(req.urgency.as_deref())
    .bind(req.impact.as_deref())
    .bind(req.assigned_sub.as_deref())
    .bind(commitment.and_then(|(sl, _)| sl))
    .bind(commitment.and_then(|(_, rule)| rule))
    .execute(&mut *conn)
    .await
    .map_err(err_db)?
    .rows_affected();
    if updated == 0 {
        return Err((
            StatusCode::FORBIDDEN,
            "the ticket exists but is not yours to triage".to_string(),
        ));
    }

    let payload = serde_json::json!({
        "ticket_id": ticket_id,
        "state": "triaged",
        "priority": req.priority,
        "item_id": req.item_id,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *conn,
        env_id,
        "serv8-ticket",
        events::INCIDENT_UPDATED,
        &payload,
    )
    .await
    .map_err(err_db)?;

    let row = store::find_ticket(&mut conn, env_id, ticket_id)
        .await
        .map_err(err_db)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "no such ticket".to_string()))?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(TicketView::from(row)))
}

/// The body for a state transition.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TransitionBody {
    /// The target state.
    pub to: String,
    /// The resolution code, required to resolve.
    pub resolution_code: Option<String>,
}

/// Move a ticket through the lifecycle.
///
/// The closed transition set is enforced here and in storage. Reopening a
/// ticket is a baseline reset: the resolution clock restarts and a passed
/// deadline is cleared rather than retained as a permanent breach.
#[utoipa::path(post, path = "/v1/incidents/{id}/transition", tag = "tickets",
    request_body = TransitionBody,
    params(("id" = Uuid, Path, description = "Ticket id")),
    responses(
        (status = 200, description = "Transitioned"),
        (status = 409, description = "Illegal transition"),
        (status = 422, description = "A resolution needs a resolution code"),
    ),
    security(("serv8:ticket:incident:update" = [])))]
pub async fn transition_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    Json(req): Json<TransitionBody>,
) -> Result<Json<TicketView>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:incident:update"),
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
    let Some(current) = store::find_ticket(&mut conn, env_id, ticket_id)
        .await
        .map_err(err_db)?
    else {
        return Err((StatusCode::NOT_FOUND, "no such ticket".to_string()));
    };

    let from = parse_state(&current.state);
    let to = parse_state(&req.to);
    if req.to != state_code(to) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("unknown state '{}'", req.to),
        ));
    }
    if !crate::domain::may_transition(from, to) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "a ticket cannot move from '{}' to '{}'",
                current.state, req.to
            ),
        ));
    }

    if to == TicketState::Resolved
        && req
            .resolution_code
            .as_deref()
            .map(|c| c.trim().is_empty())
            .unwrap_or(true)
    {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "a resolution requires a resolution code".to_string(),
        ));
    }

    // Reopening resets the baseline: the resolution clock restarts from now and
    // the passed flags are cleared, so every reopened ticket does not count
    // against the team permanently.
    let reopening = from == TicketState::Resolved && to == TicketState::InProgress;

    sqlx::query(
        r#"UPDATE ticket.tickets
           SET state = $3,
               resolution_code = COALESCE($4, resolution_code),
               resolved_at = CASE WHEN $3 = 'resolved' THEN now() ELSE resolved_at END,
               closed_at = CASE WHEN $3 = 'closed' THEN now() ELSE closed_at END,
               pending_since = CASE WHEN $3 = 'awaiting_customer' THEN now() ELSE NULL END,
               reopened_at = CASE WHEN $5 THEN now() ELSE reopened_at END,
               ttr_passed = CASE WHEN $5 THEN false ELSE ttr_passed END,
               ttu_passed = CASE WHEN $5 THEN false ELSE ttu_passed END,
               escalated = CASE WHEN $5 THEN false ELSE escalated END
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(ticket_id)
    .bind(state_code(to))
    .bind(req.resolution_code.as_deref())
    .bind(reopening)
    .execute(&mut *conn)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.is_check_violation() => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "the transition violates a ticket invariant".to_string(),
        ),
        other => err_db(other),
    })?;

    let event = match to {
        TicketState::Resolved => events::INCIDENT_RESOLVED,
        TicketState::Closed => events::INCIDENT_CLOSED,
        _ => events::INCIDENT_UPDATED,
    };
    let payload = serde_json::json!({
        "ticket_id": ticket_id,
        "from": current.state,
        "to": req.to,
        "resolution_code": req.resolution_code,
    });
    sentin8::bus::outbox::insert_outbox_row(&mut *conn, env_id, "serv8-ticket", event, &payload)
        .await
        .map_err(err_db)?;

    let row = store::find_ticket(&mut conn, env_id, ticket_id)
        .await
        .map_err(err_db)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "no such ticket".to_string()))?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(TicketView::from(row)))
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

/// The body for appending a message.
#[derive(Debug, Deserialize, ToSchema)]
pub struct MessageBody {
    /// The text.
    pub body: String,
    /// `human`, `agent` or `system`.
    #[serde(default = "default_human")]
    pub author_kind: String,
    /// Whether it is invisible to the requester.
    #[serde(default)]
    pub internal: bool,
}

fn default_human() -> String {
    "human".to_string()
}

/// Append a message. An agent-authored message restarts the update clock.
#[utoipa::path(post, path = "/v1/incidents/{id}/messages", tag = "tickets",
    request_body = MessageBody,
    params(("id" = Uuid, Path, description = "Ticket id")),
    responses((status = 201, description = "Message appended")),
    security(("serv8:ticket:message:create" = [])))]
pub async fn append_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    Json(req): Json<MessageBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:message:create"),
    )
    .await?;

    if !matches!(req.author_kind.as_str(), "human" | "agent" | "system") {
        return Err((
            StatusCode::BAD_REQUEST,
            "author_kind must be human, agent or system".to_string(),
        ));
    }

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let seq = store::append_message(
        &mut conn,
        env_id,
        ticket_id,
        &a.claims.sub,
        &req.author_kind,
        &req.body,
        req.internal,
    )
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "seq": seq }))))
}

/// Read a ticket's thread.
#[utoipa::path(get, path = "/v1/incidents/{id}/messages", tag = "tickets",
    params(("id" = Uuid, Path, description = "Ticket id")),
    responses((status = 200, description = "The thread visible to the caller")),
    security(("serv8:ticket:incident:read" = [])))]
pub async fn list_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
) -> Result<Json<Vec<serde_json::Value>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:incident:read"),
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
    let rows = store::list_messages(&mut conn, env_id, ticket_id)
        .await
        .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.into_iter()
            .map(|(seq, author_sub, author_kind, body, internal, at)| {
                serde_json::json!({
                    "seq": seq,
                    "author_sub": author_sub,
                    "author_kind": author_kind,
                    "body": body,
                    "internal": internal,
                    "at": at,
                })
            })
            .collect(),
    ))
}

// ---------------------------------------------------------------------------
// Gated writes
// ---------------------------------------------------------------------------

/// The body for resolving a ticket through the gate.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ResolveBody {
    /// The resolution code.
    pub resolution_code: String,
    /// The run's confidence in basis points. Absent parks.
    pub confidence_bp: Option<u16>,
    /// Idempotency key for the gate evaluation.
    pub idempotency_key: String,
}

/// Resolve a ticket behind the autonomy gate.
///
/// The gate is asked first, and a park leaves the ticket in the awaiting state
/// with the decision recorded. Only an `allow` applies the resolution.
#[utoipa::path(post, path = "/v1/incidents/{id}/resolve", tag = "gated",
    request_body = ResolveBody,
    params(("id" = Uuid, Path, description = "Ticket id")),
    responses(
        (status = 200, description = "Resolved"),
        (status = 202, description = "Parked for approval"),
        (status = 403, description = "The gate refused the write"),
    ),
    security(("serv8:ticket:incident:resolve" = [])))]
pub async fn resolve_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    Json(req): Json<ResolveBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:incident:resolve"),
    )
    .await?;

    if req.resolution_code.trim().is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "a resolution requires a resolution code".to_string(),
        ));
    }

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let Some(current) = store::find_ticket(&mut conn, env_id, ticket_id)
        .await
        .map_err(err_db)?
    else {
        return Err((StatusCode::NOT_FOUND, "no such ticket".to_string()));
    };

    // Ask the gate. An unreachable governance plane refuses, which is the
    // correct direction: a gated write must not proceed because it could not be
    // checked.
    let verdict = gate(&state, env_id, &headers, &a,
        "resolve",
        "production",
        req.confidence_bp,
        ticket_id,
        &req.idempotency_key,
    )
    .await?;

    match verdict {
        GateVerdict::Allow => {}
        GateVerdict::Park {
            reason,
            gate_decision_id,
        } => {
            sqlx::query(
                r#"UPDATE ticket.tickets
                   SET awaiting_approval = true, approval_ref = $3, state = 'awaiting_approval'
                   WHERE env_id = $1 AND id = $2"#,
            )
            .bind(env_id)
            .bind(ticket_id)
            .bind(gate_decision_id)
            .execute(&mut *conn)
            .await
            .map_err(err_db)?;
            return Ok((
                StatusCode::ACCEPTED,
                Json(serde_json::json!({
                    "parked": true,
                    "reason": format!("{reason:?}").to_lowercase(),
                    "approval_ref": gate_decision_id,
                })),
            ));
        }
        GateVerdict::Deny { reason } => {
            return Err((
                StatusCode::FORBIDDEN,
                format!("the gate refused the write: {reason:?}"),
            ));
        }
    }

    let from = parse_state(&current.state);
    if !crate::domain::may_transition(from, TicketState::Resolved) {
        return Err((
            StatusCode::CONFLICT,
            format!("a ticket in state '{}' cannot be resolved", current.state),
        ));
    }

    sqlx::query(
        r#"UPDATE ticket.tickets
           SET state = 'resolved', resolution_code = $3, resolved_at = now()
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(ticket_id)
    .bind(&req.resolution_code)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;

    let payload = serde_json::json!({
        "ticket_id": ticket_id,
        "resolution_code": req.resolution_code,
        "agent": a.claims.sub,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *conn,
        env_id,
        "serv8-ticket",
        events::INCIDENT_RESOLVED,
        &payload,
    )
    .await
    .map_err(err_db)?;

    // Commit before returning: the write above is the whole point of the
    // request, and an uncommitted transaction is rolled back when the
    // connection returns to the pool.
    conn.commit().await.map_err(err_db)?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "resolved": true })),
    ))
}

// ---------------------------------------------------------------------------
// Major incidents
// ---------------------------------------------------------------------------

/// Declare a major incident.
#[utoipa::path(post, path = "/v1/major-incidents", tag = "major",
    request_body = MajorIncidentBody,
    responses(
        (status = 201, description = "Declared"),
        (status = 409, description = "A declaration is already open for this service"),
    ),
    security(("serv8:ticket:major:declare" = [])))]
pub async fn declare_major_incident(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MajorIncidentBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:major:declare"),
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

    // One open declaration per service. The partial unique index is the
    // authority; this check turns it into a clear conflict rather than a raw
    // constraint error.
    let existing: Option<Uuid> = sqlx::query_scalar(
        r#"SELECT id FROM ticket.major_incidents
           WHERE env_id = $1 AND item_id = $2 AND state = 'declared'"#,
    )
    .bind(env_id)
    .bind(req.item_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    if let Some(id) = existing {
        return Err((
            StatusCode::CONFLICT,
            format!("a major incident is already declared for this service ({id})"),
        ));
    }

    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO ticket.major_incidents (env_id, title, item_id, declarer_sub)
           VALUES ($1, $2, $3, $4) RETURNING id"#,
    )
    .bind(env_id)
    .bind(&req.title)
    .bind(req.item_id)
    .bind(&a.claims.sub)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    let payload = serde_json::json!({
        "major_incident_id": id,
        "item_id": req.item_id,
        "title": req.title,
        "ticket_ids": req.ticket_ids,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *conn,
        env_id,
        "serv8-ticket",
        events::INCIDENT_MAJOR_DECLARED,
        &payload,
    )
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

/// The body for declaring a major incident.
#[derive(Debug, Deserialize, ToSchema)]
pub struct MajorIncidentBody {
    /// A summary for the war room.
    pub title: String,
    /// The affected service.
    pub item_id: Uuid,
    /// The tickets the declaration aggregates.
    #[serde(default)]
    pub ticket_ids: Vec<Uuid>,
}

/// The open major incident board.
#[utoipa::path(get, path = "/v1/major-incidents", tag = "major",
    responses((status = 200, description = "Open declarations")),
    security(("serv8:ticket:incident:read" = [])))]
pub async fn list_major_incidents(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<serde_json::Value>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:incident:read"),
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
    let rows = store::list_open_major_incidents(&mut conn, env_id)
        .await
        .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, title, state, item_id, war_room_ref)| {
                serde_json::json!({
                    "id": id,
                    "title": title,
                    "state": state,
                    "item_id": item_id,
                    "war_room_ref": war_room_ref,
                })
            })
            .collect(),
    ))
}

// ---------------------------------------------------------------------------
// Internal: the deadline writer and the approval apply
// ---------------------------------------------------------------------------

/// The body the deadline owner submits.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DeadlineUpdate {
    /// The response deadline.
    pub response_due_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The response escalation instant.
    pub response_escalation_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The resolution deadline.
    pub resolve_due_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The resolution escalation instant.
    pub resolve_escalation_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The update deadline.
    pub update_due_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The update escalation instant.
    pub update_escalation_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The minimum live clock.
    pub next_escalation_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Apply the denormalised deadlines. This endpoint has exactly one authorized
/// caller: the breach scan that owns the computation.
#[utoipa::path(patch, path = "/v1/incidents/{id}/deadlines", tag = "internal",
    request_body = DeadlineUpdate,
    params(("id" = Uuid, Path, description = "Ticket id")),
    responses((status = 204, description = "Deadlines recorded")),
    security(("serv8:ticket:internal:deadlines" = [])))]
pub async fn write_deadlines(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    Json(req): Json<DeadlineUpdate>,
) -> Result<StatusCode, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:internal:deadlines"),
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
    let d = store::DeadlineSet {
        response_due_at: req.response_due_at,
        response_escalation_at: req.response_escalation_at,
        resolve_due_at: req.resolve_due_at,
        resolve_escalation_at: req.resolve_escalation_at,
        update_due_at: req.update_due_at,
        update_escalation_at: req.update_escalation_at,
        next_escalation_at: req.next_escalation_at,
    };
    store::write_deadlines(&mut conn, env_id, ticket_id, &d)
        .await
        .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(StatusCode::NO_CONTENT)
}

/// The body the workflow engine posts when an approval is decided.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ApprovalApplyBody {
    /// Whether it was approved.
    pub approved: bool,
}

/// Apply an approval decision.
///
/// The approval is only valid while the ticket is still parked. A record that
/// moved since the park applies nothing and the approval is marked stale, which
/// is what stops a decision landing on a ticket that changed underneath it.
#[utoipa::path(post, path = "/v1/internal/approvals/{id}/apply", tag = "internal",
    request_body = ApprovalApplyBody,
    params(("id" = Uuid, Path, description = "Gate decision id")),
    responses(
        (status = 200, description = "Applied"),
        (status = 409, description = "The record moved; the approval is stale"),
    ),
    security(("serv8:ticket:internal:execute" = [])))]
pub async fn apply_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gate_decision_id): Path<Uuid>,
    Json(req): Json<ApprovalApplyBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:internal:execute"),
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

    let parked: Option<Uuid> = sqlx::query_scalar(
        r#"SELECT id FROM ticket.tickets
           WHERE env_id = $1 AND approval_ref = $2 AND awaiting_approval"#,
    )
    .bind(env_id)
    .bind(gate_decision_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;

    let Some(ticket_id) = parked else {
        return Err((
            StatusCode::CONFLICT,
            "the ticket is no longer parked; the approval is stale".to_string(),
        ));
    };

    sqlx::query(
        r#"UPDATE ticket.tickets
           SET awaiting_approval = false, approval_ref = NULL, state = 'in_progress'
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(ticket_id)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "applied": req.approved,
        "ticket_id": ticket_id,
    })))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Rewrite a service base URL onto the tenant the request arrived on.
///
/// The configured base is the service's PLATFORM host
/// (`https://serv8-catalog.ops.sys.<domain>`), which the TLS context middleware
/// resolves to the SYSTEM environment - so the tenant declared in
/// `x-sentin8-env-id` is OVERRIDDEN there and tenant data is invisible. The
/// request itself arrived on a tenant host
/// (`serv8-ticket.{env-slug}.{org-domain}`), whose labels are exactly the
/// environment and organization the caller is operating in, so the SAME labels
/// applied to the peer service's name give a host that carries the tenant.
///
/// A request with no tenant-shaped host (a platform caller) keeps the
/// configured base: there is no tenant to address.
fn tenant_service_base(configured: &str, peer_service: &str, request_host: &str) -> String {
    // The peer's TENANT label is its own first hostname label
    // (`catalog`, `ticket`, ...), not its service-type dashes form
    // (`serv8-catalog`): the platform proxy resolves the dashes form to a
    // different backend entirely.
    let Some((scheme, rest)) = configured.split_once("://") else {
        return configured.to_string();
    };
    let (authority, tail) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let _ = authority;

    // `{service}.{env-slug}.{org-domain}` - at least one label before the env
    // and two after it (org label + registrable domain).
    let labels: Vec<&str> = request_host.split('.').collect();
    if labels.len() < 4 {
        return configured.to_string();
    }
    let tenant: Vec<&str> = labels[1..].to_vec();
    // The peer service keeps ITS name (the first label of the configured
    // authority) and takes the caller's tenant labels.
    let peer_name = configured
        .split_once("://")
        .map(|(_, r)| r)
        .and_then(|r| r.split('.').next())
        .map(|l| {
            l.strip_prefix("serv8-")
                .or_else(|| l.strip_prefix("sentin8-"))
                .unwrap_or(l)
        })
        .unwrap_or(peer_service);
    format!("{scheme}://{}.{}", peer_name, tenant.join(".")) + tail
}


async fn resolve_commitment(
    state: &AppState,
    env_id: Uuid,
    _auth: &sentin8::auth::client::AuthContext,
    headers: &HeaderMap,
    item_id: Uuid,
    priority: u8,
    request_type: &str,
) -> anyhow::Result<(Option<Uuid>, Option<Uuid>)> {
    let body = serde_json::json!({
        "request_type": request_type,
        "priority": priority,
        "item_id": item_id,
    });
    // NO bearer is forwarded. This call presents the `ticket` workload
    // CERTIFICATE, so the catalogue authenticates `m2m-ticket` and resolves
    // that workload's own live scopes.
    //
    // Forwarding the caller's bearer here was a two-sided defect. The shield's
    // live resolver does not swap the principal: it looks up `userinfo` for the
    // token it is handed and installs THOSE scopes on the certificate's
    // subject. So a desk agent's token replaced `m2m-ticket`'s scopes with the
    // agent's, the certificate's own entitlements were discarded, and the
    // catalogue refused the resolver 403 - every triage left the ticket
    // unclassified. Sending `claims.jti` (a token IDENTIFIER, not a JWT) was
    // the earlier form of the same mistake: a credential no issuer ever signed.
    //
    // A machine-to-machine call carries exactly one credential, the workload
    // certificate, and the grant for it lives in this service's `M2M_GRANTS`.
    // Address the TENANT host of the catalogue, not its platform host.
    //
    // The platform host (`serv8-catalog.ops.sys.<domain>`) is a SYSTEM-env
    // address: the service's TLS context middleware resolves the SNI to the
    // system environment and overrides `x-sentin8-env-id` with it, so the
    // resolver looked for selection rules in the SYSTEM env and found none -
    // every ticket stayed unclassified. The tenant host
    // (`serv8-catalog.{env}.{org}.{domain}`) carries the caller's environment,
    // which is the definition plane the commitment lives on.
    let request_host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let catalog_base = tenant_service_base(&state.catalog_url, "serv8-catalog", &request_host);
    let resp = state
        .m2m_http
        .post(format!(
            "{}/v1/resolve-commitment",
            catalog_base.trim_end_matches('/')
        ))
        .header("x-sentin8-env-id", env_id.to_string())
        .json(&body)
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("catalogue resolver answered {}", resp.status());
    }
    let v: serde_json::Value = resp.json().await?;
    Ok((
        v.get("service_level_id")
            .and_then(|x| x.as_str())
            .and_then(|s| Uuid::parse_str(s).ok()),
        v.get("rule_id")
            .and_then(|x| x.as_str())
            .and_then(|s| Uuid::parse_str(s).ok()),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn gate(
    state: &AppState,
    env_id: Uuid,
    headers: &HeaderMap,
    auth: &sentin8::auth::client::AuthContext,
    action: &str,
    risk_class: &str,
    confidence_bp: Option<u16>,
    record_id: Uuid,
    idempotency_key: &str,
) -> Result<GateVerdict, (StatusCode, String)> {
    let agent_base = tenant_service_base(
        &state.agent_url,
        "serv8-agent",
        headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
    );
    tracing::debug!(base = %agent_base, "gate target");
    if state.agent_url.trim().is_empty() {
        // A missing governance endpoint refuses rather than allows: a gated
        // write must not proceed because it could not be checked.
        return Ok(GateVerdict::Deny {
            reason: serv8::agent::contracts::DenyReason::NoBinding,
        });
    }
    let body = serde_json::json!({
        "agent_name": auth.claims.sub,
        "action": action,
        "risk_class": risk_class,
        "confidence_bp": confidence_bp,
        "record_ref": record_id.to_string(),
        "idempotency_key": idempotency_key,
    });
    let resp = state
        .m2m_http
        .post(format!(
            "{}/v1/gate/evaluate",
            // Same tenant rewrite as the catalogue resolve: the platform host
            // pins the SYSTEM env and the gate would evaluate against it.
            agent_base.trim_end_matches('/')
        ))
        // NO bearer is forwarded: this is a certificate call as `m2m-ticket`,
        // and the gate grants that workload `serv8:agent:internal:gate`.
        //
        // Forwarding the caller's bearer broke the gate in the same way it
        // broke the resolver: the shield resolves identity FOR THE TOKEN IT IS
        // HANDED and installs those scopes on the certificate's subject. The
        // desk agent's token replaced `m2m-ticket`'s scopes, `internal:gate`
        // vanished, and every gated resolve answered 403 with an empty-scopes
        // warning in the agent log.
        .header("x-sentin8-env-id", env_id.to_string())
        .json(&body)
        .send()
        .await
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
    if !resp.status().is_success() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            format!("gate evaluation answered {}", resp.status()),
        ));
    }
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let result = v.get("result").and_then(|x| x.as_str()).unwrap_or("deny");
    Ok(match result {
        "allow" => GateVerdict::Allow,
        "park" => GateVerdict::Park {
            reason: serv8::agent::contracts::ParkReason::RiskClass,
            gate_decision_id: v
                .get("gate_decision_id")
                .and_then(|x| x.as_str())
                .and_then(|s| Uuid::parse_str(s).ok())
                .unwrap_or_default(),
        },
        _ => GateVerdict::Deny {
            reason: serv8::agent::contracts::DenyReason::NoBinding,
        },
    })
}

fn parse_state(raw: &str) -> TicketState {
    match raw {
        "new" => TicketState::New,
        "triaged" => TicketState::Triaged,
        "in_progress" => TicketState::InProgress,
        "awaiting_customer" => TicketState::AwaitingCustomer,
        "pending_change" => TicketState::PendingChange,
        "resolved" => TicketState::Resolved,
        "closed" => TicketState::Closed,
        "rejected" => TicketState::Rejected,
        "major" => TicketState::Major,
        "awaiting_approval" => TicketState::AwaitingApproval,
        // An unknown state string is treated as `new`, which can only move
        // forward: the mistake degrades toward triage, never toward closure.
        _ => TicketState::New,
    }
}

fn state_code(state: TicketState) -> &'static str {
    match state {
        TicketState::New => "new",
        TicketState::Triaged => "triaged",
        TicketState::InProgress => "in_progress",
        TicketState::AwaitingCustomer => "awaiting_customer",
        TicketState::PendingChange => "pending_change",
        TicketState::Resolved => "resolved",
        TicketState::Closed => "closed",
        TicketState::Rejected => "rejected",
        TicketState::Major => "major",
        TicketState::AwaitingApproval => "awaiting_approval",
    }
}

/// The clock state derived from a ticket row, for the breach scan.
pub fn clock_of(row: &store::TicketRow, now: chrono::DateTime<chrono::Utc>) -> ClockState {
    ClockState {
        pending_total_minutes: i64::from(row.pending_total_minutes),
        pending_since_secs: row
            .pending_since
            .map(|since| (now - since).num_seconds().max(0)),
    }
}

// ---------------------------------------------------------------------------
// Count endpoints
// ---------------------------------------------------------------------------

/// The count a peer service reads before it changes a shared fact.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReferenceCount {
    /// How many records reference the subject.
    pub count: u64,
    /// A bounded sample of the referencing identifiers.
    ///
    /// Bounded because its purpose is to let an operator recognise what is
    /// blocking, not to be a listing endpoint. A service with four hundred open
    /// tickets needs the number and the first few, not four hundred ids.
    pub ids: Vec<String>,
}

/// The query for a count.
#[derive(Debug, Deserialize)]
pub struct ReferenceQuery {
    /// The catalogue item the caller is asking about.
    pub catalogue_item_id: Uuid,
}

/// Count the tickets still open against a catalogue item.
///
/// Published for the catalogue's retirement guard, which asks the owning service
/// rather than reading its tables (`DESIGN.md` section 5 of the catalogue's
/// design). A ticket is open while its state kind is `open` or `pending`: a
/// pending ticket is not finished, and retiring a service out from under one
/// leaves a requester waiting for an answer that nobody will give.
#[utoipa::path(get, path = "/v1/counts/open-demand", tag = "counts",
    params(("catalogue_item_id" = Uuid, Query, description = "Catalogue item")),
    responses((status = 200, description = "Open tickets against the item", body = ReferenceCount)),
    security(("serv8:ticket:ticket:read" = [])))]
pub async fn count_open_demand(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ReferenceQuery>,
) -> Result<Json<ReferenceCount>, (StatusCode, String)> {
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

    // The state kind lives in the tenant-editable vocabulary, so the count
    // joins it rather than comparing against a hard-coded state name. A tenant
    // that renames a state still gets a correct answer.
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT t.id::text FROM ticket.tickets t \
         JOIN ticket.ticket_states s \
           ON s.env_id = t.env_id AND s.code = t.state \
         WHERE t.env_id = $1 AND t.item_id = $2 AND s.state_kind <> 'closed' \
         ORDER BY t.created_at DESC LIMIT 200",
    )
    .bind(env_id)
    .bind(q.catalogue_item_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(ReferenceCount {
        count: rows.len() as u64,
        ids: rows.into_iter().take(10).map(|(id,)| id).collect(),
    }))
}
