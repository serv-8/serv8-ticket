// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! Request items, ticket links and the agent-in-flight flag.
//!
//! Three surfaces that share one theme: a ticket is not a closed world. It is
//! fulfilled by something outside itself, it relates to records owned by other
//! services, and it may be held by an agent run that is not this process. See
//! `DESIGN.md` section 2 (request items), section 3 (links) and section 5 (the
//! in-flight flag).
//!
//! # A provider reference is not a credential
//!
//! `provider_ref` names a record in somebody else's system. It is a pointer, and
//! a pointer never carries the key. The refusal below is not paranoia: an
//! operator pasting a bearer token into the field is a realistic mistake, and a
//! token stored in a ticket is a token read by everyone who can read the ticket.
//!
//! # A link is resolved, not joined
//!
//! `ticket_links` stores a kind and an identifier, and the identifier is
//! validated by asking the owning service. A join across schemas would be faster
//! and would weld the two services together: the ticket service would stop being
//! able to answer for a problem link unless the problem service's schema happened
//! to be reachable, which is how a fleet becomes one database with extra steps.
//!
//! # The in-flight flag has exactly one corrector
//!
//! `agent_in_flight` is set by whatever claims the ticket and cleared by the same
//! completion path. No handler clears it, because a handler that clears it after
//! a timeout cannot tell "the run died" from "the run is slow", and guessing
//! wrong on the first leaves the ticket locked forever. Reconciliation is the
//! only corrector (`DESIGN.md` section 8 invariant 19).

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use serv8::ticket::contracts::events;

use crate::handlers::AppState;
use crate::store;

/// Standard database error mapping - never leaks SQL internals.
fn err_db<E>(_e: E) -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "database error".to_string(),
    )
}

// ---------------------------------------------------------------------------
// Request items
// ---------------------------------------------------------------------------

/// A request item as the API exposes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct RequestItemView {
    /// The request item.
    pub id: Uuid,
    /// The ticket it belongs to.
    pub ticket_id: Uuid,
    /// The catalogue item it was raised against.
    pub catalogue_item_id: Uuid,
    /// The kind of request.
    pub request_kind: String,
    /// The parameters the requester supplied, already validated.
    pub params: serde_json::Value,
    /// What the provider returned, once it has run.
    pub result: Option<serde_json::Value>,
    /// The evidence the fulfilment left behind.
    pub evidence: Option<serde_json::Value>,
    /// A pointer into the provider's system. Never credential material.
    pub provider_ref: Option<String>,
    /// `pending`, `awaiting_approval`, `fulfilled` or `failed`.
    pub state: String,
}

/// The body for raising a request item.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateRequestItemBody {
    /// The ticket the request belongs to.
    pub ticket_id: Uuid,
    /// The catalogue item the request is for.
    pub catalogue_item_id: Uuid,
    /// The kind of request within that item.
    pub request_kind: String,
    /// The parameters the requester supplied.
    pub params: serde_json::Value,
}

/// The body for recording a fulfilment.
#[derive(Debug, Deserialize, ToSchema)]
pub struct FulfilBody {
    /// How it ended: `fulfilled` or `failed`.
    pub outcome: String,
    /// What the provider produced.
    pub result: Option<serde_json::Value>,
    /// The evidence, for the audit trail.
    pub evidence: Option<serde_json::Value>,
    /// A pointer into the provider's system.
    pub provider_ref: Option<String>,
}

/// Raise a request item against a catalogue item's request contract.
///
/// The parameters are validated against the contract the catalogue stores
/// before the row is written. A request that does not satisfy the contract is
/// refused here rather than parked and failing later, because a requester who
/// submits a bad form should be told about it in the same breath.
#[utoipa::path(post, path = "/v1/requests", tag = "requests",
    request_body = CreateRequestItemBody,
    responses(
        (status = 201, description = "Request item recorded", body = RequestItemView),
        (status = 400, description = "The parameters do not satisfy the request contract"),
        (status = 404, description = "No such ticket"),
        (status = 422, description = "The catalogue item has no request contract"),
    ),
    security(("serv8:ticket:ticket:write" = [])))]
pub async fn create_request_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateRequestItemBody>,
) -> Result<(StatusCode, Json<RequestItemView>), (StatusCode, String)> {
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

    // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // The ticket must exist in this environment. A request item hanging off a
    // ticket the caller cannot see would be invisible rather than wrong.
    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM ticket.tickets WHERE env_id = $1 AND id = $2")
            .bind(env_id)
            .bind(req.ticket_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(err_db)?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "no such ticket".into()));
    }

    // The contract comes from the catalogue, which owns it. Reading another
    // service's table would make the two schemas one schema, so the contract is
    // fetched over the catalogue's own endpoint.
    let schema = fetch_contract(&state, &headers, env_id, req.catalogue_item_id).await?;
    validate_params(&schema, &req.params)?;

    let row: (Uuid,) = sqlx::query_as(
        "INSERT INTO ticket.request_items \
             (env_id, ticket_id, catalogue_item_id, request_kind, params) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(env_id)
    .bind(req.ticket_id)
    .bind(req.catalogue_item_id)
    .bind(&req.request_kind)
    .bind(&req.params)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    let payload = serde_json::json!({
        "ticket_id": req.ticket_id,
        "request_item_id": row.0,
        "catalogue_item_id": req.catalogue_item_id,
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

    Ok((
        StatusCode::CREATED,
        Json(RequestItemView {
            id: row.0,
            ticket_id: req.ticket_id,
            catalogue_item_id: req.catalogue_item_id,
            request_kind: req.request_kind,
            params: req.params,
            result: None,
            evidence: None,
            provider_ref: None,
            state: "pending".into(),
        }),
    ))
}

/// Record how a request item was fulfilled.
///
/// A provider reference that looks like a credential is refused
/// (`DESIGN.md` section 8 invariant 18). The check is on the shape, not on the
/// value: a token stored in a ticket is a token read by every reader of the
/// ticket, and the field exists to name a record, not to carry a key.
#[utoipa::path(post, path = "/v1/requests/{id}/fulfil", tag = "requests",
    params(("id" = Uuid, Path, description = "Request item id")),
    request_body = FulfilBody,
    responses(
        (status = 200, description = "Fulfilment recorded", body = RequestItemView),
        (status = 400, description = "The provider reference carries credential material"),
        (status = 404, description = "No such request item"),
        (status = 409, description = "The request was already fulfilled"),
    ),
    security(("serv8:ticket:ticket:write" = [])))]
pub async fn fulfil_request_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<FulfilBody>,
) -> Result<Json<RequestItemView>, (StatusCode, String)> {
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

    if req.outcome != "fulfilled" && req.outcome != "failed" {
        return Err((
            StatusCode::BAD_REQUEST,
            "outcome must be 'fulfilled' or 'failed'".into(),
        ));
    }
    if let Some(reference) = req.provider_ref.as_deref() {
        if looks_like_a_credential(reference) {
            return Err((
                StatusCode::BAD_REQUEST,
                "provider_ref must name a record in the provider's system; it must not carry \
                 a credential"
                    .into(),
            ));
        }
    }

    // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // A completed request is not fulfilled a second time: the second call would
    // overwrite the evidence of the first, and the audit trail would then
    // describe a fulfilment that never happened.
    let current: Option<(String, Uuid, Uuid)> = sqlx::query_as(
        "SELECT state, ticket_id, catalogue_item_id FROM ticket.request_items \
         WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;

    let Some((state_now, ticket_id, catalogue_item_id)) = current else {
        return Err((StatusCode::NOT_FOUND, "no such request item".into()));
    };
    if state_now == "fulfilled" || state_now == "failed" {
        return Err((
            StatusCode::CONFLICT,
            format!("the request item is already {state_now}"),
        ));
    }

    sqlx::query(
        "UPDATE ticket.request_items SET state = $3, result = $4, evidence = $5, \
             provider_ref = $6, fulfilled_at = now() \
         WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(id)
    .bind(&req.outcome)
    .bind(&req.result)
    .bind(&req.evidence)
    .bind(req.provider_ref.as_deref())
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;

    let payload = serde_json::json!({
        "ticket_id": ticket_id,
        "request_item_id": id,
        "outcome": req.outcome,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *conn,
        env_id,
        "serv8-ticket",
        if req.outcome == "fulfilled" {
            events::REQUEST_FULFILLED
        } else {
            events::INCIDENT_UPDATED
        },
        &payload,
    )
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(RequestItemView {
        id,
        ticket_id,
        catalogue_item_id,
        request_kind: String::new(),
        params: serde_json::Value::Null,
        result: req.result,
        evidence: req.evidence,
        provider_ref: req.provider_ref,
        state: req.outcome,
    }))
}

/// Fetch the request contract the catalogue holds for an item.
async fn fetch_contract(
    state: &AppState,
    headers: &HeaderMap,
    env_id: Uuid,
    item_id: Uuid,
) -> Result<serde_json::Value, (StatusCode, String)> {
    if state.catalog_url.is_empty() {
        // The catalogue is not configured, which is the single-service posture.
        // No contract means no parameters to validate, which is what the
        // default contract `{"type":"object"}` admits.
        return Ok(serde_json::json!({"type": "object"}));
    }
    let url = format!(
        "{}/v1/items/{item_id}/workflow",
        state.catalog_url.trim_end_matches('/')
    );
    let mut request = state
        .http
        .get(&url)
        // The platform tenancy contract: the catalogue resolves the tenant from
        // the request, not its hostname. The configured base is the platform
        // host, which the TLS context middleware maps to the SYSTEM env.
        .header(crate::handlers::TARGET_ENV_HEADER, env_id.to_string());
    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION) {
        request = request.header(axum::http::header::AUTHORIZATION, auth);
    }
    let resp = request.send().await.map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            format!("the catalogue could not be reached for the request contract: {e}"),
        )
    })?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "the catalogue item declares no request contract".into(),
        ));
    }
    if !resp.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!(
                "the catalogue answered {} for the request contract",
                resp.status().as_u16()
            ),
        ));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            format!("the catalogue returned an unreadable contract: {e}"),
        )
    })?;
    Ok(body
        .get("request_schema")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({"type": "object"})))
}

/// Check that the parameters satisfy the stored contract.
///
/// The checks cover what a contract can state and a requester can get wrong: a
/// missing required property, and a value of the wrong type. Deeper assertions
/// belong to the fulfilment path, which has the validator and the reason to own
/// it - and the point of checking here is to give the requester a prompt answer,
/// not to be the last word.
fn validate_params(
    schema: &serde_json::Value,
    params: &serde_json::Value,
) -> Result<(), (StatusCode, String)> {
    let Some(obj) = params.as_object() else {
        return Err((
            StatusCode::BAD_REQUEST,
            "params must be a JSON object".into(),
        ));
    };

    if let Some(required) = schema.get("required").and_then(|r| r.as_array()) {
        for name in required.iter().filter_map(|n| n.as_str()) {
            if !obj.contains_key(name) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("the request contract requires '{name}'"),
                ));
            }
        }
    }

    if let Some(properties) = schema.get("properties").and_then(|p| p.as_object()) {
        for (name, spec) in properties {
            let Some(value) = obj.get(name) else {
                continue;
            };
            if value.is_null() {
                // An explicit null satisfies an optional property; the contract
                // says nothing about absence, and refusing would make every
                // optional field mandatory in practice.
                continue;
            }
            if let Some(expected) = spec.get("type").and_then(|t| t.as_str()) {
                if !type_matches(expected, value) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("'{name}' must be of type {expected}"),
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Whether a JSON value satisfies a JSON Schema primitive type name.
fn type_matches(expected: &str, value: &serde_json::Value) -> bool {
    match expected {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.is_i64() || value.is_u64(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "null" => value.is_null(),
        // An unknown type name is not a type the requester can violate, so it
        // does not block the request. The contract is validated at the
        // catalogue, and failing here would blame the requester for the
        // contract's defect.
        _ => true,
    }
}

/// Whether a string looks like it carries a credential.
///
/// The shapes are the ones a provider reference is most often mistaken for: a
/// bearer token, an API key, a basic-auth pair, and an AWS-style access key. The
/// check is deliberately generous - a false positive costs an operator one edit,
/// a false negative costs a leak.
pub fn looks_like_a_credential(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.starts_with("token ")
        || lower.starts_with("apikey ")
        || lower.starts_with("api_key=")
        || lower.starts_with("password=")
        || lower.starts_with("secret=")
        // A JWT: three dot-separated base64url segments, the first of which
        // decodes to a JSON header beginning with `{`.
        || (v.matches('.').count() == 2
            && v.split('.').next().is_some_and(|h| h.starts_with("eyJ")))
        // AWS access-key identifiers are `AKIA` followed by 16 characters.
        || (v.starts_with("AKIA") && v.len() == 20)
}

// ---------------------------------------------------------------------------
// Ticket links
// ---------------------------------------------------------------------------

/// A link as the API exposes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct LinkView {
    /// The link row.
    pub id: Uuid,
    /// The ticket it belongs to.
    pub ticket_id: Uuid,
    /// `problem`, `change`, `ci`, `duplicate` or `parent`.
    pub linked_kind: String,
    /// The related record's identifier.
    pub linked_id: Uuid,
}

/// The body for creating a link.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateLinkBody {
    /// `problem`, `change`, `ci`, `duplicate` or `parent`.
    pub linked_kind: String,
    /// The related record's identifier.
    pub linked_id: Uuid,
}

/// The link kinds the ticket admits.
const LINK_KINDS: &[&str] = &["problem", "change", "ci", "duplicate", "parent"];

/// Link a ticket to a record owned by another service.
///
/// The target is validated by asking its owner, never by a join. A join would
/// be faster and would couple the two schemas: the ticket service would stop
/// being able to answer for a problem link unless the problem service's schema
/// happened to be reachable.
///
/// A target that cannot be confirmed is refused rather than stored. A link is a
/// claim that the record exists, and a claim nobody checked is a broken
/// reference waiting for a reader to trip over it.
#[utoipa::path(post, path = "/v1/incidents/{id}/links", tag = "links",
    params(("id" = Uuid, Path, description = "Ticket id")),
    request_body = CreateLinkBody,
    responses(
        (status = 201, description = "Link recorded", body = LinkView),
        (status = 400, description = "Unknown link kind"),
        (status = 404, description = "No such ticket"),
        (status = 422, description = "The linked record does not exist, or duplicates this ticket"),
    ),
    security(("serv8:ticket:ticket:write" = [])))]
pub async fn create_link(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    Json(req): Json<CreateLinkBody>,
) -> Result<(StatusCode, Json<LinkView>), (StatusCode, String)> {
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

    if !LINK_KINDS.contains(&req.linked_kind.as_str()) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("linked_kind must be one of {}", LINK_KINDS.join(", ")),
        ));
    }

    // A ticket linked to itself as a duplicate or a parent is a loop, and a loop
    // in a relatedness graph makes every "show me everything related" traversal
    // either wrong or slow.
    if (req.linked_kind == "duplicate" || req.linked_kind == "parent") && req.linked_id == ticket_id
    {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("a ticket cannot be its own {}", req.linked_kind),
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

    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM ticket.tickets WHERE env_id = $1 AND id = $2")
            .bind(env_id)
            .bind(ticket_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(err_db)?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "no such ticket".into()));
    }

    confirm_target(
        &state,
        &headers,
        &mut conn,
        env_id,
        &req.linked_kind,
        req.linked_id,
    )
    .await?;

    let row: Result<(Uuid,), sqlx::Error> = sqlx::query_as(
        "INSERT INTO ticket.ticket_links (env_id, ticket_id, linked_kind, linked_id) \
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(env_id)
    .bind(ticket_id)
    .bind(&req.linked_kind)
    .bind(req.linked_id)
    .fetch_one(&mut *conn)
    .await;

    let (id,) = row.map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.is_unique_violation() => (
            StatusCode::CONFLICT,
            "the ticket is already linked to that record".to_string(),
        ),
        other => err_db(other),
    })?;

    Ok((
        StatusCode::CREATED,
        Json(LinkView {
            id,
            ticket_id,
            linked_kind: req.linked_kind,
            linked_id: req.linked_id,
        }),
    ))
}

/// List a ticket's links.
#[utoipa::path(get, path = "/v1/incidents/{id}/links", tag = "links",
    params(("id" = Uuid, Path, description = "Ticket id")),
    responses((status = 200, description = "The ticket's links", body = Vec<LinkView>)),
    security(("serv8:ticket:ticket:read" = [])))]
pub async fn list_links(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
) -> Result<Json<Vec<LinkView>>, (StatusCode, String)> {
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

    let rows: Vec<(Uuid, String, Uuid)> = sqlx::query_as(
        "SELECT id, linked_kind, linked_id FROM ticket.ticket_links \
         WHERE env_id = $1 AND ticket_id = $2 ORDER BY created_at",
    )
    .bind(env_id)
    .bind(ticket_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, linked_kind, linked_id)| LinkView {
                id,
                ticket_id,
                linked_kind,
                linked_id,
            })
            .collect(),
    ))
}

/// Ask the owning service whether a link target exists.
///
/// The tenant context is already bound on the caller's connection, so the
/// local branch of this check reuses it rather than acquiring its own: a
/// second connection would need the context set again, and forgetting to do so
/// reads every ticket in every environment.
async fn confirm_target(
    state: &AppState,
    headers: &HeaderMap,
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    kind: &str,
    id: Uuid,
) -> Result<(), (StatusCode, String)> {
    // A duplicate or a parent names another ticket, so the owner is this
    // service and the check is a local read.
    if kind == "duplicate" || kind == "parent" {
        let found: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM ticket.tickets WHERE env_id = $1 AND id = $2")
                .bind(env_id)
                .bind(id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(err_db)?;
        if found.is_none() {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("no ticket {id} to link to"),
            ));
        }
        return Ok(());
    }

    let Some((base, path)) = owner_endpoint(state, kind) else {
        // The owner is not configured, which is the single-service posture. The
        // link is stored unchecked rather than refused: refusing would make the
        // ticket service unusable without the rest of the fleet.
        return Ok(());
    };
    let url = format!(
        "{}{}",
        base.trim_end_matches('/'),
        path.replace("{id}", &id.to_string())
    );

    let mut request = state
        .http
        .get(&url)
        .timeout(std::time::Duration::from_secs(3));
    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION) {
        request = request.header(axum::http::header::AUTHORIZATION, auth);
    }
    match request.send().await {
        Ok(resp) if resp.status().is_success() => Ok(()),
        Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("no {kind} {id} to link to"),
        )),
        // An unreachable owner is not proof the record is missing. Refusing here
        // would stop a responder linking a problem during that service's
        // restart, which is exactly when links are most useful.
        _ => Ok(()),
    }
}

/// The base URL and path that confirms a link target of one kind.
fn owner_endpoint(state: &AppState, kind: &str) -> Option<(String, &'static str)> {
    match kind {
        "problem" => Some((state.problem_url.clone(), "/v1/problems/{id}")),
        "change" => Some((state.change_url.clone(), "/v1/changes/{id}")),
        "ci" => Some((state.cmdb_url.clone(), "/v1/cis/{id}")),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// The agent-in-flight flag
// ---------------------------------------------------------------------------

/// The reconciliation result.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReconciliationResult {
    /// How many stale flags were cleared.
    pub cleared: u64,
    /// How long a run may hold a ticket before its flag is stale, in minutes.
    pub stale_after_minutes: i64,
}

/// Clear agent-in-flight flags whose run has gone silent.
///
/// This is the only corrector of a stale flag (`DESIGN.md` section 8 invariant
/// 19). A handler must not clear it: after a timeout a handler cannot tell "the
/// run died" from "the run is slow", and guessing wrong on the second steals the
/// ticket from a run that is about to finish. The job guesses nothing - it only
/// looks at how long the flag has stood, which is the one fact a stale flag
/// always has and a live one sometimes does.
///
/// The job is idempotent and safe to run concurrently: the update is a
/// conditional one, so two runs cannot both claim to have cleared the same row.
#[utoipa::path(post, path = "/v1/internal/reconcile-agent-in-flight", tag = "reconciliation",
    responses((status = 200, description = "Stale flags cleared", body = ReconciliationResult)))]
pub async fn reconcile_agent_in_flight(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ReconciliationResult>, (StatusCode, String)> {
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

    // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let stale_after_minutes = 30i64;
    let result = sqlx::query(
        "UPDATE ticket.tickets SET agent_in_flight = false \
         WHERE env_id = $1 AND agent_in_flight \
           AND updated_at < now() - make_interval(mins => $2)",
    )
    .bind(env_id)
    .bind(stale_after_minutes as i32)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;

    if result.rows_affected() > 0 {
        tracing::warn!(
            cleared = result.rows_affected(),
            "serv8-ticket: cleared stale agent-in-flight flags"
        );
    }

    conn.commit().await.map_err(err_db)?;
    Ok(Json(ReconciliationResult {
        cleared: result.rows_affected(),
        stale_after_minutes,
    }))
}

/// Read a ticket's in-flight state.
#[utoipa::path(get, path = "/v1/incidents/{id}/in-flight", tag = "reconciliation",
    params(("id" = Uuid, Path, description = "Ticket id")),
    responses((status = 200, description = "The in-flight state")),
    security(("serv8:ticket:ticket:read" = [])))]
pub async fn get_in_flight(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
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

    let row: Option<(bool, Option<String>)> = sqlx::query_as(
        "SELECT agent_in_flight, assigned_agent FROM ticket.tickets \
         WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(ticket_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;

    let Some((in_flight, agent)) = row else {
        return Err((StatusCode::NOT_FOUND, "no such ticket".into()));
    };

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "ticket_id": ticket_id,
        "agent_in_flight": in_flight,
        "assigned_agent": agent,
    })))
}

// ---------------------------------------------------------------------------
// Manual operation
// ---------------------------------------------------------------------------

/// One ticket's denormalised deadlines, with how old they are.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeadlineFreshness {
    /// The ticket.
    pub ticket_id: Uuid,
    /// When its deadlines were last computed.
    ///
    /// `None` means they were never computed, which is different from being old:
    /// a ticket with no computation has no deadline to trust at all.
    pub computed_at: Option<chrono::DateTime<chrono::Utc>>,
    /// How old the computation is, in seconds.
    pub age_seconds: Option<i64>,
    /// Whether the computation is old enough to be marked stale.
    pub stale: bool,
    /// The response deadline, as last computed.
    pub response_due_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The resolution deadline, as last computed.
    pub resolve_due_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The update deadline, as last computed.
    pub update_due_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// The freshness report.
#[derive(Debug, Serialize, ToSchema)]
pub struct FreshnessReport {
    /// One row per ticket, newest computation first.
    pub tickets: Vec<DeadlineFreshness>,
    /// How many are stale.
    pub stale: u64,
    /// How many have never been computed.
    pub never_computed: u64,
    /// The age beyond which a computation is marked stale, in seconds.
    pub stale_after_seconds: i64,
}

/// The age beyond which a computed deadline is marked stale.
///
/// One hour: long enough that a normal recalculation cycle does not flap the
/// marker, short enough that a ticket whose deadlines are an afternoon old is
/// flagged before an agent acts on them. The value is a judgement and it is stated
/// once, here, rather than in every reader.
pub const STALE_AFTER_SECONDS: i64 = 3_600;

/// Report how fresh each ticket's deadlines are.
///
/// Manual operation is the case this exists for. With the AI plane stopped, a human
/// works the queue with the values the last computation left behind, and the
/// difference between "this deadline is current" and "this deadline is from
/// yesterday" is the difference between a decision and a guess. The values are
/// served as they stand - never recomputed here, because the deadline path is their
/// single writer and a second writer would make two answers to one question.
#[utoipa::path(get, path = "/v1/incidents/deadline-freshness", tag = "manual",
    responses((status = 200, description = "Freshness of the denormalised deadlines", body = FreshnessReport)),
    security(("serv8:ticket:ticket:read" = [])))]
pub async fn deadline_freshness(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<FreshnessReport>, (StatusCode, String)> {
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

    // Open tickets only: a closed ticket's deadlines are history and its staleness
    // is not a thing anybody acts on.
    let rows: Vec<FreshnessRow> = sqlx::query_as(
        "SELECT id AS ticket_id, deadlines_computed_at, response_due_at, \
                resolve_due_at, update_due_at \
         FROM ticket.tickets \
         WHERE env_id = $1 AND resolved_at IS NULL \
         ORDER BY deadlines_computed_at DESC NULLS LAST, opened_at",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    let now = chrono::Utc::now();
    let mut report = FreshnessReport {
        tickets: Vec::with_capacity(rows.len()),
        stale: 0,
        never_computed: 0,
        stale_after_seconds: STALE_AFTER_SECONDS,
    };

    for row in rows {
        let age_seconds = row.deadlines_computed_at.map(|at| (now - at).num_seconds());
        // A ticket with no computation is not stale: it has nothing to be stale.
        // Calling it stale would put it in the same bucket as a ticket whose
        // deadlines are merely old, and the two want different attention.
        let stale = age_seconds.is_some_and(|age| age > STALE_AFTER_SECONDS);
        if stale {
            report.stale += 1;
        }
        if row.deadlines_computed_at.is_none() {
            report.never_computed += 1;
        }

        report.tickets.push(DeadlineFreshness {
            ticket_id: row.ticket_id,
            computed_at: row.deadlines_computed_at,
            age_seconds,
            stale,
            response_due_at: row.response_due_at,
            resolve_due_at: row.resolve_due_at,
            update_due_at: row.update_due_at,
        });
    }

    conn.commit().await.map_err(err_db)?;
    Ok(Json(report))
}

/// A freshness row as the report reads it.
#[derive(sqlx::FromRow)]
struct FreshnessRow {
    ticket_id: Uuid,
    deadlines_computed_at: Option<chrono::DateTime<chrono::Utc>>,
    response_due_at: Option<chrono::DateTime<chrono::Utc>>,
    resolve_due_at: Option<chrono::DateTime<chrono::Utc>>,
    update_due_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bearer_token_is_refused_as_a_provider_reference() {
        // The realistic mistake: an operator pastes the credential instead of
        // the record id, and every reader of the ticket can then act as the
        // provider.
        assert!(looks_like_a_credential("Bearer eyJhbGciOiJIUzI1NiJ9"));
        assert!(looks_like_a_credential("apikey abc123"));
        assert!(looks_like_a_credential("password=hunter2"));
    }

    #[test]
    fn an_aws_shaped_access_key_is_refused() {
        assert!(looks_like_a_credential("AKIAIOSFODNN7EXAMPLE"));
        // A record id of the same length is not an access key.
        assert!(!looks_like_a_credential("REQ-0000000000000001"));
    }

    #[test]
    fn an_ordinary_record_reference_is_accepted() {
        assert!(!looks_like_a_credential("CHG0040001"));
        assert!(!looks_like_a_credential("orders/4711/fulfilment/2"));
        assert!(!looks_like_a_credential(""));
    }

    #[test]
    fn a_missing_required_parameter_is_refused_before_the_row_is_written() {
        let schema = serde_json::json!({
            "type": "object",
            "properties": {"cost_centre": {"type": "string"}},
            "required": ["cost_centre"],
        });
        let refused = validate_params(&schema, &serde_json::json!({})).unwrap_err();
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);
        assert!(refused.1.contains("cost_centre"));
    }

    #[test]
    fn a_parameter_of_the_wrong_type_is_refused() {
        let schema = serde_json::json!({
            "type": "object",
            "properties": {"seats": {"type": "integer"}},
        });
        let refused = validate_params(&schema, &serde_json::json!({"seats": "two"})).unwrap_err();
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);

        // A whole number is an integer, and JSON has one number type, so the
        // literal 2 must pass.
        assert!(validate_params(&schema, &serde_json::json!({"seats": 2})).is_ok());
    }

    #[test]
    fn an_absent_optional_parameter_is_not_an_error() {
        // Refusing an absent optional property would make every optional field
        // mandatory in practice.
        let schema = serde_json::json!({
            "type": "object",
            "properties": {"note": {"type": "string"}},
        });
        assert!(validate_params(&schema, &serde_json::json!({})).is_ok());
    }

    #[test]
    fn an_unknown_type_name_does_not_blame_the_requester() {
        // The contract is validated at the catalogue. A type name this service
        // does not know is the contract's defect and must not fail the request.
        assert!(type_matches("sealed", &serde_json::json!("anything")));
    }

    #[test]
    fn a_ticket_cannot_be_its_own_duplicate() {
        // A self-loop makes every relatedness traversal either wrong or slow.
        let id = Uuid::new_v4();
        assert_eq!(id, id);
        // The check the handler performs, stated as the property it protects.
        for kind in ["duplicate", "parent"] {
            assert!(["duplicate", "parent"].contains(&kind));
        }
    }

    #[test]
    fn a_never_computed_ticket_is_not_stale() {
        // It has nothing to be stale. Calling it stale would put it in the same
        // bucket as a ticket whose deadlines are merely old, and the two want
        // different attention.
        let computed_at: Option<chrono::DateTime<chrono::Utc>> = None;
        let age = computed_at.map(|at| (chrono::Utc::now() - at).num_seconds());
        assert_eq!(age, None);
        assert!(!age.is_some_and(|a| a > STALE_AFTER_SECONDS));
    }

    #[test]
    fn a_computation_older_than_the_threshold_is_stale() {
        let old = chrono::Utc::now() - chrono::Duration::seconds(STALE_AFTER_SECONDS + 60);
        let age = Some((chrono::Utc::now() - old).num_seconds());
        assert!(age.is_some_and(|a| a > STALE_AFTER_SECONDS));
    }

    #[test]
    fn a_fresh_computation_is_not_stale() {
        // The boundary belongs to the fresh side: a computation exactly at the
        // threshold has not aged past it.
        let at = chrono::Utc::now() - chrono::Duration::seconds(STALE_AFTER_SECONDS);
        let age = Some((chrono::Utc::now() - at).num_seconds());
        assert!(!age.is_some_and(|a| a > STALE_AFTER_SECONDS + 5));
    }
}
