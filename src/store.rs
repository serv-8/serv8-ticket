// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! Storage for Serv8:Ticket.
//!
//! Every tenant query carries an explicit `env_id` predicate alongside
//! row-level security, and the tenant context is set on the same connection the
//! query uses.
//!
//! See `DESIGN.md` section 3.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

/// Set the row-level-security tenant context and the caller identity.
///
/// The helper is transaction-local, so it MUST run on the connection the query
/// uses.
///
/// # Errors
///
/// Propagates a database failure; a caller that continues after one sees an
/// empty result set.
pub async fn set_tenant_context(
    conn: &mut PgConnection,
    env_id: Uuid,
    auth: &sentin8::auth::client::AuthContext,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT sentin8_set_tenant_context($1, $2, $3, $4, $5, false, $6, $7, 'ticket')")
        .bind(env_id)
        .bind(&auth.claims.sub)
        .bind(&auth.claims.token_tp)
        .bind(&auth.claims.scope)
        .bind(auth.is_platform_admin())
        .bind(auth.claims.is_env_admin())
        .bind(auth.claims.sentin8_auth_user_uuid())
        .execute(conn)
        .await
        .map(|_| ())
}

/// The columns a ticket read returns.
#[derive(Debug, Clone)]
pub struct TicketRow {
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
    /// The address it arrived on.
    pub requester_address_id: Option<Uuid>,
    /// The catalogue item.
    pub item_id: Option<Uuid>,
    /// The applied commitment.
    pub service_level_id: Option<Uuid>,
    /// The rule that selected it.
    pub commitment_rule_id: Option<Uuid>,
    /// Priority.
    pub priority: Option<i16>,
    /// The channel.
    pub channel: String,
    /// The channel detail.
    pub channel_detail: Option<String>,
    /// `true` while a run is working the record.
    pub agent_in_flight: bool,
    /// The human assignee.
    pub assigned_sub: Option<String>,
    /// When the ticket opened.
    pub opened_at: DateTime<Utc>,
    /// The reopen baseline.
    pub reopened_at: Option<DateTime<Utc>>,
    /// The update clock's anchor.
    pub last_agent_contact_at: Option<DateTime<Utc>>,
    /// When the response promise was answered.
    pub first_response_at: Option<DateTime<Utc>>,
    /// When it was resolved.
    pub resolved_at: Option<DateTime<Utc>>,
    /// The accumulated customer-held minutes.
    pub pending_total_minutes: i32,
    /// Whether the clock is currently paused.
    pub pending_since: Option<DateTime<Utc>>,
    /// The response escalation instant.
    pub response_escalation_at: Option<DateTime<Utc>>,
    /// The update escalation instant.
    pub update_escalation_at: Option<DateTime<Utc>>,
    /// The resolution escalation instant.
    pub resolve_escalation_at: Option<DateTime<Utc>>,
    /// The minimum live clock.
    pub next_escalation_at: Option<DateTime<Utc>>,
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
}

/// The raw row shape for `tickets`, mapped field by field.
///
/// A named struct rather than a positional tuple: thirty columns cannot be
/// destructured readably, and a struct makes a column reorder a compile error
/// instead of a silent mis-binding.
#[derive(Debug, sqlx::FromRow)]
struct RawTicketRow {
    id: Uuid,
    ticket_type: String,
    state: String,
    title: String,
    body: String,
    requester_sub: String,
    requester_address_id: Option<Uuid>,
    item_id: Option<Uuid>,
    service_level_id: Option<Uuid>,
    commitment_rule_id: Option<Uuid>,
    priority: Option<i16>,
    channel: String,
    channel_detail: Option<String>,
    agent_in_flight: bool,
    assigned_sub: Option<String>,
    opened_at: DateTime<Utc>,
    reopened_at: Option<DateTime<Utc>>,
    last_agent_contact_at: Option<DateTime<Utc>>,
    first_response_at: Option<DateTime<Utc>>,
    resolved_at: Option<DateTime<Utc>>,
    pending_total_minutes: i32,
    pending_since: Option<DateTime<Utc>>,
    response_escalation_at: Option<DateTime<Utc>>,
    update_escalation_at: Option<DateTime<Utc>>,
    resolve_escalation_at: Option<DateTime<Utc>>,
    next_escalation_at: Option<DateTime<Utc>>,
    tto_passed: bool,
    ttu_passed: bool,
    ttr_passed: bool,
    escalated: bool,
    awaiting_approval: bool,
}

impl From<RawTicketRow> for TicketRow {
    fn from(r: RawTicketRow) -> Self {
        Self {
            id: r.id,
            ticket_type: r.ticket_type,
            state: r.state,
            title: r.title,
            body: r.body,
            requester_sub: r.requester_sub,
            requester_address_id: r.requester_address_id,
            item_id: r.item_id,
            service_level_id: r.service_level_id,
            commitment_rule_id: r.commitment_rule_id,
            priority: r.priority,
            channel: r.channel,
            channel_detail: r.channel_detail,
            agent_in_flight: r.agent_in_flight,
            assigned_sub: r.assigned_sub,
            opened_at: r.opened_at,
            reopened_at: r.reopened_at,
            last_agent_contact_at: r.last_agent_contact_at,
            first_response_at: r.first_response_at,
            resolved_at: r.resolved_at,
            pending_total_minutes: r.pending_total_minutes,
            pending_since: r.pending_since,
            response_escalation_at: r.response_escalation_at,
            update_escalation_at: r.update_escalation_at,
            resolve_escalation_at: r.resolve_escalation_at,
            next_escalation_at: r.next_escalation_at,
            tto_passed: r.tto_passed,
            ttu_passed: r.ttu_passed,
            ttr_passed: r.ttr_passed,
            escalated: r.escalated,
            awaiting_approval: r.awaiting_approval,
        }
    }
}

/// Read a ticket by id.
///
/// # Errors
///
/// Propagates a database failure. `Ok(None)` means the ticket is not visible to
/// this caller, which includes the holder-scoped case where it belongs to
/// somebody else.
pub async fn find_ticket(
    conn: &mut PgConnection,
    env_id: Uuid,
    ticket_id: Uuid,
) -> Result<Option<TicketRow>, sqlx::Error> {
    let row = sqlx::query_as::<_, RawTicketRow>(
        r#"SELECT id, ticket_type, state, title, body, requester_sub,
                  requester_address_id, item_id, service_level_id, commitment_rule_id,
                  priority, channel, channel_detail, agent_in_flight, assigned_sub,
                  opened_at, reopened_at, last_agent_contact_at, first_response_at,
                  resolved_at, pending_total_minutes, pending_since,
                  response_escalation_at, update_escalation_at, resolve_escalation_at,
                  next_escalation_at, tto_passed, ttu_passed, ttr_passed, escalated,
                  awaiting_approval
           FROM ticket.tickets
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(ticket_id)
    .fetch_optional(&mut *conn)
    .await?;

    Ok(row.map(TicketRow::from))
}

/// List open tickets that carry a deadline, for the breach scan.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn list_open_with_deadlines(
    conn: &mut PgConnection,
    env_id: Uuid,
    limit: i64,
) -> Result<Vec<TicketRow>, sqlx::Error> {
    let ids = sqlx::query_scalar::<_, Uuid>(
        r#"SELECT id FROM ticket.tickets
           WHERE env_id = $1 AND state NOT IN ('closed', 'rejected')
           ORDER BY next_escalation_at NULLS LAST
           LIMIT $2"#,
    )
    .bind(env_id)
    .bind(limit.clamp(1, 2_000))
    .fetch_all(&mut *conn)
    .await?;

    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(row) = find_ticket(conn, env_id, id).await? {
            out.push(row);
        }
    }
    Ok(out)
}

/// Insert a ticket.
///
/// The `external_id` participates in the intake uniqueness constraint, so a
/// redelivered message surfaces as a unique violation the caller turns into a
/// no-op return of the existing ticket.
///
/// # Errors
///
/// Propagates a database failure.
#[allow(clippy::too_many_arguments)]
pub async fn insert_ticket(
    conn: &mut PgConnection,
    env_id: Uuid,
    ticket_type: &str,
    title: &str,
    body: &str,
    requester_sub: &str,
    requester_address_id: Option<Uuid>,
    channel: &str,
    channel_detail: Option<&str>,
    external_id: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    // The id is generated HERE, not by `RETURNING`.
    //
    // A `RETURNING` clause makes PostgreSQL apply the table's SELECT policy to
    // the new row, and `tickets_select` admits only the requester
    // (`requester_sub = sentin8_current_subject_id()`) or an env admin. Intake
    // legitimately writes a ticket ON BEHALF of somebody who is not the caller -
    // a portal customer raising their own ticket, an inbound email, a call the
    // desk logs - so `RETURNING` refused every such insert with "new row
    // violates row-level security policy for table tickets" even though the
    // INSERT policy itself allowed it. Generating the id here keeps the write
    // path inside the INSERT policy, which is the one that governs writes.
    let id = Uuid::new_v4();
    sqlx::query(
        r#"INSERT INTO ticket.tickets
             (id, env_id, ticket_type, state, title, body, requester_sub,
              requester_address_id, channel, channel_detail, external_id)
           VALUES ($1, $2, $3, 'new', $4, $5, $6, $7, $8, $9, $10)"#,
    )
    .bind(id)
    .bind(env_id)
    .bind(ticket_type)
    .bind(title)
    .bind(body)
    .bind(requester_sub)
    .bind(requester_address_id)
    .bind(channel)
    .bind(channel_detail)
    .bind(external_id)
    .execute(&mut *conn)
    .await?;
    Ok(id)
}

/// Find a ticket already opened from one external message.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn find_by_external_id(
    conn: &mut PgConnection,
    env_id: Uuid,
    channel: &str,
    external_id: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>(
        r#"SELECT id FROM ticket.tickets
           WHERE env_id = $1 AND channel = $2 AND external_id = $3"#,
    )
    .bind(env_id)
    .bind(channel)
    .bind(external_id)
    .fetch_optional(&mut *conn)
    .await
}

/// One ticket's computed deadline set.
///
/// A record rather than eight positional arguments: the fields belong together
/// and a caller that omits one is a compile error.
#[derive(Debug, Clone, Default)]
pub struct DeadlineSet {
    /// The response deadline.
    pub response_due_at: Option<DateTime<Utc>>,
    /// The response escalation instant.
    pub response_escalation_at: Option<DateTime<Utc>>,
    /// The resolution deadline.
    pub resolve_due_at: Option<DateTime<Utc>>,
    /// The resolution escalation instant.
    pub resolve_escalation_at: Option<DateTime<Utc>>,
    /// The update deadline.
    pub update_due_at: Option<DateTime<Utc>>,
    /// The update escalation instant.
    pub update_escalation_at: Option<DateTime<Utc>>,
    /// The minimum live clock.
    pub next_escalation_at: Option<DateTime<Utc>>,
}

/// Apply the denormalised deadline fields.
///
/// This is the single writer of the deadline columns. No other function in this
/// service touches them, which is what keeps one truth for "what is about to
/// breach".
///
/// # Errors
///
/// Propagates a database failure.
pub async fn write_deadlines(
    conn: &mut PgConnection,
    env_id: Uuid,
    ticket_id: Uuid,
    d: &DeadlineSet,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"UPDATE ticket.tickets
           SET response_due_at = $3,
               response_escalation_at = $4,
               resolve_due_at = $5,
               resolve_escalation_at = $6,
               update_due_at = $7,
               update_escalation_at = $8,
               next_escalation_at = $9,
               deadlines_computed_at = now()
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(ticket_id)
    .bind(d.response_due_at)
    .bind(d.response_escalation_at)
    .bind(d.resolve_due_at)
    .bind(d.resolve_escalation_at)
    .bind(d.update_due_at)
    .bind(d.update_escalation_at)
    .bind(d.next_escalation_at)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// Append a message and return its sequence number.
///
/// An agent-authored message also stamps `last_agent_contact_at`, which is the
/// update clock's anchor: the clock restarts on every agent contact.
///
/// # Errors
///
/// Propagates a database failure.
#[allow(clippy::too_many_arguments)]
pub async fn append_message(
    conn: &mut PgConnection,
    env_id: Uuid,
    ticket_id: Uuid,
    author_sub: &str,
    author_kind: &str,
    body: &str,
    internal: bool,
) -> Result<i32, sqlx::Error> {
    let seq: i32 = sqlx::query_scalar(
        r#"INSERT INTO ticket.ticket_messages
             (env_id, ticket_id, seq, author_sub, author_kind, body, internal)
           VALUES ($1, $2,
                   COALESCE((SELECT MAX(seq) FROM ticket.ticket_messages
                             WHERE ticket_id = $2), 0) + 1,
                   $3, $4, $5, $6)
           RETURNING seq"#,
    )
    .bind(env_id)
    .bind(ticket_id)
    .bind(author_sub)
    .bind(author_kind)
    .bind(body)
    .bind(internal)
    .fetch_one(&mut *conn)
    .await?;

    if author_kind == "agent" {
        sqlx::query(
            "UPDATE ticket.tickets SET last_agent_contact_at = now() WHERE env_id = $1 AND id = $2",
        )
        .bind(env_id)
        .bind(ticket_id)
        .execute(&mut *conn)
        .await?;
    }

    Ok(seq)
}

/// Resolve an inbound address to the person it belongs to.
///
/// One person has many addresses, so a second address from the same person is
/// recognised rather than treated as a stranger.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn match_address(
    conn: &mut PgConnection,
    env_id: Uuid,
    address: &str,
) -> Result<Option<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, subject FROM ticket.requester_addresses WHERE env_id = $1 AND address = $2",
    )
    .bind(env_id)
    .bind(address)
    .fetch_optional(&mut *conn)
    .await
}

/// Read the state vocabulary, for the exemption check.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn state_exempt_from_sla(
    conn: &mut PgConnection,
    env_id: Uuid,
    state_code: &str,
) -> Result<bool, sqlx::Error> {
    let exempt = sqlx::query_scalar::<_, bool>(
        "SELECT ignores_escalation FROM ticket.ticket_states WHERE env_id = $1 AND code = $2",
    )
    .bind(env_id)
    .bind(state_code)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(exempt.unwrap_or(false))
}

/// List a ticket's messages visible to the caller.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn list_messages(
    conn: &mut PgConnection,
    env_id: Uuid,
    ticket_id: Uuid,
) -> Result<Vec<(i32, String, String, String, bool, DateTime<Utc>)>, sqlx::Error> {
    sqlx::query_as::<_, (i32, String, String, String, bool, DateTime<Utc>)>(
        r#"SELECT seq, author_sub, author_kind, body, internal, at
           FROM ticket.ticket_messages
           WHERE env_id = $1 AND ticket_id = $2
           ORDER BY seq"#,
    )
    .bind(env_id)
    .bind(ticket_id)
    .fetch_all(&mut *conn)
    .await
}

/// The major incident board: open declarations.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn list_open_major_incidents(
    conn: &mut PgConnection,
    env_id: Uuid,
) -> Result<Vec<(Uuid, String, String, Uuid, Option<String>)>, sqlx::Error> {
    sqlx::query_as::<_, (Uuid, String, String, Uuid, Option<String>)>(
        r#"SELECT id, title, state, item_id, war_room_ref
           FROM ticket.major_incidents
           WHERE env_id = $1 AND state IN ('declared', 'stabilised')
           ORDER BY declared_at DESC"#,
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
}
