// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI document for Serv8:Ticket.

use utoipa::OpenApi;

/// The assembled OpenAPI document.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Serv8:Ticket",
        description = "Incident and service request management: omnichannel \
                       intake with a requester-address register, the closed \
                       lifecycle, three independent clocks whose customer-held \
                       time is excluded, gated writes, and major incidents.",
        license(name = "Apache-2.0")
    ),
    paths(
        crate::handlers::health,
        crate::status::operational_status,
        crate::admin::render_page,
        crate::handlers::intake,
        crate::handlers::count_open_demand,
        crate::requests::deadline_freshness,
        crate::validation::put_workflow,
        crate::validation::project,
        crate::requests::create_request_item,
        crate::requests::fulfil_request_item,
        crate::requests::create_link,
        crate::requests::list_links,
        crate::requests::get_in_flight,
        crate::requests::reconcile_agent_in_flight,
        crate::handlers::list_tickets,
        crate::handlers::get_ticket,
        crate::handlers::triage_ticket,
        crate::handlers::transition_ticket,
        crate::handlers::append_message,
        crate::handlers::list_messages,
        crate::handlers::resolve_ticket,
        crate::handlers::write_deadlines,
        crate::handlers::declare_major_incident,
        crate::handlers::list_major_incidents,
        crate::handlers::apply_approval
    ),
    components(schemas(
        crate::status::OperationalStatus,
        crate::handlers::ReferenceCount,
        crate::validation::WorkflowView,
        crate::validation::RuleView,
        crate::validation::CriterionView,
        crate::validation::EffectView,
        crate::validation::ProjectionRequest,
        crate::validation::Projection,
        crate::requests::FreshnessReport,
        crate::requests::DeadlineFreshness,
        crate::requests::RequestItemView,
        crate::requests::CreateRequestItemBody,
        crate::requests::FulfilBody,
        crate::requests::LinkView,
        crate::requests::CreateLinkBody,
        crate::requests::ReconciliationResult,
        crate::handlers::IntakeBody,
        crate::handlers::IntakeResult,
        crate::handlers::TicketView,
        crate::handlers::TriageBody,
        crate::handlers::TransitionBody,
        crate::handlers::MessageBody,
        crate::handlers::ResolveBody,
        crate::handlers::MajorIncidentBody,
        crate::handlers::DeadlineUpdate,
        crate::handlers::ApprovalApplyBody,
    )),
    tags(
        (name = "health", description = "Liveness"),
        (name = "status", description = "Operational lags"),
        (name = "counts", description = "Reference counts other services ask for"),
        (name = "validation", description = "The form-time validation plane"),
        (name = "manual", description = "Freshness of computed values for manual operation"),
        (name = "requests", description = "Request items and their fulfilment"),
        (name = "links", description = "Relationships to records other services own"),
        (name = "reconciliation", description = "Correction of stale run state"),
        (name = "intake", description = "Omnichannel intake"),
        (name = "tickets", description = "The ticket record, its thread and its lifecycle"),
        (name = "gated", description = "Writes behind the autonomy gate"),
        (name = "major", description = "Major incidents"),
        (name = "internal", description = "Machine-only: deadlines and approvals"),
    )
)]
pub struct TicketOpenApi;

/// Serialize the OpenAPI document for the registration dump.
pub fn dump() -> serde_json::Value {
    use utoipa::OpenApi as _;
    serde_json::to_value(TicketOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
}
