// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Serv8:Ticket.
//!
//! Output via `--print-registration`. `sentin8-cli vertical enroll` provisions
//! the platform and vertical rows from it.
//!
//! See `registry.md` and `DESIGN.md` section 4.

use sentin8::registration::{
    AdminScope, EventTriggerDecl, M2mGrant, PgRole, PolicySetDecl, Registration, SqlMigration,
};

/// The pages Sentin8:Dash renders for this service.
///
/// Declared rather than discovered: Dash builds its sidebar from this list,
/// so a page that is not here is unreachable no matter what the renderer knows
/// about. The icons are Material Icons code points.
const ADMIN_PAGES: &[sentin8::registration::AdminUiPage] = &[
    sentin8::registration::AdminUiPage {
        route: "tickets",
        label: "Tickets",
        ui_endpoint: "/v1/admin/ui/tickets",
        data_endpoint: "/v1/admin/incidents",
        icon: "0xe8b0",
    },
    sentin8::registration::AdminUiPage {
        route: "major-incidents",
        label: "Major incidents",
        ui_endpoint: "/v1/admin/ui/major-incidents",
        data_endpoint: "/v1/admin/major-incidents",
        icon: "0xe8b0",
    },
    sentin8::registration::AdminUiPage {
        route: "requests",
        label: "Requests",
        ui_endpoint: "/v1/admin/ui/requests",
        data_endpoint: "/v1/admin/requests",
        icon: "0xe8b0",
    },
];

const SQL_1_INIT: &str = include_str!("../sql/init.sql");

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "serv8:ticket:read,serv8:ticket:write",
    role: "serv8_ticket_service",
    bypass_rls: false,
    database: "serv8",
    cross_schema_grants: &[],
}];

const ADMIN_SCOPES: &[AdminScope] = &[
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:intake:create"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:incident:read"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:incident:create"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:incident:update"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:incident:resolve"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:incident:close"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:incident:reopen"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:message:create"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:request:create"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:request:fulfil"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:major:declare"),
    AdminScope::Tuple("serv8:ticket:admin", "serv8:ticket:major:status"),
    // Machine-only surfaces. The deadline writer belongs to the breach scan; the
    // approval apply belongs to the workflow engine.
    AdminScope::Tuple("serv8:ticket:service", "serv8:ticket:internal:deadlines"),
    AdminScope::Tuple("serv8:ticket:service", "serv8:ticket:internal:execute"),
];

const M2M_GRANTS: &[M2mGrant] = &[
    M2mGrant {
        workload: "serv8:ticket",
        scopes: &["sentin8:bus:produce", "sentin8:bus:consume"],
    },
    M2mGrant {
        workload: "ticket",
        scopes: &[
            "sentin8:bus:produce",
            "sentin8:bus:consume",
            // The gate evaluator: a gated write asks Agent for a verdict with
            // its own workload identity, so the workload must hold the
            // machine-only gate scope or every gated resolve is refused 403.
            "serv8:agent:internal:gate",
            "serv8:agent:internal:resolve",
            // The commitment resolver: intake and triage ask Catalogue which
            // commitment a ticket belongs to, again as this workload. Without
            // the read scope the resolve is refused 403 and every ticket stays
            // unclassified - no clocks, no breach flags, no breach union.
            "serv8:catalog:sla:read",
            // The peer reads a ticket makes on the requester's behalf (the
            // configuration item behind an incident, its blast radius).
            "serv8:cmdb:ci:read",
            "serv8:problem:known_error:read",
        ],
    },
    M2mGrant {
        workload: "serv8:ticket-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "ticket-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "ticket-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    // The database-free HostContextResolver's resolve workload: on a
    // cache miss it calls Sys `GET /v1/resolve/hostname` with this
    // certificate identity (sentin8-tls context.rs `resolve_transport`).
    // Without it the resolve 401s and every tenant hostname answers 421
    // (Misdirected Request) - the app shows "Could not load".
    M2mGrant {
        workload: "serv8-ticket-tls",
        scopes: &["sentin8:sys:instances:read"],
    },

];

const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "serv8-ticket-authorization",
    description: "Requesters read their own tickets; desk agents and administrators read the queue; gated writes ask the governance plane.",
    policies: r#"
permit(
    principal,
    action == Action::"serv8:ticket:intake:create",
    resource
) when {
    principal.scopes.contains("serv8:ticket:intake:create")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:incident:read",
    resource
) when {
    principal.env_id != ""
    && (principal.scopes.contains("serv8:ticket:incident:read")
        || principal.scopes.contains("serv8:ticket:admin"))
};

permit(
    principal,
    action == Action::"serv8:ticket:incident:create",
    resource
) when {
    principal.scopes.contains("serv8:ticket:incident:create")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:incident:update",
    resource
) when {
    principal.scopes.contains("serv8:ticket:incident:update")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:incident:resolve",
    resource
) when {
    principal.scopes.contains("serv8:ticket:incident:resolve")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:incident:close",
    resource
) when {
    principal.scopes.contains("serv8:ticket:incident:close")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:incident:reopen",
    resource
) when {
    principal.scopes.contains("serv8:ticket:incident:reopen")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:message:create",
    resource
) when {
    principal.scopes.contains("serv8:ticket:message:create")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:request:create",
    resource
) when {
    principal.scopes.contains("serv8:ticket:request:create")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:request:fulfil",
    resource
) when {
    principal.scopes.contains("serv8:ticket:request:fulfil")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:major:declare",
    resource
) when {
    principal.scopes.contains("serv8:ticket:major:declare")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:major:status",
    resource
) when {
    principal.scopes.contains("serv8:ticket:major:status")
    || principal.scopes.contains("serv8:ticket:admin")
};

permit(
    principal,
    action == Action::"serv8:ticket:internal:deadlines",
    resource
) when {
    principal.scopes.contains("serv8:ticket:internal:deadlines")
    || principal.scopes.contains("serv8:ticket:service")
};

permit(
    principal,
    action == Action::"serv8:ticket:internal:execute",
    resource
) when {
    principal.scopes.contains("serv8:ticket:internal:execute")
    || principal.scopes.contains("serv8:ticket:service")
};
"#,
    schema: Some(
        r#"entity User { scopes: Set<String>, env_id: String };
entity Resource;
action "serv8:ticket:incident:close" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:incident:create" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:incident:read" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:incident:reopen" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:incident:resolve" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:incident:update" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:intake:create" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:internal:deadlines" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:internal:execute" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:major:declare" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:major:status" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:message:create" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:request:create" appliesTo { principal: [User], resource: [Resource] };
action "serv8:ticket:request:fulfil" appliesTo { principal: [User], resource: [Resource] };"#,
    ),
    mode: "enforced",
    default_enabled: true,
}];

/// The events this service consumes.
///
/// The service consumes its own stream for the reactions it owns. A workaround
/// becoming available and a change completing are both first-class concerns of
/// this service, so a direct consumer is the right shape rather than a
/// function.
fn event_triggers() -> &'static [EventTriggerDecl] {
    use std::sync::OnceLock;
    static TRIGGERS: OnceLock<&'static [EventTriggerDecl]> = OnceLock::new();
    TRIGGERS.get_or_init(|| {
        let decls = vec![
            EventTriggerDecl {
                event_type: "serv8:problem:known_error:published",
                target: serde_json::json!({ "kind": "direct" }),
                consumer_group: "serv8-ticket-known-error",
                retry: serde_json::json!({ "max_retries": 5, "backoff": "exponential" }),
            },
            EventTriggerDecl {
                event_type: "serv8:ops:sla:breach_risk:raised",
                target: serde_json::json!({ "kind": "direct" }),
                consumer_group: "serv8-ticket-breach-risk",
                retry: serde_json::json!({ "max_retries": 5, "backoff": "exponential" }),
            },
            EventTriggerDecl {
                event_type: "serv8:change:change:completed",
                target: serde_json::json!({ "kind": "direct" }),
                consumer_group: "serv8-ticket-change-completed",
                retry: serde_json::json!({ "max_retries": 5, "backoff": "exponential" }),
            },
            EventTriggerDecl {
                event_type: "sentin8:sys:service:updated",
                target: serde_json::json!({ "kind": "direct" }),
                consumer_group: "serv8-ticket-env-init",
                retry: serde_json::json!({ "max_retries": 5, "backoff": "exponential" }),
            },
        ];
        Box::leak(decls.into_boxed_slice())
    })
}

/// Print the registration JSON for the CLI.
///
/// # Errors
///
/// Propagates a serialization failure rather than emitting a partial document.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    let reg = Registration {
        service_type: "serv8:ticket",
        subdomain: "ticket",
        health_path: "/v1/health",
        exposure: "internal",
        admin_scopes: ADMIN_SCOPES,
        error_codes: &[],
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(sentin8::registration::AdminUi {
            label: "Serv8 Ticket",
            icon: "0xe8b0",
            service_flag: "serv8_ticket",
            pages: ADMIN_PAGES,
        }),
        sql_migrations: vec![SqlMigration {
            version: 1,
            name: "init",
            sql: SQL_1_INIT,
        }],
        pg_roles: PG_ROLES,
        policies: POLICIES,
        relations: &[],
        event_triggers: event_triggers(),
        schedules: &[],
        audit_findings: None,
        service_actions: None,
        m2m_grants: Some(M2M_GRANTS),
        openapi_url: "/openapi.json",
        openapi: crate::openapi::dump,
    };
    sentin8::registration::print_registration(section, &reg, crate::openapi::dump)
}
