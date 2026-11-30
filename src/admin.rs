// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! The admin UI: the field-level view of this service's own records.
//!
//! Sentin8:Dash fetches `GET /v1/admin/ui/{page}` and inflates the definition
//! into native widgets; the table it draws loads its rows from
//! `GET /v1/admin/{resource}`, which this module also serves. See `DESIGN.md`
//! section 4.
//!
//! # Two surfaces, two jobs
//!
//! The apps are the **role-level** surface: Desk composes cross-record work for
//! a service-desk agent. These pages are the **field-level** surface: every row
//! of one resource, with the columns that identify it. Neither is a second
//! source of truth - both read through the same tables and the same environment
//! scope, and neither writes around the service that owns the record.
//!
//! # Why the row routes exist
//!
//! The renderer's row loader reads `{ "data": [...] }` (or a resource-keyed
//! envelope) and falls back to `[data]` for anything else. This service's public
//! list route answers a bare `Json<Vec<TicketView>>`, which the loader would
//! render as ONE row of empty cells - an empty environment that looks real. So
//! `/v1/admin/{resource}` answers the envelope, and the page declares that path.
//! [`serv8::admin_ui::Resource::validate`] refuses the other one at declaration,
//! which is why the two can no longer drift apart.
//!
//! # Every page renders something
//!
//! A resource with no rows renders the empty state the page declares, naming
//! what would be there. An admin screen that goes blank - or errors - because a
//! tenant has not configured something is a screen that looks broken, and the
//! empty state is the most-read state in any console, because it is the one
//! every environment starts in.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde_json::{json, Value};

use serv8::admin_ui::{Action, AdminUiPage, AdminUiResponse, Resource, Rows};

use crate::handlers::{err_db, AppState};

/// The pages this service offers, in sidebar order.
///
/// The route names match the declaration in `registration.rs`; a route here that
/// the declaration does not name is unreachable, because Dash builds its sidebar
/// from the declaration and nothing else.
pub const PAGES: &[(&str, &str)] = &[
    ("tickets", "Tickets"),
    ("major-incidents", "Major incidents"),
    ("requests", "Requests"),
];

/// The resource each page renders, by page route.
///
/// One declaration per page: the columns an operator needs to identify a row, the
/// path the renderer loads rows from, and the sentence shown when there are none.
fn resource_for(route: &str) -> Resource {
    match route {
        "requests" => Resource::new("requests", "Service requests", "/v1/admin/requests")
            .column("title", "Subject", 320.0)
            .column("state", "State", 130.0)
            .column("requester_sub", "Requester", 240.0)
            .column_format("opened_at", "Opened", "datetime", 180.0)
            .detail("/v1/incidents/{row.id}", "Open")
            .empty(
                "No service requests",
                "Nothing has been requested in this environment. A request raised \
                 through the Portal appears here.",
            ),
        "major-incidents" => {
            Resource::new("major-incidents", "Major incidents", "/v1/admin/major-incidents")
                .column("title", "Subject", 320.0)
                .column("state", "State", 130.0)
                .column("priority", "Priority", 100.0)
                .column_format("opened_at", "Opened", "datetime", 180.0)
                .detail("/v1/incidents/{row.id}", "Open")
                .empty(
                    "No major incidents",
                    "No incident has been declared major in this environment. A \
                     declaration is raised from the Desk when an incident spans services.",
                )
        }
        // `tickets` is the default, and the unknown-route fallback: the route is
        // checked against PAGES before this is called.
        _ => Resource::new("incidents", "Incidents", "/v1/admin/incidents")
            .column("title", "Subject", 320.0)
            .column("state", "State", 130.0)
            .column("priority", "Priority", 100.0)
            .column("requester_sub", "Requester", 240.0)
            .column_format("opened_at", "Opened", "datetime", 180.0)
            .detail("/v1/incidents/{row.id}", "Open")
            .empty(
                "No incidents",
                "Nothing has been reported in this environment. An incident raised \
                 through the Portal appears here.",
            ),
    }
}

/// Render one page definition.
///
/// An unknown route is a 404 rather than a blank page, because Dash builds its
/// sidebar from the same list and a route that is not in it is a bug rather than
/// a user gesture.
#[utoipa::path(get, path = "/v1/admin/ui/{page}", tag = "admin",
    params(("page" = String, Path, description = "Page route")),
    responses(
        (status = 200, description = "The page definition"),
        (status = 404, description = "No such page"),
    ),
    security(("serv8:ticket:admin" = [])))]
pub async fn render_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(page): Path<String>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let _env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:admin"),
    )
    .await?;

    let Some((_, label)) = PAGES.iter().find(|(route, _)| *route == page) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("no admin page named '{page}'"),
        ));
    };

    let definition = AdminUiPage::new(label)
        .resource(resource_for(&page))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .action(Action::link("Policy", "policy-sets"));

    Ok(Json(AdminUiResponse::Page { page: definition }))
}

/// Serve one admin resource as rows for the page's data table.
///
/// Answers `{ "data": [ ... ] }` - the envelope the renderer's row loader reads -
/// projected to exactly the columns the page declares, so the table never has to
/// guess at a field name.
#[utoipa::path(get, path = "/v1/admin/{resource}", tag = "admin",
    params(("resource" = String, Path, description = "Resource key")),
    responses(
        (status = 200, description = "The rows, wrapped in a data envelope"),
        (status = 404, description = "No such resource"),
    ),
    security(("serv8:ticket:admin" = [])))]
pub async fn render_rows(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(resource): Path<String>,
) -> Result<Json<Rows>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:ticket:admin"),
    )
    .await?;

    let ticket_type = match resource.as_str() {
        "incidents" => "incident",
        "requests" => "request",
        "major-incidents" => "major_incident",
        other => {
            return Err((
                StatusCode::NOT_FOUND,
                format!("no admin resource named '{other}'"),
            ))
        }
    };

    // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and the read
    // sees nothing.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    crate::store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let rows: Vec<(
        uuid::Uuid,
        String,
        String,
        Option<i16>,
        String,
        Option<chrono::DateTime<chrono::Utc>>,
        String,
    )> = sqlx::query_as(
        "SELECT id, title, state, priority, requester_sub, opened_at, channel \
         FROM ticket.tickets WHERE env_id = $1 AND ticket_type = $2 \
         ORDER BY opened_at DESC LIMIT 200",
    )
    .bind(env_id)
    .bind(ticket_type)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;

    Ok(Json(Rows::new(
        rows.into_iter()
            .map(
                |(id, title, state, priority, requester, opened_at, channel)| {
                    json!({
                        "id": id,
                        "title": title,
                        "state": state,
                        "priority": priority
                            .map(|p| format!("P{p}"))
                            .unwrap_or_else(|| "unset".to_string()),
                        "requester_sub": requester,
                        "opened_at": opened_at.map(|t| t.to_rfc3339()),
                        "channel": channel,
                    })
                },
            )
            .collect::<Vec<Value>>(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_declared_page_renders_a_definition() {
        for (route, label) in PAGES {
            let page = AdminUiPage::new(label)
                .resource(resource_for(route))
                .expect("every declared page validates");
            assert_eq!(page.title, *label);
            assert!(
                !page.widgets.is_empty(),
                "route {route} must render something"
            );
        }
    }

    #[test]
    fn every_page_declares_a_resource_the_loader_can_read() {
        // The check that keeps a page from pointing a table at a bare-array
        // route, which the renderer turns into one row of empty cells.
        for (route, _) in PAGES {
            assert_eq!(
                resource_for(route).validate(),
                Ok(()),
                "route {route} declares a resource the renderer cannot load"
            );
        }
    }

    #[test]
    fn the_resource_endpoint_matches_the_served_route() {
        // The page promises `/v1/admin/incidents`; `render_rows` must answer it.
        assert_eq!(resource_for("tickets").data_endpoint, "/v1/admin/incidents");
        assert_eq!(resource_for("requests").data_endpoint, "/v1/admin/requests");
        assert_eq!(
            resource_for("major-incidents").data_endpoint,
            "/v1/admin/major-incidents"
        );
    }

    #[test]
    fn every_table_identifies_its_row() {
        // A row an operator cannot name is a row they cannot act on.
        for (route, _) in PAGES {
            let r = resource_for(route);
            assert!(
                r.columns.iter().any(|c| c.key == "title"),
                "route {route} has no subject column"
            );
        }
    }

    #[test]
    fn the_empty_state_explains_what_would_be_here() {
        for (route, _) in PAGES {
            let r = resource_for(route);
            assert!(
                r.empty_body.len() > 20,
                "route {route} empty state does not explain itself"
            );
        }
    }

    #[test]
    fn the_declared_routes_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for (route, _) in PAGES {
            assert!(seen.insert(*route), "route {route} is declared twice");
        }
    }
}
