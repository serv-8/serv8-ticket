// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! Axum state construction and the router.
//!
//! See `DESIGN.md` section 2.

use axum::routing::{get, patch, post, put};

use crate::handlers::{self, AppState};

/// Build the service state inside the shell's `with_state` closure.
///
/// The certificate-presenting transport for service-to-service calls is built
/// here. A failure to build it degrades gating rather than stopping the service:
/// a gate that cannot be reached refuses, so the direction of failure is safe.
///
/// # Errors
///
/// A failure here is fatal on purpose: a ticket service that started without a
/// Shield engine would answer every read with a verdict it could not justify.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let workload_registry =
        match sentin8::auth::workload_registry::WorkloadMap::boot_load("serv8:ticket").await {
            Ok(map) => map,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "serv8-ticket: workload registry unavailable at boot - certificate-workload \
                     calls fail closed until the next boot"
                );
                sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("serv8:ticket")
            }
        };

    // The service's own workload transport. Non-fatal: without it the gated
    // writes refuse, which is the documented fail-closed direction.
    let m2m_http = match build_workload_http("ticket").await {
        Ok(client) => client,
        Err(e) => {
            tracing::warn!(error = %e, "serv8-ticket: workload transport unavailable - gated writes will refuse");
            reqwest::Client::new()
        }
    };

    let cfg = sentin8::config::Sentin8Config::from_env();
    Ok(AppState {
        pool: core.pool.clone(),
        shell_config: core.config.clone(),
        workload_registry,
        policy: core.admin.policy.clone(),
        admin: core.admin.clone(),
        agent_url: std::env::var("SERV8_AGENT_URL")
            .unwrap_or_else(|_| format!("https://{}", cfg.platform_domain("serv8-agent"))),
        catalog_url: std::env::var("SERV8_CATALOG_URL")
            .unwrap_or_else(|_| format!("https://{}", cfg.platform_domain("serv8-catalog"))),
        problem_url: std::env::var("SERV8_PROBLEM_URL")
            .unwrap_or_else(|_| format!("https://{}", cfg.platform_domain("serv8-problem"))),
        change_url: std::env::var("SERV8_CHANGE_URL")
            .unwrap_or_else(|_| format!("https://{}", cfg.platform_domain("serv8-change"))),
        cmdb_url: std::env::var("SERV8_CMDB_URL")
            .unwrap_or_else(|_| format!("https://{}", cfg.platform_domain("serv8-cmdb"))),
        http: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|e| anyhow::anyhow!("link client: {e}"))?,
        m2m_http,
    })
}

/// Build an HTTP client that presents this service's enrolled workload
/// certificate on every call.
///
/// # Errors
///
/// Returns the certificate-mint failure, which the caller treats as a
/// degradation rather than a fatal boot error.
async fn build_workload_http(workload: &str) -> anyhow::Result<reqwest::Client> {
    let issuer = std::env::var("SENTIN8_AUTH_ISSUER").unwrap_or_default();
    let cert = sentin8::auth::m2m::ensure_workload_certificate(
        &issuer,
        workload,
        &sentin8::auth::m2m::platform_ca_path(),
    )
    .await?;
    let ca = std::fs::read(&cert.ca_cert_path)?;
    let id = reqwest::Identity::from_pem(
        &[
            std::fs::read(&cert.cert_path)?,
            std::fs::read(&cert.key_path)?,
        ]
        .concat(),
    )?;
    let root = reqwest::Certificate::from_pem(&ca)?;
    Ok(reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(root)
        .identity(id)
        .build()?)
}

/// Add this service's routes onto the shell-provided router.
pub fn routes(router: axum::Router<AppState>) -> axum::Router<AppState> {
    use sentin8::shield::admin as adm;

    router
        .route("/v1/health", get(handlers::health))
        .route(
            "/v1/internal/status",
            get(crate::status::operational_status),
        )
        .route("/v1/admin/ui/{page}", get(crate::admin::render_page))
        .route("/v1/admin/{resource}", get(crate::admin::render_rows))
        .route("/v1/intake/{channel}", post(handlers::intake))
        .route("/v1/counts/open-demand", get(handlers::count_open_demand))
        .route(
            "/v1/incidents/deadline-freshness",
            get(crate::requests::deadline_freshness),
        )
        .route(
            "/v1/validation/{resource_kind}",
            put(crate::validation::put_workflow),
        )
        .route(
            "/v1/validation/{resource_kind}/project",
            post(crate::validation::project),
        )
        .route("/v1/requests", post(crate::requests::create_request_item))
        .route(
            "/v1/requests/{id}/fulfil",
            post(crate::requests::fulfil_request_item),
        )
        .route(
            "/v1/incidents/{id}/links",
            get(crate::requests::list_links).post(crate::requests::create_link),
        )
        .route(
            "/v1/incidents/{id}/in-flight",
            get(crate::requests::get_in_flight),
        )
        .route(
            "/v1/internal/reconcile-agent-in-flight",
            post(crate::requests::reconcile_agent_in_flight),
        )
        .route("/v1/incidents", get(handlers::list_tickets))
        .route("/v1/incidents/{id}", get(handlers::get_ticket))
        .route("/v1/incidents/{id}", patch(handlers::triage_ticket))
        .route(
            "/v1/incidents/{id}/transition",
            post(handlers::transition_ticket),
        )
        .route(
            "/v1/incidents/{id}/messages",
            get(handlers::list_messages).post(handlers::append_message),
        )
        .route("/v1/incidents/{id}/resolve", post(handlers::resolve_ticket))
        .route(
            "/v1/incidents/{id}/deadlines",
            patch(handlers::write_deadlines),
        )
        .route(
            "/v1/major-incidents",
            get(handlers::list_major_incidents).post(handlers::declare_major_incident),
        )
        .route(
            "/v1/internal/approvals/{id}/apply",
            post(handlers::apply_approval),
        )
        // Sentin8:Policy admin API (shared implementation).
        .route(
            "/v1/admin/policy-sets",
            get(adm::list_policy_sets::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}",
            get(adm::get_policy_set::<AppState>)
                .put(adm::put_policy_set::<AppState>)
                .delete(adm::delete_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}/test",
            post(adm::test_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/enforce",
            post(adm::admin_enforce_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/shadow",
            post(adm::admin_shadow_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/disable",
            post(adm::admin_disable_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/relations",
            get(adm::list_relations::<AppState>)
                .put(adm::put_relation::<AppState>)
                .delete(adm::delete_relation::<AppState>),
        )
        .route(
            "/v1/admin/relations/check",
            get(adm::check_relation::<AppState>),
        )
        .route(
            "/v1/admin/attributes",
            get(adm::list_attributes::<AppState>)
                .put(adm::put_attribute::<AppState>)
                .delete(adm::delete_attribute::<AppState>),
        )
}
