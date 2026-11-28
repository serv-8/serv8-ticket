// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! Integration tests: the router, driven through the real stack.
//!
//! The unit tests in each module prove the predicates. These prove the predicates
//! are wired into something a caller can reach, which is a different claim and the
//! one that breaks quietly.
//!
//! # No database, and that is the point
//!
//! The routes run against a pool that is never used. Every path here is public,
//! unauthenticated, or refuses before it reaches storage, so the suite runs
//! anywhere in a fraction of a second. A test that needed PostgreSQL would be
//! skipped in most environments, and a skipped test reports success by not
//! running.
//!
//! # Extractor order is part of the contract
//!
//! Axum runs a handler's extractors before the handler body, so a malformed body
//! is refused with 422 before the authentication inside the handler is reached.
//! That is not a hole - the refusal reveals nothing - but it means the
//! unauthenticated assertions must send well-formed bodies, or they measure the
//! extractor rather than the auth.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

use serv8_ticket_server::handlers::AppState;
use serv8_ticket_server::server;

/// One route as it is declared.
struct Route {
    method: Method,
    path: &'static str,
    /// A body the extractor accepts. Well-formed because the extractor runs
    /// before the handler: a malformed body would be refused with 422 and the
    /// assertion would never reach the behaviour under test.
    body: &'static str,
}

// Not every service uses every verb, and the builder is shared verbatim across
// the fleet so the harnesses stay comparable. An unused constructor here is a
// statement about the route table, not dead code.
#[allow(dead_code)]
impl Route {
    const fn get(path: &'static str) -> Self {
        Self {
            method: Method::GET,
            path,
            body: "",
        }
    }
    const fn post(path: &'static str, body: &'static str) -> Self {
        Self {
            method: Method::POST,
            path,
            body,
        }
    }
    const fn put(path: &'static str, body: &'static str) -> Self {
        Self {
            method: Method::PUT,
            path,
            body,
        }
    }
    const fn patch(path: &'static str, body: &'static str) -> Self {
        Self {
            method: Method::PATCH,
            path,
            body,
        }
    }
    const fn delete(path: &'static str) -> Self {
        Self {
            method: Method::DELETE,
            path,
            body: "",
        }
    }
}

/// Install the post-quantum provider once per process.
///
/// `reqwest` panics on build without one. The shell's boot does this for a real
/// process; a fixture has to do it for itself, before any client is built.
fn install_provider() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = sentin8::tls::crypto::sentin8_pq_provider().install_default();
    });
}

/// A request client that never connects.
///
/// Shared verbatim across the fleet's harnesses; a service whose state carries no
/// outbound client simply does not call it.
#[allow(dead_code)]
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(1))
        .build()
        .expect("a client builds")
}

/// A state whose pool is never reached.
fn state() -> AppState {
    install_provider();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://serv8:serv8@127.0.0.1:1/serv8")
        .expect("a lazy pool builds without a server");

    AppState {
        pool: pool.clone(),
        shell_config: Arc::new(shell_config()),
        workload_registry: sentin8::auth::workload_registry::WorkloadMap::boot_load_empty(
            "serv8:ticket",
        ),
        policy: Arc::new(sentin8::shield::PolicyEngine::new("serv8:ticket")),
        admin: sentin8::shield::admin::SharedAdminState::test("serv8:ticket", pool),
        agent_url: String::new(),
        catalog_url: String::new(),
        problem_url: String::new(),
        change_url: String::new(),
        cmdb_url: String::new(),
        http: client(),
        m2m_http: client(),
    }
}

/// A shell config naming an issuer nobody can reach.
///
/// Verification therefore fails rather than hanging, which makes the
/// unauthenticated checks deterministic and fast.
fn shell_config() -> sentin8::shell::ShellConfig {
    sentin8::shell::ShellConfig {
        service_type: "serv8:ticket",
        port: 0,
        database_url: "postgres://serv8:serv8@127.0.0.1:1/serv8".to_string(),
        sentin8_auth_issuer: "https://auth.invalid".to_string(),
        sentin8_bus_url: "https://bus.invalid".to_string(),
        sentin8_auth_client: sentin8::auth::client::Client::new(
            sentin8::auth::client::ClientOptions {
                base_url: "https://auth.invalid".to_string(),
                ..Default::default()
            },
        ),
        valkey_url: String::new(),
    }
}

/// The assembled router.
fn app() -> axum::Router {
    server::routes(axum::Router::new()).with_state(state())
}

/// Send one request and return the status.
async fn status_of(method: Method, uri: &str, body: &str) -> StatusCode {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("a request builds");
    app()
        .oneshot(request)
        .await
        .expect("the router answers")
        .status()
}

/// Send one request and return the parsed body.
async fn body_of(method: Method, uri: &str) -> serde_json::Value {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("a request builds");
    let response = app().oneshot(request).await.expect("the router answers");
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("the body reads")
        .to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

/// The routes this service declares.
///
/// Written by hand rather than derived from the OpenAPI document, because the
/// point is to compare the two. A list generated from one cannot check the other.
fn declared() -> Vec<Route> {
    vec![
        Route::get("/v1/health"),
        Route::get("/v1/internal/status"),
        Route::get("/v1/admin/ui/tickets"),
        Route::get("/v1/counts/open-demand?catalogue_item_id=00000000-0000-0000-0000-000000000000"),
        Route::get("/v1/incidents/deadline-freshness"),
        Route::put(
            "/v1/validation/ticket",
            r#"{"resource_kind":"ticket","rules":[],"version":0}"#,
        ),
        Route::post("/v1/validation/ticket/project", r#"{"values":{}}"#),
        Route::post(
            "/v1/requests",
            r#"{"ticket_id":"00000000-0000-0000-0000-000000000000","catalogue_item_id":"00000000-0000-0000-0000-000000000000","request_kind":"k","params":{}}"#,
        ),
        Route::post(
            "/v1/requests/00000000-0000-0000-0000-000000000000/fulfil",
            r#"{"outcome":"fulfilled"}"#,
        ),
        Route::get("/v1/incidents/00000000-0000-0000-0000-000000000000/links"),
        Route::post(
            "/v1/incidents/00000000-0000-0000-0000-000000000000/links",
            r#"{"linked_kind":"problem","linked_id":"00000000-0000-0000-0000-000000000000"}"#,
        ),
        Route::get("/v1/incidents/00000000-0000-0000-0000-000000000000/in-flight"),
        Route::post("/v1/internal/reconcile-agent-in-flight", ""),
        Route::get("/v1/incidents"),
        Route::post(
            "/v1/intake/api",
            r#"{"external_id":"e","sender":"someone@example.com","body":"b"}"#,
        ),
        Route::get("/v1/incidents/00000000-0000-0000-0000-000000000000"),
        Route::post(
            "/v1/incidents/00000000-0000-0000-0000-000000000000/transition",
            r#"{"to":"triaged"}"#,
        ),
        Route::post(
            "/v1/incidents/00000000-0000-0000-0000-000000000000/messages",
            r#"{"body":"b","author_kind":"user"}"#,
        ),
        Route::post(
            "/v1/incidents/00000000-0000-0000-0000-000000000000/resolve",
            r#"{"resolution_code":"fixed","idempotency_key":"k1"}"#,
        ),
        Route::patch(
            "/v1/incidents/00000000-0000-0000-0000-000000000000/deadlines",
            r#"{}"#,
        ),
        Route::post(
            "/v1/major-incidents",
            r#"{"title":"t","item_id":"00000000-0000-0000-0000-000000000000"}"#,
        ),
        Route::post(
            "/v1/internal/approvals/00000000-0000-0000-0000-000000000000/apply",
            r#"{"approved":true}"#,
        ),
    ]
}

/// Whether a documented path matches a concrete one.
///
/// The document writes parameters as `{id}` and the list writes a real value. A
/// segment-by-segment comparison is stricter than a prefix match, which would let
/// a route be documented under the wrong parent.
fn path_matches(documented: &str, concrete: &str) -> bool {
    // A query string is part of the request, not of the path the document
    // describes, so it is stripped first.
    let concrete = concrete.split('?').next().unwrap_or(concrete);
    let documented: Vec<&str> = documented.split('/').collect();
    let concrete: Vec<&str> = concrete.split('/').collect();
    documented.len() == concrete.len()
        && documented
            .iter()
            .zip(concrete.iter())
            .all(|(d, c)| (d.starts_with('{') && d.ends_with('}')) || d == c)
}

#[tokio::test]
async fn health_answers_without_authentication() {
    // The liveness probe is the one route that must not require a credential: an
    // orchestrator has none, and a probe that needs one reports a healthy service
    // as dead.
    assert_eq!(
        status_of(Method::GET, "/v1/health", "").await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn health_names_the_service_it_answers_for() {
    // A probe answering for the wrong service is worse than one that fails: a
    // misrouted deployment looks healthy.
    let body = body_of(Method::GET, "/v1/health").await;
    assert_eq!(body["status"], "ok");
    assert_eq!(body["service"], "serv8:ticket");
}

#[tokio::test]
async fn every_declared_route_is_reachable() {
    // A handler nobody wired is a 404 in production and nothing in the build.
    for route in declared() {
        let status = status_of(route.method.clone(), route.path, route.body).await;
        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "{} {} is declared but not routed",
            route.method,
            route.path
        );
        assert_ne!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{} {} is routed under a different method",
            route.method,
            route.path
        );
    }
}

#[tokio::test]
async fn every_route_but_health_refuses_an_unauthenticated_caller() {
    // The load-bearing boundary property. The tenant context comes from the
    // credential and row-level security keys on it, so a handler reaching storage
    // without authenticating is a cross-tenant read waiting to happen.
    for route in declared() {
        if route.path == "/v1/health" {
            continue;
        }
        let status = status_of(route.method.clone(), route.path, route.body).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{} {} answered {status} without a credential",
            route.method,
            route.path
        );
    }
}

#[tokio::test]
async fn a_malformed_body_is_refused_before_authentication() {
    // Stated rather than assumed: axum runs extractors first, so an unreadable body
    // is a 422 with no credential check behind it. Safe - the refusal reveals
    // nothing - but the assertions above send well-formed bodies precisely so they
    // measure the auth and not this. The body used is a JSON array, which cannot
    // deserialize into any request struct here: several of them treat every field
    // as optional, and `{"broken":1}` would be accepted and reach the handler.
    assert_eq!(
        status_of(Method::POST, "/v1/validation/ticket/project", r#"[]"#).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test]
async fn an_unknown_route_is_still_a_not_found() {
    // The reachability check asserts declared routes are not 404. This asserts the
    // converse, so that check cannot pass by the router answering everything.
    assert_eq!(
        status_of(Method::GET, "/v1/no-such-route", "").await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_wrong_method_is_refused_as_such() {
    // A route reached with the wrong verb says so rather than 404: a client that
    // guessed the verb learns nothing from a 404.
    assert_eq!(
        status_of(Method::DELETE, "/v1/health", "").await,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn the_openapi_document_covers_every_declared_route() {
    // Documentation that has drifted from the routing table is documentation
    // nobody can trust, and it drifts silently: nothing fails when a route is
    // added and the document is not.
    use utoipa::OpenApi as _;
    let doc = serde_json::to_value(serv8_ticket_server::openapi::TicketOpenApi::openapi())
        .expect("the document serializes");
    let documented: Vec<String> = doc["paths"]
        .as_object()
        .expect("the document declares paths")
        .keys()
        .cloned()
        .collect();

    for route in declared() {
        let found = documented.iter().any(|path| path_matches(path, route.path));
        assert!(
            found,
            "{} is routed but absent from the document",
            route.path
        );
    }
}

#[tokio::test]
async fn the_policy_admin_surface_is_routed() {
    // The shared admin handlers are generic over this service's state, so a
    // failure to wire them is a failure of the instantiation rather than of the
    // handler - and it surfaces as a 404.
    for path in [
        "/v1/admin/policy-sets",
        "/v1/admin/relations",
        "/v1/admin/attributes",
    ] {
        assert_ne!(
            status_of(Method::GET, path, "").await,
            StatusCode::NOT_FOUND,
            "{path} is not routed"
        );
    }
}
