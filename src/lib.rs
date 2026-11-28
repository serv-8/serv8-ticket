// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! Sentin8 Serv8:Ticket - incident and service request management.
//!
//! Where demand enters the organisation, and where the majority of manual effort
//! is removed. Every channel produces one ticket shape; every ticket carries up
//! to three independent promises whose customer-held time is excluded.
//!
//! See `DESIGN.md` section 1 for the scope and section 3 for the clocks.

#![deny(missing_docs)]

/// Request authentication - certificate first, bearer fallback.
/// The admin UI page definitions.
pub mod admin;
/// Request authentication.
pub mod auth;
/// Pure domain logic: the lifecycle, the three clocks and the gate.
pub mod domain;
/// HTTP handlers.
pub mod handlers;
/// OpenAPI spec assembly.
pub mod openapi;
/// The Shield authorization bridge.
pub mod policy;
/// Service self-registration declarations.
pub mod registration;
/// Request items, ticket links and the in-flight flag.
pub mod requests;
/// Axum router and state construction.
pub mod server;
/// Storage: the SQL behind each handler.
/// Operational visibility.
pub mod status;
/// Storage: the SQL behind each handler.
pub mod store;
/// The form-time validation projection.
pub mod validation;
