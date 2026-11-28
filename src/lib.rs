// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:CMDB
// SPDX-License-Identifier: Apache-2.0

//! Sentin8 Serv8:CMDB.
//!
//! Configuration items and the graph they form. A dependency path
//! reports three independent properties, because a bounded answer, an
//! answer with a known hole, and an answer that under-counts fan-out are
//! three different risks to weigh (`DESIGN.md` section 2).

#![deny(missing_docs)]

/// Request authentication - certificate first, bearer fallback.
/// The admin UI page definitions.
pub mod admin;
/// Request authentication.
pub mod auth;
/// Pure domain logic.
/// The blast cache, bounded drift acceptance and the isolation action.
pub mod blast;
/// Pure domain logic.
pub mod domain;
/// HTTP handlers.
pub mod handlers;
/// OpenAPI spec assembly.
pub mod openapi;
/// The Shield authorization bridge.
pub mod policy;
/// Service self-registration declarations.
pub mod registration;
/// Axum router and state construction.
pub mod server;
/// Storage: the SQL behind each handler.
/// Operational visibility.
pub mod status;
/// Storage: the SQL behind each handler.
pub mod store;
