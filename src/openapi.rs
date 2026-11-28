// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:CMDB
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI document for Serv8:CMDB.

use utoipa::OpenApi;

/// The assembled OpenAPI document.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Serv8:CMDB",
        description = "Configuration items, typed dependency edges, bounded traversal that reports truncation, completeness and breakout separately, and discovery reconciliation that produces findings rather than silent record changes.",
        license(name = "Apache-2.0")
    ),
    paths(
        crate::handlers::health,
        crate::handlers::count_live_assets,
        crate::handlers::list_cis,
        crate::handlers::create_ci,
        crate::handlers::retire_ci,
        crate::handlers::create_edge,
        crate::handlers::delete_edge,
        crate::handlers::traverse,
        crate::handlers::start_discovery,
        crate::handlers::submit_observations,
        crate::handlers::list_drift,
        crate::handlers::decide_drift,
    ),
    components(schemas(
        crate::handlers::ReferenceCount,
        crate::handlers::CiView,
        crate::handlers::CreateCiBody,
        crate::handlers::CreateEdgeBody,
        crate::handlers::TraverseBody,
        crate::handlers::DiscoveryStartBody,
        crate::handlers::ObservationBody,
        crate::handlers::ObservationsBody,
        crate::handlers::DriftDecisionBody,
    )),
    tags(
        (name = "health", description = "Liveness"),
        (name = "counts", description = "Reference counts other services ask for"),
        (name = "cis", description = "Configuration items"),
        (name = "edges", description = "Dependencies and traversal"),
        (name = "discovery", description = "Discovery and drift"),
    )
)]
pub struct CMDBOpenApi;

/// Serialize the OpenAPI document for the registration dump.
///
/// Returns `Value::Null` rather than panicking: this runs inside the CLI's
/// `--print-registration` path, where a panic would surface as an opaque
/// process crash instead of a diagnosable error.
pub fn dump() -> serde_json::Value {
    use utoipa::OpenApi as _;
    serde_json::to_value(CMDBOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
}
