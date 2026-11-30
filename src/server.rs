// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:CMDB
// SPDX-License-Identifier: Apache-2.0

//! Axum state construction and the router.
//!
//! The shell owns the pool, the TLS posture, the middleware stack, the outbox
//! relay and the audit pusher. This module adds the Shield engine and the
//! workload registry the certificate path needs.
//!
//! See `DESIGN.md` section 2.

// Every router method the generated files may use; a service that does not
// need one would otherwise carry an unused-import warning.
#[allow(unused_imports)]
use axum::routing::{delete, get, patch, post, put};

use crate::handlers::{self, AppState};

/// Build the service state inside the shell's `with_state` closure.
///
/// # Errors
///
/// A failure here is fatal on purpose: a service that started without a Shield
/// engine would answer every read with a verdict it could not justify.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let workload_registry =
        match sentin8::auth::workload_registry::WorkloadMap::boot_load("serv8:cmdb").await {
            Ok(map) => map,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "serv8-cmdb: workload registry unavailable at boot - \
                     certificate-workload calls fail closed until the next boot"
                );
                sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("serv8:cmdb")
            }
        };

    Ok(AppState {
        pool: core.pool.clone(),
        shell_config: core.config.clone(),
        workload_registry,
        policy: core.admin.policy.clone(),
        admin: core.admin.clone(),
    })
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
        .route("/v1/counts/live-assets", get(handlers::count_live_assets))
        .route("/v1/cis", get(handlers::list_cis).post(handlers::create_ci))
        .route("/v1/cis/{id}/retire", post(handlers::retire_ci))
        .route("/v1/cis/{id}/edges", post(handlers::create_edge))
        .route(
            "/v1/cis/{id}/edges/{edge_id}",
            delete(handlers::delete_edge),
        )
        .route("/v1/traverse", post(handlers::traverse))
        .route("/v1/blast-radius", post(crate::blast::blast_radius))
        .route("/v1/cis/{id}/isolate", post(crate::blast::isolate_ci))
        .route("/v1/cis/{id}/release", post(crate::blast::release_ci))
        .route(
            "/v1/drift/accept-batch",
            post(crate::blast::accept_drift_batch),
        )
        .route("/v1/discovery/runs", post(handlers::start_discovery))
        .route(
            "/v1/discovery/runs/{id}/observations",
            post(handlers::submit_observations),
        )
        .route("/v1/drift", get(handlers::list_drift))
        .route("/v1/drift/{id}/decide", post(handlers::decide_drift))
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
