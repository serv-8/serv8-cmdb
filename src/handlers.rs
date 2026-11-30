// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:CMDB
// SPDX-License-Identifier: Apache-2.0

//! HTTP surface for Serv8:CMDB (`DESIGN.md` section 4).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use serv8::cmdb::contracts::{events, DriftKind, EdgeKind, TraversalDirection};

use crate::store;

/// Shared handler state.
#[derive(Clone)]
pub struct AppState {
    /// The capped pool, owned by the shell.
    pub pool: PgPool,
    /// The ShellConfig, needed for token verification.
    pub shell_config: Arc<sentin8::shell::ShellConfig>,
    /// Workload registry for the certificate-first path.
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
    /// The Shield policy engine.
    pub policy: Arc<sentin8::shield::PolicyEngine>,
    /// The shared policy admin surface.
    pub admin: sentin8::shield::admin::SharedAdminState,
}

impl sentin8::shield::admin::HasPolicyAdmin for AppState {
    fn policy_admin(&self) -> &sentin8::shield::admin::SharedAdminState {
        &self.admin
    }
}

/// Standard database error mapping - never leaks SQL internals.
pub(crate) fn err_db<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    // The cause is logged, not discarded: a swallowed error turned every
    // storage failure into an opaque 500 and made the defect invisible in the
    // service log. The response body stays generic; the operator keeps the
    // reason.
    tracing::error!(error = %e, "database error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "database error".to_string(),
    )
}

/// Liveness probe.
#[utoipa::path(get, path = "/v1/health", tag = "health",
    responses((status = 200, description = "Service is alive")))]
pub async fn health() -> Json<serde_json::Value> {
    // Report the build identity so captain's VERSION column is
    // populated and an operator can verify WHICH binary runs
    // (sentin8-build-info README §2). `id()` is version+git-hash;
    // `build_hash()` is the raw hash captain collapses against.
    Json(serde_json::json!({
        "status": "ok",
        "service": "serv8:cmdb",
        "version": sentin8::build_info::id(),
        "build": sentin8::build_info::build_hash(),
    }))
}

/// A configuration item as the API exposes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct CiView {
    /// The item.
    pub id: Uuid,
    /// Its class.
    pub class: String,
    /// Its name.
    pub name: String,
    /// The discovery source's identifier.
    pub external_ref: Option<String>,
    /// `planned`, `live` or `retired`.
    pub lifecycle: String,
    /// The service it realises.
    pub catalogue_item_id: Option<Uuid>,
    /// Its recorded-state revision.
    pub revision: i64,
    /// Whether it collapses in path reporting.
    pub pass_through: bool,
}

/// The CI list query.
#[derive(Debug, Deserialize)]
pub struct CiQuery {
    /// Filter to one class.
    pub class: Option<String>,
}

/// List configuration items.
#[utoipa::path(get, path = "/v1/cis", tag = "cis",
    params(("class" = Option<String>, Query, description = "Class filter")),
    responses((status = 200, description = "Configuration items")),
    security(("serv8:cmdb:ci:read" = [])))]
pub async fn list_cis(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CiQuery>,
) -> Result<Json<Vec<CiView>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:ci:read"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let rows = sqlx::query_as::<_, (Uuid, String, String, Option<String>, String, Option<Uuid>, i64, bool)>(
        r#"SELECT id, class, name, external_ref, lifecycle, catalogue_item_id, revision, pass_through
           FROM cmdb.cis
           WHERE env_id = $1 AND ($2::text IS NULL OR class = $2)
           ORDER BY class, name"#,
    )
    .bind(env_id)
    .bind(q.class.as_deref())
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    class,
                    name,
                    external_ref,
                    lifecycle,
                    catalogue_item_id,
                    revision,
                    pass_through,
                )| {
                    CiView {
                        id,
                        class,
                        name,
                        external_ref,
                        lifecycle,
                        catalogue_item_id,
                        revision,
                        pass_through,
                    }
                },
            )
            .collect(),
    ))
}

/// The body for recording a configuration item.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateCiBody {
    /// `server`, `application`, `api`, `database`, `network`, `service` or `endpoint`.
    pub class: String,
    /// Display name.
    pub name: String,
    /// The discovery source's identifier.
    pub external_ref: Option<String>,
    /// The service it realises.
    pub catalogue_item_id: Option<Uuid>,
    /// Whether it collapses in path reporting.
    #[serde(default)]
    pub pass_through: bool,
}

/// Record a configuration item.
#[utoipa::path(post, path = "/v1/cis", tag = "cis",
    request_body = CreateCiBody,
    responses(
        (status = 201, description = "Recorded"),
        (status = 400, description = "Unknown class"),
    ),
    security(("serv8:cmdb:ci:write" = [])))]
pub async fn create_ci(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateCiBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:ci:write"),
    )
    .await?;

    if !crate::domain::class_is_known(&req.class) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("unknown configuration item class '{}'", req.class),
        ));
    }

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO cmdb.cis
             (env_id, class, name, external_ref, catalogue_item_id, pass_through)
           VALUES ($1, $2, $3, $4, $5, $6) RETURNING id"#,
    )
    .bind(env_id)
    .bind(&req.class)
    .bind(&req.name)
    .bind(&req.external_ref)
    .bind(req.catalogue_item_id)
    .bind(req.pass_through)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.is_unique_violation() => (
            StatusCode::CONFLICT,
            "a configuration item with this external reference already exists".to_string(),
        ),
        other => err_db(other),
    })?;

    let payload = serde_json::json!({
        "ci_id": id,
        "class": req.class,
        "revision": 1,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *conn,
        env_id,
        "serv8-cmdb",
        events::CI_CREATED,
        &payload,
    )
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

/// Retire a configuration item.
#[utoipa::path(post, path = "/v1/cis/{id}/retire", tag = "cis",
    params(("id" = Uuid, Path, description = "CI id")),
    responses((status = 200, description = "Retired")),
    security(("serv8:cmdb:ci:retire" = [])))]
pub async fn retire_ci(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ci_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:ci:retire"),
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let affected = sqlx::query(
        r#"UPDATE cmdb.cis
           SET lifecycle = 'retired', retired_at = now(), revision = revision + 1,
               updated_at = now()
           WHERE env_id = $1 AND id = $2 AND lifecycle <> 'retired'"#,
    )
    .bind(env_id)
    .bind(ci_id)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?
    .rows_affected();

    if affected == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            "no such live configuration item".to_string(),
        ));
    }

    let payload = serde_json::json!({ "ci_id": ci_id });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "serv8-cmdb",
        events::CI_RETIRED,
        &payload,
    )
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;

    Ok(Json(serde_json::json!({ "retired": true })))
}

/// The body for recording a dependency.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateEdgeBody {
    /// Where the dependency ends.
    pub to_ci: Uuid,
    /// `depends_on`, `hosts`, `routes_to`, `replicates_to` or `authenticates_via`.
    pub kind: String,
    /// Whether the hop is transparent in path reporting.
    #[serde(default)]
    pub pass_through: bool,
    /// Whether this is a breakout.
    #[serde(default)]
    pub is_positional: bool,
    /// Where the evidence lives.
    pub evidence_ref: Option<String>,
}

/// Record a dependency edge.
#[utoipa::path(post, path = "/v1/cis/{id}/edges", tag = "edges",
    request_body = CreateEdgeBody,
    params(("id" = Uuid, Path, description = "Source CI id")),
    responses(
        (status = 201, description = "Recorded; every stored blast radius is now stale"),
        (status = 400, description = "Unknown edge kind or self edge"),
        (status = 409, description = "The edge already exists or an endpoint is retired"),
    ),
    security(("serv8:cmdb:edge:write" = [])))]
pub async fn create_edge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(from_ci): Path<Uuid>,
    Json(req): Json<CreateEdgeBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:edge:write"),
    )
    .await?;

    if from_ci == req.to_ci {
        return Err((
            StatusCode::BAD_REQUEST,
            "a dependency cannot point at itself".to_string(),
        ));
    }
    if !parse_edge_kind(&req.kind).is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("unknown edge kind '{}'", req.kind),
        ));
    }

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO cmdb.ci_edges
             (env_id, from_ci, to_ci, kind, pass_through, is_positional, evidence_ref)
           VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id"#,
    )
    .bind(env_id)
    .bind(from_ci)
    .bind(req.to_ci)
    .bind(&req.kind)
    .bind(req.pass_through)
    .bind(req.is_positional)
    .bind(&req.evidence_ref)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.is_unique_violation() => (
            StatusCode::CONFLICT,
            "this dependency already exists".to_string(),
        ),
        sqlx::Error::Database(ref db) if db.is_check_violation() => (
            StatusCode::CONFLICT,
            "a retired configuration item cannot carry a new dependency".to_string(),
        ),
        other => err_db(other),
    })?;

    // An edge change invalidates every stored blast radius, so the event is the
    // invalidation signal rather than a notification.
    let payload = serde_json::json!({ "edge_id": id, "from_ci": from_ci, "to_ci": req.to_ci });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "serv8-cmdb",
        events::EDGE_CHANGED,
        &payload,
    )
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;

    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

/// Delete a dependency edge.
#[utoipa::path(delete, path = "/v1/cis/{id}/edges/{edge_id}", tag = "edges",
    params(
        ("id" = Uuid, Path, description = "Source CI id"),
        ("edge_id" = Uuid, Path, description = "Edge id"),
    ),
    responses((status = 204, description = "Deleted; stored blast radii are stale")),
    security(("serv8:cmdb:edge:write" = [])))]
pub async fn delete_edge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((_ci_id, edge_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:edge:write"),
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let affected = sqlx::query("DELETE FROM cmdb.ci_edges WHERE env_id = $1 AND id = $2")
        .bind(env_id)
        .bind(edge_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?
        .rows_affected();
    if affected == 0 {
        return Err((StatusCode::NOT_FOUND, "no such dependency".to_string()));
    }

    let payload = serde_json::json!({ "edge_id": edge_id });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "serv8-cmdb",
        events::EDGE_CHANGED,
        &payload,
    )
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;

    Ok(StatusCode::NO_CONTENT)
}

/// The traversal request.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TraverseBody {
    /// Where to start.
    pub ci_ids: Vec<Uuid>,
    /// `downstream`, `upstream` or `both`.
    #[serde(default = "default_both")]
    pub direction: String,
    /// How far to walk. Capped.
    #[serde(default = "default_depth")]
    pub depth: u8,
}

fn default_both() -> String {
    "both".to_string()
}

fn default_depth() -> u8 {
    6
}

/// Walk the dependency graph.
///
/// The answer reports truncation, completeness and breakout separately, because
/// they are three different risks. The walk is bounded; an unbounded walk on a
/// read path is refused.
#[utoipa::path(post, path = "/v1/traverse", tag = "edges",
    request_body = TraverseBody,
    responses((status = 200, description = "The affected set with its three properties")),
    security(("serv8:cmdb:internal:traverse" = [])))]
pub async fn traverse(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TraverseBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:internal:traverse"),
    )
    .await?;

    if req.ci_ids.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "a traversal needs at least one starting item".to_string(),
        ));
    }
    let depth = req.depth.clamp(1, 12);
    let direction = match req.direction.as_str() {
        "upstream" => TraversalDirection::Upstream,
        "downstream" => TraversalDirection::Downstream,
        _ => TraversalDirection::Both,
    };

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // Load the graph for this environment. A CMDB of realistic size is well
    // within memory, and one coherent snapshot is a better answer than a
    // recursive query interleaved with concurrent edge writes.
    let nodes = sqlx::query_as::<_, (Uuid, bool)>(
        "SELECT id, pass_through FROM cmdb.cis WHERE env_id = $1 AND lifecycle <> 'retired'",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    let edges = sqlx::query_as::<_, (Uuid, Uuid, String, bool, bool)>(
        "SELECT from_ci, to_ci, kind, pass_through, is_positional FROM cmdb.ci_edges WHERE env_id = $1",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    let walk_nodes: Vec<crate::domain::WalkNode> = nodes
        .into_iter()
        .map(|(id, pass_through)| crate::domain::WalkNode { id, pass_through })
        .collect();
    let walk_edges: Vec<crate::domain::WalkEdge> = edges
        .into_iter()
        .filter_map(|(from, to, kind, pass_through, is_positional)| {
            Some(crate::domain::WalkEdge {
                from,
                to,
                kind: parse_edge_kind(&kind)?,
                pass_through,
                is_positional,
            })
        })
        .collect();

    let revision = current_revision(&mut conn, env_id).await.map_err(err_db)?;
    let result = crate::domain::traverse(&walk_nodes, &walk_edges, &req.ci_ids, direction, depth);

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "affected": result.affected,
        "revision": revision,
        "max_depth": result.max_depth,
        "truncated": result.truncated,
        "is_complete": result.is_complete,
        "is_split": result.is_split,
    })))
}

async fn current_revision(conn: &mut sqlx::PgConnection, env_id: Uuid) -> Result<i64, sqlx::Error> {
    let v: Option<i64> = sqlx::query_scalar("SELECT MAX(revision) FROM cmdb.cis WHERE env_id = $1")
        .bind(env_id)
        .fetch_optional(conn)
        .await?;
    Ok(v.unwrap_or(0))
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

/// The body for starting a discovery run.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DiscoveryStartBody {
    /// `cloud`, `saas`, `endpoint` or `manual`.
    pub source: String,
}

/// Start a discovery run.
#[utoipa::path(post, path = "/v1/discovery/runs", tag = "discovery",
    request_body = DiscoveryStartBody,
    responses((status = 201, description = "Run started")),
    security(("serv8:cmdb:discovery:write" = [])))]
pub async fn start_discovery(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DiscoveryStartBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:discovery:write"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO cmdb.discovery_runs (env_id, source) VALUES ($1, $2) RETURNING id",
    )
    .bind(env_id)
    .bind(&req.source)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

/// One observed asset.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ObservationBody {
    /// The source's identifier.
    pub external_ref: String,
    /// The class the source reports.
    pub class: String,
    /// The asset's name.
    pub name: String,
}

/// The body for submitting observations.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ObservationsBody {
    /// The batch.
    pub observations: Vec<ObservationBody>,
}

/// Submit a batch of observations and reconcile them.
///
/// A run never changes the recorded state. The difference becomes findings, and
/// an observed asset with no recorded counterpart becomes an **unauthorised**
/// finding rather than a new configuration item.
#[utoipa::path(post, path = "/v1/discovery/runs/{id}/observations", tag = "discovery",
    request_body = ObservationsBody,
    params(("id" = Uuid, Path, description = "Run id")),
    responses((status = 200, description = "Reconciled; findings recorded")),
    security(("serv8:cmdb:discovery:write" = [])))]
pub async fn submit_observations(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<Uuid>,
    Json(req): Json<ObservationsBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:discovery:write"),
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let recorded = sqlx::query_as::<_, (Option<String>, String)>(
        "SELECT external_ref, name FROM cmdb.cis WHERE env_id = $1 AND lifecycle <> 'retired'",
    )
    .bind(env_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;

    let recorded_items: Vec<crate::domain::RecordedItem> = recorded
        .into_iter()
        .map(|(external_ref, name)| crate::domain::RecordedItem { external_ref, name })
        .collect();
    let observations: Vec<crate::domain::Observation> = req
        .observations
        .iter()
        .map(|o| crate::domain::Observation {
            external_ref: o.external_ref.clone(),
            class: o.class.clone(),
            name: o.name.clone(),
        })
        .collect();

    let findings = crate::domain::reconcile(&recorded_items, &observations);

    for f in &findings {
        let kind = match f.kind {
            DriftKind::Unauthorised => "unauthorised",
            DriftKind::ChangedOutsideChange => "changed_outside_change",
            DriftKind::Missing => "missing",
            DriftKind::AttributeDrift => "attribute_drift",
        };
        let finding_id: Uuid = sqlx::query_scalar(
            r#"INSERT INTO cmdb.drift_findings
                 (env_id, run_id, external_ref, kind, detail, observed)
               VALUES ($1, $2, $3, $4, $5, $6) RETURNING id"#,
        )
        .bind(env_id)
        .bind(run_id)
        .bind(&f.external_ref)
        .bind(kind)
        .bind(&f.detail)
        .bind(serde_json::json!({ "class": observations.iter()
            .find(|o| o.external_ref == f.external_ref)
            .map(|o| o.class.clone()) }))
        .fetch_one(&mut *tx)
        .await
        .map_err(err_db)?;

        let payload = serde_json::json!({
            "finding_id": finding_id,
            "run_id": run_id,
            "kind": kind,
            "external_ref": f.external_ref,
        });
        sentin8::bus::outbox::insert_outbox_row(
            &mut *tx,
            env_id,
            "serv8-cmdb",
            events::DRIFT_DETECTED,
            &payload,
        )
        .await
        .map_err(err_db)?;
    }

    sqlx::query(
        r#"UPDATE cmdb.discovery_runs
           SET state = 'complete', observed_count = $3, drift_count = $4, completed_at = now()
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(run_id)
    .bind(i32::try_from(observations.len()).unwrap_or(0))
    .bind(i32::try_from(findings.len()).unwrap_or(0))
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    tx.commit().await.map_err(err_db)?;

    Ok(Json(serde_json::json!({
        "observations": observations.len(),
        "findings": findings.len(),
    })))
}

/// List open drift findings.
#[utoipa::path(get, path = "/v1/drift", tag = "discovery",
    responses((status = 200, description = "Open findings")),
    security(("serv8:cmdb:drift:read" = [])))]
pub async fn list_drift(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<serde_json::Value>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:drift:read"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            Option<String>,
            String,
            String,
            chrono::DateTime<chrono::Utc>,
        ),
    >(
        r#"SELECT id, kind, external_ref, detail, state, created_at
           FROM cmdb.drift_findings
           WHERE env_id = $1 AND state = 'open'
           ORDER BY created_at DESC"#,
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, kind, external_ref, detail, state, created_at)| {
                serde_json::json!({
                    "id": id,
                    "kind": kind,
                    "external_ref": external_ref,
                    "detail": detail,
                    "state": state,
                    "created_at": created_at,
                })
            })
            .collect(),
    ))
}

/// The body for deciding a drift finding.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DriftDecisionBody {
    /// Whether the observed state is adopted.
    pub accept: bool,
}

/// Decide a drift finding.
///
/// Acceptance applies the observed state to the recorded item with a revision
/// bump. Rejection changes nothing. The decision is attributed, because a drift
/// finding leaving `open` without a named human is exactly the silent record
/// change the design forbids.
#[utoipa::path(post, path = "/v1/drift/{id}/decide", tag = "discovery",
    request_body = DriftDecisionBody,
    params(("id" = Uuid, Path, description = "Finding id")),
    responses(
        (status = 200, description = "Decided"),
        (status = 404, description = "No open finding with this id"),
    ),
    security(("serv8:cmdb:drift:decide" = [])))]
pub async fn decide_drift(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(finding_id): Path<Uuid>,
    Json(req): Json<DriftDecisionBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:drift:decide"),
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let row = sqlx::query_as::<_, (String, Option<String>, Option<serde_json::Value>)>(
        "SELECT kind, external_ref, observed FROM cmdb.drift_findings WHERE env_id = $1 AND id = $2 AND state = 'open'",
    )
    .bind(env_id)
    .bind(finding_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;

    let Some((kind, external_ref, observed)) = row else {
        return Err((
            StatusCode::NOT_FOUND,
            "no open finding with this id".to_string(),
        ));
    };

    let new_state = if req.accept { "accepted" } else { "rejected" };
    sqlx::query(
        r#"UPDATE cmdb.drift_findings
           SET state = $3, decided_by = $4, decided_at = now()
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(finding_id)
    .bind(new_state)
    .bind(&a.claims.sub)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    // Acceptance of an unauthorised finding creates the recorded item, which is
    // the only path by which an observation may become a record.
    if req.accept && kind == "unauthorised" {
        if let Some(ext) = external_ref.as_deref() {
            let class = observed
                .as_ref()
                .and_then(|o| o.get("class"))
                .and_then(|c| c.as_str())
                .and_then(clean_class)
                .unwrap_or("server");
            sqlx::query(
                r#"INSERT INTO cmdb.cis (env_id, class, name, external_ref)
                   VALUES ($1, $2, $3, $4)
                   ON CONFLICT (env_id, external_ref) DO UPDATE
                     SET revision = cmdb.cis.revision + 1, updated_at = now()"#,
            )
            .bind(env_id)
            .bind(class)
            .bind(ext)
            .bind(ext)
            .execute(&mut *tx)
            .await
            .map_err(err_db)?;

            let payload = serde_json::json!({ "external_ref": ext, "reconciled": true });
            sentin8::bus::outbox::insert_outbox_row(
                &mut *tx,
                env_id,
                "serv8-cmdb",
                events::CI_UPDATED,
                &payload,
            )
            .await
            .map_err(err_db)?;
        }
    }

    tx.commit().await.map_err(err_db)?;

    Ok(Json(serde_json::json!({ "state": new_state })))
}

fn clean_class(raw: &str) -> Option<&'static str> {
    crate::domain::KNOWN_CLASSES
        .iter()
        .find(|c| **c == raw)
        .copied()
}

pub(crate) fn parse_edge_kind(raw: &str) -> Option<EdgeKind> {
    Some(match raw {
        "depends_on" => EdgeKind::DependsOn,
        "hosts" => EdgeKind::Hosts,
        "routes_to" => EdgeKind::RoutesTo,
        "replicates_to" => EdgeKind::ReplicatesTo,
        "authenticates_via" => EdgeKind::AuthenticatesVia,
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Count endpoints
// ---------------------------------------------------------------------------

/// The count a peer service reads before it changes a shared fact.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReferenceCount {
    /// How many records reference the subject.
    pub count: u64,
    /// A bounded sample of the referencing identifiers.
    pub ids: Vec<String>,
}

/// The query for a count.
#[derive(Debug, Deserialize)]
pub struct ReferenceQuery {
    /// The catalogue item the caller is asking about.
    pub catalogue_item_id: Uuid,
}

/// Count the configuration items still realising a catalogue item.
///
/// Published for the catalogue's retirement guard, which asks the owning service
/// rather than reading its tables. An asset outlives the register entry it was
/// modelled against, so a live CI is proof the service is still needed. A
/// planned CI counts too: something is already being built against the item, and
/// retiring it would strand that work.
#[utoipa::path(get, path = "/v1/counts/live-assets", tag = "counts",
    params(("catalogue_item_id" = Uuid, Query, description = "Catalogue item")),
    responses((status = 200, description = "Live assets realising the item", body = ReferenceCount)),
    security(("serv8:cmdb:ci:read" = [])))]
pub async fn count_live_assets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ReferenceQuery>,
) -> Result<Json<ReferenceCount>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:ci:read"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT id::text FROM cmdb.cis \
         WHERE env_id = $1 AND catalogue_item_id = $2 AND lifecycle <> 'retired' \
         ORDER BY name LIMIT 200",
    )
    .bind(env_id)
    .bind(q.catalogue_item_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(ReferenceCount {
        count: rows.len() as u64,
        ids: rows.into_iter().take(10).map(|(id,)| id).collect(),
    }))
}
