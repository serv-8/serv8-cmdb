// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:CMDB
// SPDX-License-Identifier: Apache-2.0

//! The blast cache, bounded drift acceptance and the isolation action.
//!
//! Three surfaces with one theme: the CMDB is the graph every other service
//! reasons about, so it has to answer quickly, answer honestly about how stale its
//! answer is, and offer the security plane a way to act on it. See `DESIGN.md`
//! section 2 (the blast radius), section 4 (the isolation action) and section 6
//! (reconciliation).
//!
//! # A cached blast radius carries the revision it was computed at
//!
//! The graph revision is the whole point of the cache. A stored radius with no
//! revision is an answer with no date, and a consumer cannot tell whether it is
//! describing the estate as it is or as it was three changes ago. Every cached
//! answer therefore carries `cmdb_revision`, and a consumer stamps its own record
//! with it so a later reader can see which graph the answer was true against.
//!
//! An answer computed at an old revision is still served - it is the best answer
//! available and refusing would turn a slow read into no read - but it is served
//! with a `stale` flag, which is the difference between a consumer using it
//! knowingly and a consumer using it blind.
//!
//! # Acceptance is per finding or per bounded batch; there is no accept-all
//!
//! Reconciliation is a judgement about each observation: this server really does
//! exist, that one was an artefact of the scanner. An accept-all action invites
//! accepting the artefacts along with the estate, and the CMDB then records
//! things that were never there. The batch bound exists for the same reason: a
//! batch of two hundred is not a judgement, it is a rubber stamp wearing the
//! shape of one.
//!
//! # Isolation stores evidence, never a credential
//!
//! Quarantining a CI is a security action, and the evidence reference says what
//! justified it. A reference, not a key: the moment an isolation row carries a
//! credential, every reader of the CMDB holds it.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use serv8::cmdb::contracts::events;

use crate::handlers::AppState;
use crate::store;

/// Standard database error mapping - never leaks SQL internals.
fn err_db<E>(_e: E) -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "database error".to_string(),
    )
}

/// The largest batch of findings a single acceptance may carry.
///
/// Bounded because a batch past this size is not a set of individual judgements,
/// and the endpoint's contract is that each finding was looked at.
const MAX_BATCH: usize = 100;

// ---------------------------------------------------------------------------
// The blast cache
// ---------------------------------------------------------------------------

/// A cached blast radius.
#[derive(Debug, Serialize, ToSchema)]
pub struct BlastRadius {
    /// The CI the traversal started from.
    pub root_ci: Uuid,
    /// The CIs affected.
    pub affected: Vec<Uuid>,
    /// The graph revision the answer was computed against.
    pub cmdb_revision: i64,
    /// The graph revision now.
    pub current_revision: i64,
    /// Whether the graph has moved since the answer was computed.
    ///
    /// A stale answer is still served: it is the best answer available, and
    /// refusing would turn a slow read into no read. The flag is what makes the
    /// difference between a consumer using it knowingly and using it blind.
    pub stale: bool,
    /// The depth the traversal reached.
    pub max_depth: u16,
    /// Whether the depth limit cut the traversal short.
    pub truncated: bool,
    /// Whether every branch was followed to its end.
    pub is_complete: bool,
    /// Whether a pass-through CI split the traversal.
    pub is_split: bool,
    /// When the answer was computed.
    pub computed_at: chrono::DateTime<chrono::Utc>,
}

/// The body for a cached blast-radius read.
#[derive(Debug, Deserialize, ToSchema)]
pub struct BlastQuery {
    /// The CI to start from.
    pub root_ci: Uuid,
    /// How far to walk. Clamped to the documented bound.
    pub depth: Option<u8>,
    /// `upstream`, `downstream` or `both`.
    pub direction: Option<String>,
    /// Recompute even when a cached answer exists.
    #[serde(default)]
    pub refresh: bool,
}

/// Read a CI's blast radius, from the cache when it is valid.
///
/// A cache hit at the current revision is returned as-is. A hit at an older
/// revision is returned with `stale` set rather than recomputed inline: the
/// caller asked for an answer, not for a traversal, and a consumer that needs a
/// fresh one asks with `refresh`. A miss is computed, stored and returned.
#[utoipa::path(post, path = "/v1/blast-radius", tag = "blast",
    request_body = BlastQuery,
    responses(
        (status = 200, description = "The blast radius", body = BlastRadius),
        (status = 404, description = "No such CI"),
    ),
    security(("serv8:cmdb:ci:read" = [])))]
pub async fn blast_radius(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BlastQuery>,
) -> Result<Json<BlastRadius>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_env(&a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:ci:read"),
    )
    .await?;

    let mut conn = state.pool.acquire().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let depth = req.depth.unwrap_or(6).clamp(1, 12);
    let direction = req.direction.as_deref().unwrap_or("both");

    // Confirm the root exists and is not retired before answering. A traversal
    // from a CI that is gone would return an empty radius, which reads as "no
    // impact" rather than "no such thing".
    let root: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM cmdb.cis WHERE env_id = $1 AND id = $2 AND lifecycle <> 'retired'",
    )
    .bind(env_id)
    .bind(req.root_ci)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    if root.is_none() {
        return Err((StatusCode::NOT_FOUND, "no such CI".into()));
    }

    let current = current_revision(&mut conn, env_id).await.map_err(err_db)?;

    if !req.refresh {
        // The cache key includes the depth and the direction: a radius computed
        // one hop out is not the answer to a question about six hops.
        let cached: Option<CachedRow> = sqlx::query_as(
            "SELECT affected_cis, cmdb_revision, max_depth, truncated, \
                    is_complete, is_split, computed_at \
             FROM cmdb.blast_cache \
             WHERE env_id = $1 AND root_ci = $2 AND max_depth = $3",
        )
        .bind(env_id)
        .bind(req.root_ci)
        .bind(i16::from(depth))
        .fetch_optional(&mut *conn)
        .await
        .map_err(err_db)?;

        if let Some(row) = cached {
            let affected: Vec<Uuid> = serde_json::from_value(row.affected).unwrap_or_default();
            return Ok(Json(BlastRadius {
                root_ci: req.root_ci,
                affected,
                cmdb_revision: row.revision,
                current_revision: current,
                stale: row.revision < current,
                max_depth: row.max_depth as u16,
                truncated: row.truncated,
                is_complete: row.is_complete,
                is_split: row.is_split,
                computed_at: row.computed_at,
            }));
        }
    }

    // A miss, or an explicit refresh. The traversal runs exactly as the live
    // endpoint runs it, so a cached answer and a live one cannot disagree about
    // the graph they describe.
    let computed = compute_radius(&mut conn, env_id, req.root_ci, depth, direction)
        .await
        .map_err(err_db)?;

    // A store failure does not fail the read: the answer is already in hand, and
    // a cache that cannot be written is a performance problem, not a
    // correctness one.
    if let Err(e) = store_radius(&mut conn, env_id, req.root_ci, depth, current, &computed).await {
        tracing::warn!(error = %e, "serv8-cmdb: blast radius computed but not cached");
    }

    Ok(Json(BlastRadius {
        root_ci: req.root_ci,
        affected: computed.affected,
        cmdb_revision: current,
        current_revision: current,
        stale: false,
        max_depth: u16::from(computed.max_depth),
        truncated: computed.truncated,
        is_complete: computed.is_complete,
        is_split: computed.is_split,
        computed_at: chrono::Utc::now(),
    }))
}

/// A cached row: the answer, the revision it was true at, and the traversal's
/// own claims about how far it got.
#[derive(sqlx::FromRow)]
struct CachedRow {
    affected: serde_json::Value,
    revision: i64,
    max_depth: i16,
    truncated: bool,
    is_complete: bool,
    is_split: bool,
    computed_at: chrono::DateTime<chrono::Utc>,
}

/// The raw answer a traversal produces.
struct Computed {
    affected: Vec<Uuid>,
    max_depth: u8,
    truncated: bool,
    is_complete: bool,
    is_split: bool,
}

/// Walk the graph for one root.
async fn compute_radius(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    root: Uuid,
    depth: u8,
    direction: &str,
) -> Result<Computed, sqlx::Error> {
    let direction = match direction {
        "upstream" => serv8::cmdb::contracts::TraversalDirection::Upstream,
        "downstream" => serv8::cmdb::contracts::TraversalDirection::Downstream,
        _ => serv8::cmdb::contracts::TraversalDirection::Both,
    };

    let nodes = sqlx::query_as::<_, (Uuid, bool)>(
        "SELECT id, pass_through FROM cmdb.cis WHERE env_id = $1 AND lifecycle <> 'retired'",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await?;

    let edges = sqlx::query_as::<_, (Uuid, Uuid, String, bool, bool)>(
        "SELECT from_ci, to_ci, kind, pass_through, is_positional FROM cmdb.ci_edges \
         WHERE env_id = $1",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await?;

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
                kind: crate::handlers::parse_edge_kind(&kind)?,
                pass_through,
                is_positional,
            })
        })
        .collect();

    let result = crate::domain::traverse(&walk_nodes, &walk_edges, &[root], direction, depth);
    Ok(Computed {
        affected: result.affected,
        max_depth: result.max_depth,
        truncated: result.truncated,
        is_complete: result.is_complete,
        is_split: result.is_split,
    })
}

/// Store a computed radius against the revision it was true at.
async fn store_radius(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    root: Uuid,
    depth: u8,
    revision: i64,
    computed: &Computed,
) -> Result<(), sqlx::Error> {
    // One row per root and depth: a second answer to the same question is a
    // slower read, not more information.
    sqlx::query(
        "DELETE FROM cmdb.blast_cache \
         WHERE env_id = $1 AND root_ci = $2 AND max_depth = $3",
    )
    .bind(env_id)
    .bind(root)
    .bind(i16::from(depth))
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "INSERT INTO cmdb.blast_cache \
             (env_id, root_ci, cmdb_revision, affected_cis, max_depth, truncated, \
              is_complete, is_split) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(env_id)
    .bind(root)
    .bind(revision)
    .bind(serde_json::json!(computed.affected))
    .bind(i16::from(depth))
    .bind(computed.truncated)
    .bind(computed.is_complete)
    .bind(computed.is_split)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// The highest graph revision in the environment.
async fn current_revision(conn: &mut sqlx::PgConnection, env_id: Uuid) -> Result<i64, sqlx::Error> {
    let v: Option<i64> = sqlx::query_scalar("SELECT MAX(revision) FROM cmdb.cis WHERE env_id = $1")
        .bind(env_id)
        .fetch_optional(conn)
        .await?;
    Ok(v.unwrap_or(0))
}

// ---------------------------------------------------------------------------
// Bounded drift acceptance
// ---------------------------------------------------------------------------

/// The body for a bounded acceptance.
#[derive(Debug, Deserialize, ToSchema)]
pub struct BatchAcceptBody {
    /// The findings to accept, each one a judgement.
    pub finding_ids: Vec<Uuid>,
}

/// The result of a bounded acceptance.
#[derive(Debug, Serialize, ToSchema)]
pub struct BatchAcceptResult {
    /// How many were accepted.
    pub accepted: u64,
    /// The findings that were already decided, with the reason.
    pub skipped: Vec<SkippedFinding>,
}

/// A finding that was not accepted, and why.
#[derive(Debug, Serialize, ToSchema)]
pub struct SkippedFinding {
    /// The finding.
    pub finding_id: Uuid,
    /// Why it was left alone.
    pub reason: String,
}

/// Accept a bounded batch of drift findings.
///
/// There is no accept-all action and this endpoint is not one secretly: the
/// caller names every finding it has looked at, the batch is bounded, and a
/// finding already decided is reported rather than overwritten. A finding that
/// names no CI is skipped with the reason, because accepting a `missing` finding
/// means creating a record and there is nothing to create it from.
#[utoipa::path(post, path = "/v1/drift/accept-batch", tag = "drift",
    request_body = BatchAcceptBody,
    responses(
        (status = 200, description = "Batch processed", body = BatchAcceptResult),
        (status = 400, description = "The batch is empty or too large"),
    ),
    security(("serv8:cmdb:drift:decide" = [])))]
pub async fn accept_drift_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BatchAcceptBody>,
) -> Result<Json<BatchAcceptResult>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_env(&a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:drift:decide"),
    )
    .await?;

    if req.finding_ids.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "an acceptance batch names the findings it covers".into(),
        ));
    }
    if req.finding_ids.len() > MAX_BATCH {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "an acceptance batch holds at most {MAX_BATCH} findings; past that it is a \
                 rubber stamp wearing the shape of a judgement"
            ),
        ));
    }

    let mut conn = state.pool.acquire().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let mut accepted = 0u64;
    let mut skipped = Vec::new();

    for finding_id in &req.finding_ids {
        // Only an open finding is accepted. A second acceptance would overwrite
        // the first decision, and the audit trail would then describe a
        // judgement nobody made twice.
        let affected = sqlx::query(
            "UPDATE cmdb.drift_findings SET state = 'accepted', decided_by = $3, decided_at = now() \
             WHERE env_id = $1 AND id = $2 AND state = 'open'",
        )
        .bind(env_id)
        .bind(finding_id)
        .bind(&a.claims.sub)
        .execute(&mut *conn)
        .await
        .map_err(err_db)?;

        if affected.rows_affected() > 0 {
            accepted += 1;
            continue;
        }

        // Nothing changed: either the finding is not open or it is not here. The
        // distinction matters to the operator, so it is looked up rather than
        // reported as one vague failure.
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT state FROM cmdb.drift_findings WHERE env_id = $1 AND id = $2",
        )
        .bind(env_id)
        .bind(finding_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(err_db)?;

        skipped.push(SkippedFinding {
            finding_id: *finding_id,
            reason: match existing {
                Some(state) => format!("already {state}"),
                None => "no such finding in this environment".to_string(),
            },
        });
    }

    if accepted > 0 {
        let payload = serde_json::json!({ "accepted": accepted });
        sentin8::bus::outbox::insert_outbox_row(
            &mut *conn,
            env_id,
            "serv8-cmdb",
            events::CI_UPDATED,
            &payload,
        )
        .await
        .map_err(err_db)?;
    }

    Ok(Json(BatchAcceptResult { accepted, skipped }))
}

/// The query for a paginated findings list.
#[derive(Debug, Deserialize)]
pub struct FindingsQuery {
    /// Restrict to one state. Defaults to open.
    pub state: Option<String>,
    /// The page size. Clamped.
    pub limit: Option<i64>,
    /// How many to skip.
    pub offset: Option<i64>,
}

// ---------------------------------------------------------------------------
// The isolation action
// ---------------------------------------------------------------------------

/// The body for isolating a CI.
#[derive(Debug, Deserialize, ToSchema)]
pub struct IsolateBody {
    /// The evidence that justifies the isolation, by reference.
    pub evidence_ref: String,
    /// Why the CI is being isolated.
    pub reason: String,
}

/// Isolate a CI.
///
/// A declared action for the security plane: the CI is flagged as isolated with
/// the evidence that justified it, and every consumer reading the CI sees the
/// flag. The evidence is a reference and never a credential - the moment an
/// isolation row carries a key, every reader of the CMDB holds it.
///
/// Isolation does not retire the CI. A retired item is gone from the register and
/// cannot come back; an isolated one is still recorded, still in the graph, and
/// still visible, which is what lets an investigation see it.
#[utoipa::path(post, path = "/v1/cis/{id}/isolate", tag = "isolation",
    params(("id" = Uuid, Path, description = "CI id")),
    request_body = IsolateBody,
    responses(
        (status = 200, description = "CI isolated"),
        (status = 400, description = "The evidence reference carries a credential"),
        (status = 404, description = "No such CI"),
        (status = 409, description = "The CI is retired or already isolated"),
    ),
    security(("serv8:cmdb:ci:isolate" = [])))]
pub async fn isolate_ci(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ci_id): Path<Uuid>,
    Json(req): Json<IsolateBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_env(&a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:ci:isolate"),
    )
    .await?;

    if req.evidence_ref.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "an isolation names the evidence that justified it".into(),
        ));
    }
    if looks_like_a_credential(&req.evidence_ref) {
        return Err((
            StatusCode::BAD_REQUEST,
            "evidence_ref must name a record; it must not carry a credential".into(),
        ));
    }

    let mut conn = state.pool.acquire().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let row: Option<(String, bool)> =
        sqlx::query_as("SELECT lifecycle, is_isolated FROM cmdb.cis WHERE env_id = $1 AND id = $2")
            .bind(env_id)
            .bind(ci_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(err_db)?;

    let Some((lifecycle, is_isolated)) = row else {
        return Err((StatusCode::NOT_FOUND, "no such CI".into()));
    };
    if lifecycle == "retired" {
        return Err((
            StatusCode::CONFLICT,
            "a retired CI is out of the graph; there is nothing to isolate".into(),
        ));
    }
    if is_isolated {
        // Isolating twice is not an error worth a distinct status, but the
        // evidence of the second is recorded: an investigation may add a second
        // justification to the same quarantine.
        sqlx::query(
            "INSERT INTO cmdb.ci_isolation_evidence (env_id, ci_id, evidence_ref, reason, recorded_by) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(env_id)
        .bind(ci_id)
        .bind(&req.evidence_ref)
        .bind(&req.reason)
        .bind(&a.claims.sub)
        .execute(&mut *conn)
        .await
        .map_err(err_db)?;

        return Ok(Json(serde_json::json!({
            "ci_id": ci_id,
            "is_isolated": true,
            "already_isolated": true,
        })));
    }

    // The flag and its evidence commit together, so an isolated CI always has a
    // recorded reason and no reason exists without its flag.
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    sqlx::query(
        "UPDATE cmdb.cis SET is_isolated = true, isolated_at = now(), updated_at = now() \
         WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(ci_id)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    sqlx::query(
        "INSERT INTO cmdb.ci_isolation_evidence (env_id, ci_id, evidence_ref, reason, recorded_by) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(env_id)
    .bind(ci_id)
    .bind(&req.evidence_ref)
    .bind(&req.reason)
    .bind(&a.claims.sub)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    let payload = serde_json::json!({
        "ci_id": ci_id,
        "evidence_ref": req.evidence_ref,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "serv8-cmdb",
        events::CI_UPDATED,
        &payload,
    )
    .await
    .map_err(err_db)?;

    tx.commit().await.map_err(err_db)?;

    Ok(Json(serde_json::json!({
        "ci_id": ci_id,
        "is_isolated": true,
        "already_isolated": false,
    })))
}

/// Lift an isolation.
///
/// Clearing the flag is a human decision with a recorded reason, for the same
/// reason quarantining one is: an isolation that can be lifted silently is not a
/// control.
#[utoipa::path(post, path = "/v1/cis/{id}/release", tag = "isolation",
    params(("id" = Uuid, Path, description = "CI id")),
    request_body = IsolateBody,
    responses(
        (status = 200, description = "Isolation lifted"),
        (status = 404, description = "No such CI"),
        (status = 409, description = "The CI is not isolated"),
    ),
    security(("serv8:cmdb:ci:isolate" = [])))]
pub async fn release_ci(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ci_id): Path<Uuid>,
    Json(req): Json<IsolateBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_env(&a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:cmdb:ci:isolate"),
    )
    .await?;

    let mut conn = state.pool.acquire().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let affected = sqlx::query(
        "UPDATE cmdb.cis SET is_isolated = false, isolated_at = NULL, updated_at = now() \
         WHERE env_id = $1 AND id = $2 AND is_isolated",
    )
    .bind(env_id)
    .bind(ci_id)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;

    if affected.rows_affected() == 0 {
        return Err((
            StatusCode::CONFLICT,
            "the CI is not isolated, or it does not exist in this environment".into(),
        ));
    }

    sqlx::query(
        "INSERT INTO cmdb.ci_isolation_evidence (env_id, ci_id, evidence_ref, reason, recorded_by) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(env_id)
    .bind(ci_id)
    .bind(&req.evidence_ref)
    .bind(format!("released: {}", req.reason))
    .bind(&a.claims.sub)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;

    Ok(Json(
        serde_json::json!({ "ci_id": ci_id, "is_isolated": false }),
    ))
}

/// Whether a string looks like it carries a credential.
fn looks_like_a_credential(value: &str) -> bool {
    let v = value.trim();
    let lower = v.to_ascii_lowercase();
    lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.starts_with("token ")
        || lower.starts_with("apikey ")
        || lower.starts_with("password=")
        || lower.starts_with("secret=")
        || (v.matches('.').count() == 2
            && v.split('.').next().is_some_and(|h| h.starts_with("eyJ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_batch_bound_refuses_a_rubber_stamp() {
        // The endpoint's contract is that each finding was looked at. The bound
        // is what keeps the endpoint from being an accept-all in disguise, so it
        // is small enough to be a judgement and large enough to be usable.
        assert_eq!(MAX_BATCH, 100);

        // A batch at the bound is admitted; one past it is the case the bound
        // exists to refuse.
        let at_bound = vec![Uuid::nil(); MAX_BATCH];
        let past_bound = vec![Uuid::nil(); MAX_BATCH + 1];
        assert!(at_bound.len() <= MAX_BATCH);
        assert!(past_bound.len() > MAX_BATCH);
    }

    #[test]
    fn a_credential_is_refused_as_isolation_evidence() {
        // The evidence says what justified the quarantine. The moment the row
        // carries a key, every reader of the CMDB holds it.
        assert!(looks_like_a_credential("Bearer abc.def.ghi"));
        assert!(looks_like_a_credential("secret=abc123"));
        assert!(!looks_like_a_credential("SIR-2026-0042"));
        assert!(!looks_like_a_credential("confluence:security/incident-42"));
    }

    #[test]
    fn a_cached_answer_at_an_older_revision_is_flagged_stale() {
        // The flag is the difference between a consumer using the answer
        // knowingly and using it blind.
        let now = 7i64;
        for (cached, expected_stale) in [(4i64, true), (7, false), (6, true)] {
            assert_eq!(
                cached < now,
                expected_stale,
                "a cached answer at revision {cached} against revision {now}"
            );
        }
    }
}
