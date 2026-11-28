// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:CMDB
// SPDX-License-Identifier: Apache-2.0

//! Storage for Serv8:CMDB.
//!
//! Every tenant query carries an explicit `env_id` predicate alongside
//! row-level security, and the tenant context is set on the same connection the
//! query uses.
//!
//! See `DESIGN.md` section 3.

use sqlx::PgConnection;
use uuid::Uuid;

/// Set the row-level-security tenant context and the caller identity.
///
/// The helper is transaction-local, so it MUST run on the connection the query
/// uses. A caller that continues after a failure sees an empty result set, so
/// the error must not be swallowed.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn set_tenant_context(
    conn: &mut PgConnection,
    env_id: Uuid,
    auth: &sentin8::auth::client::AuthContext,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT sentin8_set_tenant_context($1, $2, $3, $4, $5, false, $6, $7, 'cmdb')")
        .bind(env_id)
        .bind(&auth.claims.sub)
        .bind(&auth.claims.token_tp)
        .bind(&auth.claims.scope)
        .bind(auth.is_platform_admin())
        .bind(auth.claims.is_env_admin())
        .bind(auth.claims.sentin8_auth_user_uuid())
        .execute(conn)
        .await
        .map(|_| ())
}
