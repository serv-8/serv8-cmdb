// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:CMDB
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Serv8:CMDB.
//!
//! Output via `--print-registration`. `sentin8-cli vertical enroll` provisions
//! the platform and vertical rows from it.
//!
//! See `registry.md` and `DESIGN.md` section 4.

use sentin8::registration::{
    AdminScope, EventTriggerDecl, M2mGrant, PgRole, PolicySetDecl, Registration, SqlMigration,
};

/// The pages Sentin8:Dash renders for this service.
///
/// Declared rather than discovered: Dash builds its sidebar from this list,
/// so a page that is not here is unreachable no matter what the renderer knows
/// about. The icons are Material Icons code points.
const ADMIN_PAGES: &[sentin8::registration::AdminUiPage] = &[
    sentin8::registration::AdminUiPage {
        route: "cis",
        label: "Configuration items",
        ui_endpoint: "/v1/admin/ui/cis",
        data_endpoint: "/v1/admin/cis",
        icon: "0xe1b3",
    },
    sentin8::registration::AdminUiPage {
        route: "drift",
        label: "Drift findings",
        ui_endpoint: "/v1/admin/ui/drift",
        data_endpoint: "/v1/admin/drift",
        icon: "0xe1b3",
    },
    sentin8::registration::AdminUiPage {
        route: "blast",
        label: "Blast radius",
        ui_endpoint: "/v1/admin/ui/blast",
        data_endpoint: "/v1/admin/blast",
        icon: "0xe1b3",
    },
];

const SQL_1_INIT: &str = include_str!("../sql/init.sql");

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "serv8:cmdb:read,serv8:cmdb:write",
    role: "serv8_cmdb_service",
    bypass_rls: false,
    database: "serv8",
    cross_schema_grants: &[],
}];

const ADMIN_SCOPES: &[AdminScope] = &[
    AdminScope::Tuple("serv8:cmdb:admin", "serv8:cmdb:ci:read"),
    AdminScope::Tuple("serv8:cmdb:admin", "serv8:cmdb:ci:write"),
    AdminScope::Tuple("serv8:cmdb:admin", "serv8:cmdb:ci:retire"),
    AdminScope::Tuple("serv8:cmdb:admin", "serv8:cmdb:edge:write"),
    AdminScope::Tuple("serv8:cmdb:admin", "serv8:cmdb:drift:read"),
    AdminScope::Tuple("serv8:cmdb:admin", "serv8:cmdb:drift:decide"),
    AdminScope::Tuple("serv8:cmdb:admin", "serv8:cmdb:discovery:write"),
    AdminScope::Tuple("serv8:cmdb:service", "serv8:cmdb:internal:traverse"),
];

const M2M_GRANTS: &[M2mGrant] = &[
    M2mGrant {
        workload: "serv8:cmdb",
        scopes: &["sentin8:bus:produce", "sentin8:bus:consume"],
    },
    M2mGrant {
        workload: "cmdb",
        scopes: &["sentin8:bus:produce", "sentin8:bus:consume"],
    },
    M2mGrant {
        workload: "serv8:cmdb-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "cmdb-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "cmdb-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    // The database-free HostContextResolver's resolve workload: on a
    // cache miss it calls Sys `GET /v1/resolve/hostname` with this
    // certificate identity (sentin8-tls context.rs `resolve_transport`).
    // Without it the resolve 401s and every tenant hostname answers 421
    // (Misdirected Request) - the app shows "Could not load".
    M2mGrant {
        workload: "serv8-cmdb-tls",
        scopes: &["sentin8:sys:instances:read"],
    },

];

const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "serv8-cmdb-authorization",
    description: "Read in the environment; write behind the administrative scope.",
    policies: r#"
permit(
    principal,
    action == Action::"serv8:cmdb:ci:read",
    resource
) when {
    principal.env_id != ""
    && (principal.scopes.contains("serv8:cmdb:ci:read")
        || principal.scopes.contains("serv8:cmdb:admin"))
};

permit(
    principal,
    action == Action::"serv8:cmdb:ci:write",
    resource
) when {
    principal.scopes.contains("serv8:cmdb:ci:write")
    || principal.scopes.contains("serv8:cmdb:admin")
};

permit(
    principal,
    action == Action::"serv8:cmdb:ci:retire",
    resource
) when {
    principal.scopes.contains("serv8:cmdb:ci:retire")
    || principal.scopes.contains("serv8:cmdb:admin")
};

permit(
    principal,
    action == Action::"serv8:cmdb:edge:write",
    resource
) when {
    principal.scopes.contains("serv8:cmdb:edge:write")
    || principal.scopes.contains("serv8:cmdb:admin")
};

permit(
    principal,
    action == Action::"serv8:cmdb:drift:read",
    resource
) when {
    principal.env_id != ""
    && (principal.scopes.contains("serv8:cmdb:drift:read")
        || principal.scopes.contains("serv8:cmdb:admin"))
};

permit(
    principal,
    action == Action::"serv8:cmdb:drift:decide",
    resource
) when {
    principal.scopes.contains("serv8:cmdb:drift:decide")
    || principal.scopes.contains("serv8:cmdb:admin")
};

permit(
    principal,
    action == Action::"serv8:cmdb:discovery:write",
    resource
) when {
    principal.scopes.contains("serv8:cmdb:discovery:write")
    || principal.scopes.contains("serv8:cmdb:admin")
};

permit(
    principal,
    action == Action::"serv8:cmdb:internal:traverse",
    resource
) when {
    principal.scopes.contains("serv8:cmdb:internal:traverse")
};
"#,
    schema: Some(
        r#"entity User { scopes: Set<String>, env_id: String };
entity Resource;
action "serv8:cmdb:ci:read" appliesTo { principal: [User], resource: [Resource] };
action "serv8:cmdb:ci:retire" appliesTo { principal: [User], resource: [Resource] };
action "serv8:cmdb:ci:write" appliesTo { principal: [User], resource: [Resource] };
action "serv8:cmdb:discovery:write" appliesTo { principal: [User], resource: [Resource] };
action "serv8:cmdb:drift:decide" appliesTo { principal: [User], resource: [Resource] };
action "serv8:cmdb:drift:read" appliesTo { principal: [User], resource: [Resource] };
action "serv8:cmdb:edge:write" appliesTo { principal: [User], resource: [Resource] };
action "serv8:cmdb:internal:traverse" appliesTo { principal: [User], resource: [Resource] };"#,
    ),
    mode: "enforced",
    default_enabled: true,
}];

/// The events this service consumes.
///
/// A reaction this service owns is a direct consumer of the stream, not a
/// function: the vertical routes work to the service that owns it.
fn event_triggers() -> &'static [EventTriggerDecl] {
    use std::sync::OnceLock;
    static TRIGGERS: OnceLock<&'static [EventTriggerDecl]> = OnceLock::new();
    TRIGGERS.get_or_init(|| {
        let decls = vec![
            EventTriggerDecl {
                event_type: "serv8:change:release:deployed",
                target: serde_json::json!({ "kind": "direct" }),
                consumer_group: "serv8-cmdb-deployed",
                retry: serde_json::json!({ "max_retries": 5, "backoff": "exponential" }),
            },
            EventTriggerDecl {
                event_type: "serv8:ticket:incident:resolved",
                target: serde_json::json!({ "kind": "direct" }),
                consumer_group: "serv8-cmdb-incident-resolved",
                retry: serde_json::json!({ "max_retries": 5, "backoff": "exponential" }),
            },
        ];
        Box::leak(decls.into_boxed_slice())
    })
}

/// Print the registration JSON for the CLI.
///
/// # Errors
///
/// Propagates a serialization failure rather than emitting a partial document.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    let reg = Registration {
        service_type: "serv8:cmdb",
        subdomain: "cmdb",
        health_path: "/v1/health",
        exposure: "internal",
        admin_scopes: ADMIN_SCOPES,
        error_codes: &[],
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(sentin8::registration::AdminUi {
            label: "Serv8 CMDB",
            icon: "0xe1b3",
            service_flag: "serv8_cmdb",
            pages: ADMIN_PAGES,
        }),
        sql_migrations: vec![SqlMigration {
            version: 1,
            name: "init",
            sql: SQL_1_INIT,
        }],
        pg_roles: PG_ROLES,
        policies: POLICIES,
        relations: &[],
        event_triggers: event_triggers(),
        schedules: &[],
        audit_findings: None,
        service_actions: None,
        m2m_grants: Some(M2M_GRANTS),
        openapi_url: "/openapi.json",
        openapi: crate::openapi::dump,
    };
    sentin8::registration::print_registration(section, &reg, crate::openapi::dump)
}
