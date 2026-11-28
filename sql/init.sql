-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Serv8:CMDB
-- SPDX-License-Identifier: Apache-2.0

-- Serv8:CMDB - configuration items and the dependency graph. Six domain
-- tables, all env-scoped and FORCE-RLS (design `serv8-cmdb/DESIGN.md`
-- section 3).

CREATE SCHEMA IF NOT EXISTS cmdb;

-- ---------------------------------------------------------------------------
-- cis - the configuration items
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cmdb.cis (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    class           TEXT NOT NULL
        CHECK (class IN ('server', 'application', 'api', 'database', 'network', 'service', 'endpoint')),
    name            TEXT NOT NULL,
    external_ref    TEXT,
    lifecycle       TEXT NOT NULL DEFAULT 'live'
        CHECK (lifecycle IN ('planned', 'live', 'retired')),
    catalogue_item_id UUID,
    parent_id       UUID REFERENCES cmdb.cis (id) ON DELETE RESTRICT,
    -- Increments on every recorded-state change. A stored blast radius stamps
    -- against it, so an answer that outlived its graph is visibly stale.
    revision        BIGINT NOT NULL DEFAULT 1,
    pass_through    BOOLEAN NOT NULL DEFAULT false,
    -- A retired item keeps its identity: every record that ever referenced it
    -- still resolves.
    retired_at      TIMESTAMPTZ,
    -- Quarantine. Distinct from retirement on purpose: a retired CI is gone from
    -- the register, an isolated one is still recorded, still in the graph, and
    -- still visible, which is what lets an investigation see it.
    is_isolated     BOOLEAN NOT NULL DEFAULT false,
    isolated_at     TIMESTAMPTZ,
    -- No isolation without a moment, and no moment without an isolation: the
    -- evidence and the flag travel together or not at all.
    CONSTRAINT cis_isolation_pairing CHECK (
        (is_isolated AND isolated_at IS NOT NULL)
        OR (NOT is_isolated AND isolated_at IS NULL)
    ),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT cis_env_external_key UNIQUE (env_id, external_ref)
);

CREATE INDEX IF NOT EXISTS idx_cmdb_cis_env_class
    ON cmdb.cis (env_id, class);
CREATE INDEX IF NOT EXISTS idx_cmdb_cis_item
    ON cmdb.cis (env_id, catalogue_item_id) WHERE catalogue_item_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- ci_edges - typed, directed dependencies
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cmdb.ci_edges (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    from_ci         UUID NOT NULL REFERENCES cmdb.cis (id) ON DELETE CASCADE,
    to_ci           UUID NOT NULL REFERENCES cmdb.cis (id) ON DELETE CASCADE,
    kind            TEXT NOT NULL
        CHECK (kind IN ('depends_on', 'hosts', 'routes_to', 'replicates_to', 'authenticates_via')),
    from_end        TEXT CHECK (from_end IN ('a', 'b')),
    to_end          TEXT CHECK (to_end IN ('a', 'b')),
    pass_through    BOOLEAN NOT NULL DEFAULT false,
    is_positional   BOOLEAN NOT NULL DEFAULT false,
    evidence_ref    TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A dependency cannot point at itself.
    CONSTRAINT ci_edges_no_self CHECK (from_ci <> to_ci),
    -- The same typed edge cannot exist twice.
    CONSTRAINT ci_edges_unique_key UNIQUE (env_id, from_ci, to_ci, kind),
    -- A positional edge carries ends on both sides or on neither.
    CONSTRAINT ci_edges_ends_pairing CHECK (
        (from_end IS NULL) = (to_end IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_cmdb_edges_from
    ON cmdb.ci_edges (env_id, from_ci);
CREATE INDEX IF NOT EXISTS idx_cmdb_edges_to
    ON cmdb.ci_edges (env_id, to_ci);

-- A retired configuration item cannot be the source or target of a new edge.
CREATE OR REPLACE FUNCTION cmdb.guard_edge_endpoints() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    IF EXISTS (
        SELECT 1 FROM cmdb.cis c
        WHERE c.env_id = NEW.env_id
          AND c.id IN (NEW.from_ci, NEW.to_ci)
          AND c.lifecycle = 'retired'
    ) THEN
        RAISE EXCEPTION 'a retired configuration item cannot carry a new dependency'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$fn$;

DROP TRIGGER IF EXISTS ci_edges_endpoints ON cmdb.ci_edges;
CREATE TRIGGER ci_edges_endpoints
    BEFORE INSERT ON cmdb.ci_edges
    FOR EACH ROW EXECUTE FUNCTION cmdb.guard_edge_endpoints();

-- ---------------------------------------------------------------------------
-- ci_attributes - typed attributes with their provenance
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cmdb.ci_attributes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    ci_id           UUID NOT NULL REFERENCES cmdb.cis (id) ON DELETE CASCADE,
    key             TEXT NOT NULL,
    value           TEXT NOT NULL,
    source          TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'discovery')),
    observed_at     TIMESTAMPTZ,
    CONSTRAINT ci_attributes_key UNIQUE (env_id, ci_id, key)
);

-- ---------------------------------------------------------------------------
-- discovery_runs - an observation pass, never a record change
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cmdb.discovery_runs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    source          TEXT NOT NULL CHECK (source IN ('cloud', 'saas', 'endpoint', 'manual')),
    state           TEXT NOT NULL DEFAULT 'running'
        CHECK (state IN ('running', 'complete', 'failed')),
    observed_count  INTEGER NOT NULL DEFAULT 0,
    drift_count     INTEGER NOT NULL DEFAULT 0,
    failure_detail  TEXT,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_cmdb_discovery_env
    ON cmdb.discovery_runs (env_id, started_at DESC);

-- ---------------------------------------------------------------------------
-- drift_findings - observed versus recorded
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cmdb.drift_findings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    run_id          UUID NOT NULL REFERENCES cmdb.discovery_runs (id) ON DELETE CASCADE,
    ci_id           UUID REFERENCES cmdb.cis (id) ON DELETE SET NULL,
    external_ref    TEXT,
    kind            TEXT NOT NULL
        CHECK (kind IN ('unauthorised', 'changed_outside_change', 'missing', 'attribute_drift')),
    detail          TEXT NOT NULL,
    observed        JSONB,
    state           TEXT NOT NULL DEFAULT 'open'
        CHECK (state IN ('open', 'accepted', 'rejected')),
    decided_by      TEXT,
    decided_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_cmdb_drift_open
    ON cmdb.drift_findings (env_id, created_at DESC) WHERE state = 'open';

-- The only way out of `open` is a recorded human decision.
CREATE OR REPLACE FUNCTION cmdb.guard_drift_decision() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    IF OLD.state = 'open' AND NEW.state IN ('accepted', 'rejected')
       AND (NEW.decided_by IS NULL OR NEW.decided_by = '') THEN
        RAISE EXCEPTION 'a drift finding needs a named decision maker'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$fn$;

DROP TRIGGER IF EXISTS drift_findings_decision ON cmdb.drift_findings;
CREATE TRIGGER drift_findings_decision
    BEFORE UPDATE ON cmdb.drift_findings
    FOR EACH ROW EXECUTE FUNCTION cmdb.guard_drift_decision();

-- ---------------------------------------------------------------------------
-- ci_isolation_evidence - why a CI was quarantined or released
-- ---------------------------------------------------------------------------
-- Append-only. An isolation that can be lifted without a recorded reason is not
-- a control, so the reason survives the release that overrides it.
CREATE TABLE IF NOT EXISTS cmdb.ci_isolation_evidence (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    ci_id           UUID NOT NULL REFERENCES cmdb.cis (id) ON DELETE CASCADE,
    -- A reference into the security record. Never credential material: the
    -- moment this row carries a key, every reader of the CMDB holds it.
    evidence_ref    TEXT NOT NULL,
    reason          TEXT NOT NULL,
    recorded_by     TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_cmdb_isolation_evidence_ci
    ON cmdb.ci_isolation_evidence (env_id, ci_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- blast_cache - a traversal result stamped against its graph revision
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cmdb.blast_cache (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    root_ci         UUID NOT NULL,
    cmdb_revision   BIGINT NOT NULL,
    affected_cis    JSONB NOT NULL DEFAULT '[]',
    max_depth       SMALLINT NOT NULL,
    truncated       BOOLEAN NOT NULL DEFAULT false,
    is_complete     BOOLEAN NOT NULL DEFAULT true,
    is_split        BOOLEAN NOT NULL DEFAULT false,
    computed_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One cached answer per root and depth. A second row would be a slower read
-- rather than more information, and a consumer reading the older of the two
-- would be reading a graph it was never told about.
CREATE UNIQUE INDEX IF NOT EXISTS cmdb_blast_cache_one_per_question
    ON cmdb.blast_cache (env_id, root_ci, max_depth);

-- ---------------------------------------------------------------------------
-- RLS: every tenant table, forced
-- ---------------------------------------------------------------------------
DO $$
DECLARE t TEXT;
BEGIN
    FOR t IN
        SELECT c.relname FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'cmdb' AND c.relkind = 'r'
          AND c.relname NOT IN ('outbox', 'audit_journal')
    LOOP
        EXECUTE format('ALTER TABLE cmdb.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE cmdb.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS %I_dml ON cmdb.%I', t, t);
        EXECUTE format(
            'CREATE POLICY %I_dml ON cmdb.%I '
            'USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id()) '
            'WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id())',
            t, t);
    END LOOP;
END $$;

-- The isolation evidence has no UPDATE and no DELETE: the recorded reason
-- outlives the decision it justified.
DROP POLICY IF EXISTS ci_isolation_evidence_append_only ON cmdb.ci_isolation_evidence;
CREATE POLICY ci_isolation_evidence_append_only ON cmdb.ci_isolation_evidence
    FOR ALL
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- outbox - DBX producer (canonical sentin8_outbox DDL, schema "cmdb")
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cmdb.outbox (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    event_type      TEXT NOT NULL,
    stream_family   TEXT NOT NULL,
    payload         JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed         BOOLEAN NOT NULL DEFAULT false,
    relayed_at      TIMESTAMPTZ,
    relay_attempts  INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cmdb_outbox_unrelayed
    ON cmdb.outbox (created_at) WHERE relayed = false;
ALTER TABLE cmdb.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE cmdb.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON cmdb.outbox;
CREATE POLICY outbox_select ON cmdb.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON cmdb.outbox;
CREATE POLICY outbox_insert ON cmdb.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON cmdb.outbox;
CREATE POLICY outbox_update ON cmdb.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE OR REPLACE FUNCTION cmdb.cmdb_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('cmdb_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS outbox_notify_trigger ON cmdb.outbox;
CREATE TRIGGER outbox_notify_trigger
    AFTER INSERT ON cmdb.outbox
    FOR EACH ROW EXECUTE FUNCTION cmdb.cmdb_notify_outbox();

-- ---------------------------------------------------------------------------
-- audit journal (canonical sentin8_audit DDL, schema "cmdb")
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cmdb.audit_journal (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cmdb_audit_journal_unpushed
    ON cmdb.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE cmdb.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE cmdb.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON cmdb.audit_journal;
CREATE POLICY audit_journal_dml ON cmdb.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- Grants (last: a GRANT on a missing table aborts a fresh bootstrap run)
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA cmdb TO serv8_cmdb_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    cmdb.cis, cmdb.ci_edges, cmdb.ci_attributes, cmdb.discovery_runs,
    cmdb.drift_findings, cmdb.blast_cache,
    cmdb.outbox
    TO serv8_cmdb_service;

-- The isolation evidence is append-only: a recorded reason survives the release
-- that overrides it, and nothing can rewrite history. No UPDATE grant, and no
-- DELETE either, so the only correction of a wrong entry is another entry.
GRANT SELECT, INSERT ON cmdb.ci_isolation_evidence TO serv8_cmdb_service;

-- The audit journal is append-only to the service and updatable only for
-- the relay watermark. No DELETE: an audit trail that can be deleted is
-- not an audit trail, and the pusher is what marks a row delivered.
GRANT SELECT, INSERT, UPDATE (pushed, pushed_at) ON cmdb.audit_journal
    TO serv8_cmdb_service;
