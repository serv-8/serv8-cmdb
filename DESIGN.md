# Serv8:CMDB - Detailed Design Document

> Audience: maintainers and reviewers modifying Configuration Management. For
> the vertical context read `../DESIGN.md`; for business functionality read
> `BUSINESS.md`.

## 1. Scope & Context

Serv8:CMDB owns the configuration item register (CONFM) and the dependency graph
that the change-risk path traverses for blast radius.

**Owns:** `cmdb` schema - `cis`, `ci_edges`, `ci_attributes`, `discovery_runs`,
`drift_findings`, `blast_cache`, `ci_isolation_evidence`, `outbox`,
`audit_journal`.

**Does not own:** the change record a blast radius belongs to (`serv8:change`),
the catalogue item a CI realises (`serv8-catalog`), the ticket that reported an
incident against a CI (`serv8:ticket`), the cloud and SaaS inventory sources
(external providers).

### System context

```mermaid
graph TD
    subgraph s8["serv8"]
        CMDB["Serv8:CMDB"]
        CHG["Serv8:Change"]
        CAT["Serv8:Catalog"]
        TKT["Serv8:Ticket"]
        OPS["Serv8:Ops"]
        AGT["Serv8:Agent"]
    end
    subgraph plat["platform"]
        AI["Sentin8:AI"]
        BUS["Sentin8:Bus"]
        CRON["Sentin8:Cron"]
        BFF["Sentin8:BFF"]
        SYS["Sentin8:Sys"]
    end
    CLOUD["Cloud provider APIs<br/>AWS · Azure · GCP"]
    SAAS["SaaS inventory APIs"]
    OSQ["Endpoint agents<br/>osquery-class"]
    CM["Configuration manager"]

    CM -->|"user token via BFF"| BFF
    BFF --> CMDB
    AI -->|"M2M: traversal, CI read"| CMDB
    CRON -->|"scheduled discovery"| AI
    CLOUD -->|"read-only inventory credentials"| CMDB
    SAAS --> CMDB
    OSQ --> CMDB
    CMDB -->|"public API: item linkage"| CAT
    CMDB -->|"outbox -> produce"| BUS
    BUS -->|"ci changed, drift detected"| CHG
    BUS --> OPS
    BUS --> TKT
    CMDB -->|"POST /v1/audit"| SYS
```

### Container view

```mermaid
graph TD
    subgraph api["API layer"]
        A1["/v1/cis"]
        A2["/v1/cis/{id}/edges"]
        A3["/v1/traverse"]
        A4["/v1/discovery/runs"]
        A5["/v1/drift"]
        A6["/v1/admin/*"]
    end
    subgraph dom["Domain layer"]
        D1["CI class validation"]
        D2["edge typing + pass-through collapse"]
        D3["bounded recursive traversal"]
        D4["reconciliation<br/>observed vs recorded"]
    end
    subgraph store["Storage"]
        DB[("cmdb schema")]
        OB["cmdb.outbox"]
        AJ["cmdb.audit_journal"]
    end
    subgraph workers["Workers"]
        DISC["discovery runner (cron)"]
        REC["release-deployed consumer"]
        REL["outbox relay"]
        AU["audit pusher"]
    end
    A1 & A2 & A3 & A4 & A5 & A6 --> D1 & D2 & D3 & D4
    D1 & D2 & D3 & D4 --> DB
    D2 --> OB
    D4 --> OB
    DISC --> DB
    REC --> DB
    REL --> OB
    AU --> AJ
```

## 2. Runtime Architecture

### Discovery and reconciliation

Discovery never writes the recorded state directly. It writes an observation
run, then a reconciliation step produces drift findings. A human (or an
explicitly approved agent action) accepts a reconciliation.

```mermaid
sequenceDiagram
    autonumber
    participant CRON as Sentin8:Cron
    participant AI as Sentin8:AI
    participant CMDB as Serv8:CMDB
    participant P as Cloud/SaaS/endpoint source
    participant DB as cmdb schema
    participant BUS as Sentin8:Bus

    CRON->>AI: scheduled discovery run (agent "discovery")
    AI->>CMDB: M2M POST /v1/discovery/runs (start)
    CMDB->>DB: INSERT discovery_runs state=running
    AI->>P: enumerate inventory (read-only creds)
    P-->>AI: asset list
    AI->>CMDB: M2M POST /v1/discovery/runs/{id}/observations (batch)
    CMDB->>DB: INSERT observations
    CMDB->>CMDB: reconcile observed vs recorded
    alt asset observed, not recorded
        CMDB->>DB: drift_findings kind=unauthorised
        CMDB->>BUS: outbox serv8:cmdb:drift:detected
    else asset changed outside an approved change
        CMDB->>DB: drift_findings kind=changed_outside_change
        CMDB->>BUS: outbox serv8:cmdb:drift:detected
    else recorded, not observed
        CMDB->>DB: drift_findings kind=missing
        CMDB->>BUS: outbox serv8:cmdb:drift:detected
    end
    CMDB->>DB: UPDATE discovery_runs state=complete
```

### Blast radius traversal

The traversal is bounded and stored. `serv8:change` asks for it once at
assessment time and stores the result on the change record.

The result reports three independent properties:

| Property | Meaning | Effect on a risk review |
|---|---|---|
| `truncated` | The depth cap stopped the walk | The set may be larger than reported; reviewer must acknowledge |
| `is_complete` | Every path terminated at a real endpoint | An incomplete path means an unconnected or undiscovered end |
| `is_split` | A path crossed a multi-position edge (a breakout) | The blast radius fans out; one target affects several |

These are distinct facts. A truncated radius is a bounded answer; an incomplete
radius is an answer with a known hole; a split radius is an answer that
under-counts fan-out.

```mermaid
sequenceDiagram
    autonumber
    participant CHG as Serv8:Change
    participant CMDB as Serv8:CMDB
    participant DB as cmdb schema

    CHG->>CMDB: M2M POST /v1/traverse {ci_ids, direction: both, depth}
    CMDB->>DB: WITH RECURSIVE over ci_edges<br/>(pass_through collapsed, ends tracked)
    DB-->>CMDB: affected ci set + depth + path + termination state
    CMDB->>CMDB: compute blast_cache row<br/>{revision, truncated, is_complete, is_split}
    CMDB-->>CHG: {affected: [...], revision, truncated, is_complete, is_split}
    Note over CHG: stored on the change record,<br/>invalidated by cmdb:edge:changed
```

## 3. Data Model

```mermaid
erDiagram
    CIS ||--o{ CI_EDGES : "source"
    CIS ||--o{ CI_EDGES : "target"
    CIS ||--o{ CI_ATTRIBUTES : "has"
    CIS }o--o| CIS : "contains"
    DISCOVERY_RUNS ||--o{ DRIFT_FINDINGS : "produces"
    DISCOVERY_RUNS ||--o{ CIS : "observes"

    CIS {
        uuid id PK
        text class "server|application|api|database|network|service|endpoint"
        text name
        text external_ref
        text lifecycle "planned|live|retired"
        text recorded_state "JSONB snapshot hash"
        boolean pass_through
        uuid parent_id FK
        uuid catalogue_item_id
        bigint revision
        uuid env_id
    }
    CI_EDGES {
        uuid id PK
        uuid from_ci FK
        uuid to_ci FK
        text kind "depends_on|hosts|routes_to|replicates_to|authenticates_via"
        text from_end "A|B|null (single-position)"
        text to_end "A|B|null (single-position)"
        boolean pass_through
        boolean is_positional "multi-position edge (breakout)"
        text evidence_ref
        uuid env_id
    }
    CI_ATTRIBUTES {
        uuid id PK
        uuid ci_id FK
        text key
        text value
        text source "manual|discovery"
        uuid env_id
    }
    DISCOVERY_RUNS {
        uuid id PK
        text source "cloud|saas|endpoint|manual"
        text state "running|complete|failed"
        int observed_count
        int drift_count
        uuid env_id
    }
    DRIFT_FINDINGS {
        uuid id PK
        uuid run_id FK
        uuid ci_id FK
        text kind "unauthorised|changed_outside_change|missing|attribute_drift"
        text detail
        text state "open|accepted|rejected"
        text decided_by
        uuid env_id
    }
```

| Table | RLS | Notes |
|---|---|---|
| `cis` | env-scoped | `revision` increments on every recorded-state change; blast radius stamps against it |
| `ci_edges` | env-scoped | Unique on `(env_id, from_ci, to_ci, kind)`; no self-edge |
| `ci_attributes` | env-scoped | `source` distinguishes a human-entered attribute from a discovered one |
| `discovery_runs` | env-scoped | Retained for the audit window |
| `drift_findings` | env-scoped | `state` transitions: open -> accepted or rejected, decided by a named human |

## 4. API Surface

| Method | Path | Audience | Authorization | Emits |
|---|---|---|---|---|
| GET | `/v1/cis` | user, agent | `serv8:cmdb:ci:read` | - |
| POST | `/v1/cis` | config manager | `serv8:cmdb:ci:write` | `ci:created` |
| PATCH | `/v1/cis/{id}` | config manager | `serv8:cmdb:ci:write` | `ci:updated` |
| POST | `/v1/cis/{id}/retire` | config manager | `serv8:cmdb:ci:retire` | `ci:retired` |
| GET | `/v1/cis/{id}/edges` | user, agent | `serv8:cmdb:ci:read` | - |
| POST | `/v1/cis/{id}/edges` | config manager | `serv8:cmdb:edge:write` | `edge:changed` |
| DELETE | `/v1/cis/{id}/edges/{edge_id}` | config manager | `serv8:cmdb:edge:write` | `edge:changed` |
| POST | `/v1/traverse` | M2M (change risk) | `serv8:cmdb:internal:traverse` | - |
| POST | `/v1/discovery/runs` | agent (M2M) | `serv8:cmdb:discovery:write` | - |
| POST | `/v1/discovery/runs/{id}/observations` | agent (M2M) | `serv8:cmdb:discovery:write` | `drift:detected` |
| GET | `/v1/drift` | user | `serv8:cmdb:drift:read` | - |
| POST | `/v1/drift/{id}/accept` | config manager | `serv8:cmdb:drift:decide` | `ci:updated` |
| GET | `/v1/admin/ui/{page}` | Dash | `serv8:cmdb:admin:ui:read` | - |

## 5. Cross-Cutting Concerns

- **Discovery credentials.** Provider credentials are held by reference and
  never stored in `cis` or `discovery_runs`. The discovery agent receives them
  through its M2M environment, scoped read-only.
- **Reconciliation authority.** Writing the recorded state is a human action or
  an approved agent action. A discovery run cannot promote an observation to a
  recorded CI without a drift decision, which is what makes "unauthorised asset"
  a meaningful report.
- **Traversal bound.** Depth is capped (default 6) and the response carries a
  `truncated` flag. An unbounded traversal on the read path is refused.
- **Audit.** CI state changes and drift decisions write `audit_journal` rows;
  `edge:changed` is the invalidation signal for stored blast radii.

## 6. Failure Modes & Recovery

```mermaid
flowchart TD
    A["discovery run"] --> B{"source reachable?"}
    B -->|no| C["run state=failed<br/>retry next cycle; no findings"]
    B -->|yes| D["observations written"]
    D --> E{"reconcile"}
    E --> F["drift findings + drift:detected events"]
    G["traverse request"] --> H{"depth cap exceeded?"}
    H -->|yes| I["return bounded set + truncated=true"]
    H -->|no| J["full set"]
    K["edge:changed event"] --> L["change service invalidates<br/>stored blast radius"]
    L --> M["re-assessment required<br/>before approval"]
```

- **Discovery source outage.** The run fails and reports on the health page;
  recorded state is untouched, so nothing degrades into a false "asset missing"
  finding.
- **Reconciliation volume spike.** Findings are paginated and the accept action
  is per finding or per bounded batch; there is no "accept all".
- **Traversal truncation at change assessment.** A truncated blast radius is
  visible as truncated on the change record; approval requires a reviewer to
  acknowledge it.

## 7. Concurrency & Performance Model

- Capped pool of 3.
- Edge writes take a row lock on `cis.revision` for the affected endpoints so
  the revision increments monotonically and any stored blast radius is
  attributable to a specific revision.
- The traversal uses a recursive CTE with `depth` and `path` arrays and a
  visited-set guard, executed in a single read-only transaction.
- Observations are inserted in bounded batches (default 500 per call).

## 8. Invariants, Insecure-Defaults Rejected, Unsafe Rationale

1. An observed asset is never silently promoted to a recorded CI.
2. Every recorded-state change increments `cis.revision`.
3. `ci_edges` has no self-edge and no duplicate of the same typed edge.
4. A traversal is bounded and reports `truncated`, `is_complete`, and
   `is_split` as independent properties.
5. A pass-through CI collapses in path reporting but remains a real CI.
6. A positional edge carries ends on both sides or on neither; a mixed edge is
   refused.
7. Provider credentials never appear in any `cmdb` table.
8. A drift finding requires a named human decision to leave `open`.
9. A retired CI cannot be the source or target of a new edge.

No `unsafe`.

## 9. Testing Strategy

| Layer | Covers |
|---|---|
| Unit | Class validation, edge typing, pass-through collapse, traversal depth and cycle guard, reconciliation diffing |
| Integration | RLS, observation batching, drift decision transitions, revision monotonicity under concurrent edge writes |
| Drift | Table parity; edge kinds match the design; revision trigger present |
| E2E | Manual CI creation, edge creation, discovery run producing an unauthorised finding and its acceptance |

## 10. Open Questions

- Cross-vertical CI discovery (a platform service as a CI) needs an owner API on
  the platform side.
- Whether edges should carry an effective-from/effective-to for temporal
  traversal ("what did the graph look like at change time").
- Attribute-level drift semantics for values that legitimately fluctuate.
