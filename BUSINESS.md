# Serv8:CMDB - Business Requirements & Functionality

> Audience: product owners and business analysts. For architecture read
> `README.md`; for wire-level detail read `DESIGN.md`.

## 1. Business Purpose

Serv8:CMDB gives the organisation a trustworthy picture of what it runs and how it
is connected, and it makes unauthorised change visible.

- Every service, server, application, API, database, and network device is a
  recorded configuration item.
- Dependencies between them are typed and traversable, which is what makes a
  change risk assessment possible.
- Discovery compares reality with the record and reports the difference instead of
  silently rewriting it.
- An asset nobody recorded is flagged, and an asset that changed outside an
  approved change is flagged.

## 2. Business Scope (What the Service Provides)

| Capability | What the business gets |
|---|---|
| CI register | Asset classes with lifecycle, ownership, and the service each realises |
| Dependency graph | Typed directed edges with pass-through handling |
| Blast radius input | A bounded traversal result the change process consumes |
| Discovery | Scheduled reconciliation against cloud, SaaS, and endpoint sources |
| Drift findings | Unauthorised assets, changes outside an approved change, missing assets, attribute drift |
| Reconciliation decision | A named human accepts or rejects each finding |

### What the service does NOT own (business boundary)

| Concern | Owner |
|---|---|
| The change record and its approval | Serv8:Change |
| The catalogue item a CI realises | Serv8:Catalog |
| The incident reported against a CI | Serv8:Ticket |
| The cloud and SaaS inventory sources | External providers |

## 3. Business Capabilities

| Capability | Business rule |
|---|---|
| Record a CI | Class is from the declared set; one CI realises at most one catalogue item |
| Record a dependency | Edge is typed and evidenced; no self-edge, no duplicate |
| Traverse | Bounded depth, truncation reported, pass-through nodes collapsed |
| Discover | Reads inventory only; never writes recorded state |
| Flag drift | Every delta becomes a finding with a kind |
| Decide drift | Only a named human can accept or reject |
| Retire a CI | Refused while it is the endpoint of a live edge |

## 4. Business Events (Outbound)

| Event | Fires when |
|---|---|
| `serv8:cmdb:ci:created` / `:updated` / `:retired` | A recorded CI changes |
| `serv8:cmdb:edge:changed` | A dependency is added or removed |
| `serv8:cmdb:drift:detected` | Discovery finds a delta |

### Consumed

`serv8:change:release:deployed`, `serv8:ticket:incident:resolved`,
`sentin8:sys:service:updated`.

## 5. Business Rules & Invariants

1. An observed asset never silently becomes a recorded CI.
2. Every recorded-state change increments the CI revision.
3. No self-edge and no duplicate typed edge.
4. A traversal is bounded and reports truncation.
5. A pass-through CI remains a real CI while collapsing in a path.
6. Provider credentials never appear in configuration data.
7. A drift finding requires a named human decision.
8. A retired CI cannot be the endpoint of a new edge.

## 6. Target-User Roles & Use Cases

| Role | Use case |
|---|---|
| Configuration manager | Maintain CIs and dependencies, decide drift findings |
| Change manager | Read blast radius for a proposed change |
| Security analyst | Identify the CIs affected by a compromise |
| AI agents | Discovery, dependency traversal, impact analysis |

## 7. KPIs / Success Criteria

| KPI | Target |
|---|---|
| Services with at least one recorded dependency path | 100 percent of live services |
| Discovery cycles completed per schedule | 100 percent |
| Drift findings below threshold per cycle | Declining trend |
| Unauthorised assets with a recorded decision | 100 percent |
| Blast-radius truncations acknowledged before approval | 100 percent |

## 8. Dependencies & Reliance on Other Services

| Dependency | Reliance | Degradation |
|---|---|---|
| Serv8:Catalog | Service linkage for CIs | CIs record without a catalogue link, flagged |
| External inventory APIs | Discovery source | Run fails visibly; recorded state untouched |
| Serv8:Change | Blast radius consumer and release events | Change assessment cannot proceed without a traversal |
| Sentin8:Cron | Discovery scheduling | Discovery stops; manual runs remain possible |

## 9. Acceptance Criteria

1. A CI can be recorded with a class, owner, and catalogue link.
2. A dependency can be recorded and traversed in both directions.
3. A traversal at the depth cap returns a truncated flag.
4. A discovery run finding an unrecorded asset produces an unauthorised finding.
5. Accepting a finding creates or updates the recorded CI; rejecting it changes
   nothing.
6. Changing an edge invalidates any stored blast radius.
7. A pass-through CI collapses in a reported path but remains queryable.

## 10. Open Business Questions

- Whether platform services should appear as CIs, and who owns that discovery.
- Whether edges need effective dates for historical impact analysis.
- How to treat attribute values that legitimately fluctuate.
