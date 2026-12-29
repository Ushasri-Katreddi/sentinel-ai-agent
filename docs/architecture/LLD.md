# Sentinel AI 2.0 · Low-level design

**PBI-002 · Architecture baseline for review · 17 December 2026**  
[STRIDE controls](../security/STRIDE.md) · [Performance tests](../performance/BASELINE.md)  
[High-level design](HLD.md) · [Decision log](../DESIGN_DECISIONS.md) · [Feature tracker](../FEATURES.md)

This document specifies proposed contracts for the first secure end-to-end workflow and extension points for later PBIs. Examples use synthetic identifiers. No route, schema migration, threshold or provider integration is approved by this document.

## 1. Module contracts

The [PBI-005 development schema](../PBI-005.md#schema-contract) keeps the legacy integer key and isolated synthetic history. The tenant-aware tables below remain target contracts.

Under `backend/app/`, keep HTTP adapters thin. Application services enforce permission and transaction boundaries. Domain functions receive validated values, a clock and immutable policy versions. Infrastructure adapters implement storage and provider interfaces. Create modules as their PBIs land.

| Module | Input → output | Invariant |
|---|---|---|
| auth, tenants, audit | credential + requested action → AccessContext | Contains actor, authorized tenant, permitted scopes, source if applicable and request ID. Never populated from event fields |
| api/v1, ingestion | context + envelope + idempotency key → Receipt | No success before durable commit |
| connectors, normalization | staged envelope + connector version → EventV1 or rejection | Preserve occurrence and receipt time independently |
| detection/rules | event + rule snapshot + window evidence → RuleMatch[] | No arbitrary evaluation. Preserve matched predicates and versions |
| detection/intelligence, detection/ml | eligible indicator or feature vector → typed evidence | Missing data remains explicit. No external call inside a database transaction |
| detection/risk | evidence snapshot + scoring policy → RiskAssessment | Pure, replayable, one authoritative evaluator |
| correlation, incidents | assessment + correlation policy → linked incident or no match | Idempotent links and audited state changes |
| notifications, workers | committed outbox item → DeliveryAttempt | Recheck policy before sending. No uncommitted incident can trigger delivery |
| analytics, workflows, rag, llm, mcp | authorized question + budget → answer, citations or abstention | Reauthorize each tool and evidence reference |
| billing, settings | plan + tenant configuration + usage → effective permissions and limits | Feature flags cannot override authorization or plan restrictions |

Frontend routes use a shared typed API client with environment-based origin, request IDs, cancellation and bounded retries for safe operations. Include tenant and filters in query keys. On tenant switch cancel outstanding calls, discard prior responses, clear cached evidence and refetch permissions. Show saved settings only after server confirmation.

## 2. Authentication and isolation

1. Browser sign-in uses the configured OIDC authorization code flow with PKCE. Use an established client library. Keep browser access tokens in memory. If cookie sessions are introduced, require secure cookie settings and CSRF protection.
2. Validate the issuer against configuration, signature with trusted keys and allowed algorithms, audience, expiry and validity times. Map the unique issuer and subject pair to a user. Look up active membership for the requested organization. A tenant selector alone grants nothing.
3. Resolve machine credentials by public key identifier through a narrow credential service. Verify the stored digest with a vetted library, expiry, revocation, permitted source and scopes. Show the secret once. Deny mismatched sources. Rotation and revocation are audited.
4. Authorize the action against membership, role, object access, entitlement and quota. Platform administration has no default customer evidence access. Log permission denials without the supplied token.
5. Start a database transaction. Set the verified tenant via parameterized `set_config('app.tenant_id', :tenant, true)` on the same connection before tenant operations. Apply explicit tenant filters plus forced RLS with matching USING and WITH CHECK predicates. Compare tenant_id to `NULLIF(current_setting('app.tenant_id', true), '')::uuid`. Missing context must deny access.
6. Use non-owner API and worker roles without superuser or BYPASSRLS privileges. Separate migration credentials. Roll back on exceptions and test pool reuse. Limit pre-context identity lookup and job discovery to narrow operations exposing no arbitrary tenant rows. Treat app-set context as defense in depth. Never expose arbitrary SQL to users or tools.
7. Workers claim opaque job references through a restricted dispatcher. Resolve tenant and job ownership from the ledger, never the queue message alone. Recheck actor privileges for user-initiated work, including exports and resumed investigations. System jobs run with purpose-limited service permissions.

| Role | Default scope |
|---|---|
| Platform administrator | Provision tenants and operate platform. Separate audited grant for support access |
| Tenant administrator | Membership, policy, credentials and integrations within the tenant |
| Security manager | Approve rules, manage incidents and review evidence |
| SOC analyst | Search assigned scope, investigate, annotate, triage and propose rule drafts |
| Auditor | Read permitted history and audit records without operational writes |
| Viewer | Read approved summaries only |
| Collector | Submit events and read own receipts only |

## 3. Relational model

Use UUID identifiers, UTC timestamptz, explicit foreign keys and Alembic migrations. Every tenant-owned table below carries a non-null tenant_id and a unique (tenant_id, id) pair unless a composite primary key already provides it. All links between tenant-owned records include tenant_id. Global catalogs have separate ownership and restricted writes.

```mermaid
erDiagram
  USERS ||--o{ MEMBERSHIPS : holds
  TENANTS ||--o{ MEMBERSHIPS : authorizes
  TENANTS ||--o{ SOURCES : registers
  SOURCES ||--o{ RECEIPTS : submits
  RECEIPTS ||--o{ JOBS : schedules
  RECEIPTS ||--o| EVENTS : normalizes
  EVENTS ||--o{ MATCHES : triggers
  RULE_VERSIONS ||--o{ MATCHES : explains
  EVENTS ||--o{ ASSESSMENTS : scores
  EVENTS ||--o{ INCIDENT_EVENTS : links
  INCIDENTS ||--|{ INCIDENT_EVENTS : groups
  INCIDENTS ||--o{ TRANSITIONS : records
  INCIDENTS ||--o{ OUTBOX : emits
  OUTBOX ||--o{ ATTEMPTS : tracks
  INCIDENTS ||--o{ INVESTIGATIONS : grounds
  DOCUMENTS ||--|{ DOCUMENT_VERSIONS : versions
  DOCUMENT_VERSIONS ||--o{ CHUNKS : contains
```

| Tables | Essential fields and constraints |
|---|---|
| tenants, users, memberships, invitations | Tenant status, retention policy, unique user (issuer, subject), unique tenant/user pair, expiring single-use invite digest |
| roles, permissions, role_permissions, membership_roles | Controlled permission catalog. Tenant role assignment references the same tenant membership |
| sources, api_keys, integrations | Connector type and version, key identifier and digest, scope, rotation timestamps, approved destination and vault reference |
| receipts, staged_payloads, jobs | Source, idempotency key, canonical payload digest, received_at, encrypted payload, state, attempts, available_at, lease_until, lease_token. Unique tenant/source/key |
| events, evidence_objects | Unique receipt reference, immutable EventV1 fields, object key, checksum, encryption reference, retention deadline and storage state |
| assets, asset_addresses | Stable asset identity, owner, environment, criticality, sensitivity, zone, tags and observed address validity intervals |
| rules, rule_versions, matches | Immutable validated JSONB, approval actor, activation window and policy snapshot. Unique rule/version and tenant/event/version/match key |
| intelligence_results, model_versions, predictions | Status, expiration, provider, evidence reference, model artifact digest, feature schema, eligibility and prediction fields |
| assessments, assessment_evidence | Unique event/revision and event/input fingerprint per tenant. Policy version, component values, missing reasons, override and score CHECK between 0 and 100 |
| incidents, incident_events, transitions, notes | Group key, current state, assignee, optimistic version, first/last seen, unique incident/event pair and append-only transition actor, reason and time |
| outbox, attempts | Unique tenant/incident/transition/channel/destination key, schedule, attempt number, result, provider reference and sanitized error code |
| documents, document_versions, grants, chunks, embeddings | Object reference, scan status, ACL, version, section offsets, content hash and embedding model version |
| investigations, checkpoints, citations | Requester, evidence snapshot, budget counters, graph version, expiry and cited version/offset |
| audit_logs, usage_records, entitlements | Actor, action, outcome and request ID. Unique usage operation identifier for retry safety. Plan, feature, limit and effective interval |

Index events by (tenant_id, occurred_at DESC, id DESC) and source/time. Index incidents by tenant/status/last_seen, ready jobs by state/available_at and active leases by expiry. Verify query plans at representative volume. Keep event identity independent of time partitions if partitioning is added.

## 4. API contracts

Use `/api/v1` for application routes. Below, R means a bounded read budget per principal and tenant, W a stricter mutation budget, I a per-source and tenant event/byte quota, and A a concurrent-job and token budget. Numeric limits require load tests. Apply request size and rate controls at the edge and service. Audit mutations, denials, sensitive reads, exports and tool use.

| Method and path | Required permission / budget | Request → response |
|---|---|---|
| GET /tenants | authenticated identity / R | authorized memberships only |
| POST /invitations | members.manage / W | recipient and role → invitation reference |
| POST /log-sources, POST /api-keys | sources.manage or keys.manage respectively / W | validated connector or source scope → source or one-time secret |
| POST /events, POST /events/batch | events.write / I | source-bound envelopes → individual receipts |
| GET /receipts/{id} | receipts.read / R | same source or authorized tenant operator → state and safe reason |
| GET /events, GET /events/{id} | events.read / R | bounded filters or ID → redacted page or event |
| POST /rules, POST /rules/{id}/simulate | rules.draft / W | restricted definition or bounded sample → draft or impact summary |
| POST /rules/{id}/activate | rules.approve / W | approved immutable version → activation record |
| GET /incidents, GET /incidents/{id} | incidents.read / R | filters or ID → summaries or authorized timeline |
| PATCH /incidents/{id} | incidents.manage / W | expected version, action and reason → new state and version |
| GET /analytics/overview | analytics.read / R | UTC interval and authorized dimensions → totals and freshness |
| POST /knowledge/documents | knowledge.write / W | bounded upload → quarantined document reference |
| POST /incidents/{id}/investigate, POST /copilot/query | investigations.run plus evidence permissions / A | incident or question → authorized session reference |
| GET /audit-logs, GET /usage | audit.read or usage.read respectively / R | interval and cursor → permitted page |

Use opaque cursors bound to tenant, filter set and stable sort. Reject mismatches. Require idempotency keys for retriable creates, a per-item key for batch and expected versions for conditional updates. Never replay a stored plaintext key. Return 401 for invalid credentials, 403 for denied action, 404 for invisible objects, 409 for stale version or key conflict, 413 for excessive size, 422 for validation, 429 with Retry-After for quota and 503 for unavailable acceptance. Error bodies carry a safe code and request ID only. Keep `/health/live` process-only and `/health/ready` dependency-aware without exposing secrets.

### Synthetic single event

```http
POST /api/v1/events HTTP/1.1
Content-Type: application/json
Idempotency-Key: login-042
```

```json
{
  "schema_version": 1,
  "external_event_id": "login-042",
  "occurred_at": "2026-12-17T09:30:00Z",
  "category": "authentication",
  "type": "login",
  "source_ip": "192.0.2.10",
  "principal": "synthetic-user",
  "outcome": "failure",
  "asset_ref": "demo-host"
}
```

A valid source credential is required and omitted here. On first commit return HTTP 202 with the following shape.

```json
{
  "receipt_id": "d121d74d-0236-4b04-b7d7-987ba9027a66",
  "state": "accepted",
  "received_at": "2026-12-17T09:30:01Z"
}
```

EventV1 adds server-issued event_id, tenant_id, source_id, receipt_id, received_at, connector_version, correlation_id and evidence_ref. Optional typed fields include destination IP, ports, protocol, device, location and allowlisted attributes. Validate address families, finite numbers, ports, timezone offsets, timestamp skew and nested limits. Reject client ownership fields. Redact secrets before staging and distinguish unavailable measurements from zero.

## 5. Acceptance and recovery protocol

```mermaid
sequenceDiagram
  participant C as Collector
  participant A as API
  participant P as PostgreSQL
  participant W as Worker
  participant O as Evidence store
  C->>A: Credential, key and event
  A->>A: Authorize, validate and canonicalize
  A->>P: Begin scoped transaction and reserve unique key
  alt Identical prior request
    P-->>A: Original receipt
    A-->>C: 200 with existing receipt
  else Same key and different payload
    A-->>C: 409 conflict
  else New request
    A->>P: Store encrypted payload, usage and job
    P-->>A: Commit confirmed
    A-->>C: 202 accepted
    W->>P: Claim bounded lease and load staged evidence
    W->>P: Commit normalized event and follow-up jobs
    W->>O: Archive evidence with deterministic object key
    W->>P: Verify checksum and commit archive reference
  end
```

- Canonicalize validated input using a versioned representation before adding server timestamps. Compute a tenant-scoped digest. Enforce uniqueness in the database, including concurrent requests. Record a tenant/source/external ID uniqueness constraint when the connector guarantees stable IDs. Retain deduplication markers through the agreed retry horizon.
- Reject invalid batch framing before writes. For a valid bounded batch return HTTP 200 with an ordered result per item, including 202 only for committed new items. A lost response is retried with the original keys. Never double-charge a duplicate.
- First proposal for processing uses PostgreSQL job claims with short row locks and SKIP LOCKED, subject to load testing. Dispatch references may later use a broker. Claim, commit, perform bounded work, then compare the lease token before committing effects and succeeding the job atomically. Reclaim expired leases. Protect side effects with stable operation IDs.
- Track normalization, archive, detection and enrichment separately. Detection can use durable staged evidence while archive retries. Remove the staged copy only after verified archive commit and required consumers finish. Reconcile orphan objects. Where policy prohibits staging, require durable object verification before acceptance or reject the source configuration.
- Retry transient failures with capped exponential backoff and jitter. Move permanent failures or exhausted attempts to a restricted dead-letter queue with reason and replay history. Replay requires permission and the original receipt identity. Enforce staged-byte high-water marks, per-tenant fairness and shutdown draining.

### 5.1 Ingress and connection budgets

NGINX terminates TLS, rejects oversized bodies and applies coarse connection and request limits before forwarding to private stateless Uvicorn processes. Trust forwarded headers only from the configured proxy. Run round robin first. Use [NGINX passive failure handling](https://nginx.org/en/docs/http/ngx_http_upstream_module.html) for multiple upstreams. Deployment automation checks readiness before enrollment and withdraws draining replicas before shutdown. Never replay a POST automatically at the proxy. The collector retries uncertain results with the same key and bounded jitter. A single upstream has no failover.

Create one SQLAlchemy engine per process after startup. Require the sum of process count × (pool_size + max_overflow) across all roles and overlapping release versions to fit the application allowance. Bound pool checkout and statement time by remaining request deadline. Release connections before network, model or archive I/O. See [SQLAlchemy pool sizing](https://docs.sqlalchemy.org/en/20/core/pooling.html).

Illustrative test budget with 100 total connections, reserving 20 for operations and other clients, leaving 80. Set overflow to zero. Allocate 24 to ingress (one pool of 24 or two of 12), 16 to detection (two of eight or four of four), 16 to all other workers combined and 24 to rollout overlap. Limit simultaneous replacements to that margin. Validate actual server limits before starting. A timeout before commit returns a retryable 503. If commit outcome is unknown, reconcile by idempotency key.

### 5.2 Worker scheduling and backpressure

Use PostgreSQL jobs and independent Python worker processes for the pilot. A restricted dispatcher leases only opaque references from indexed ready rows using [SKIP LOCKED](https://www.postgresql.org/docs/current/sql-select.html). Scope payload reads to the verified tenant. Commit leases before execution. Use database time for expiry, increment a fencing token on reclaim and make successful completion conditional on current ownership. Test crash before claim commit, after effect commit and before acknowledgment.

1. Select tenants in fair rotation with bounded in-flight work per tenant. Within a tenant choose oldest due first-pass work. Reserve first-pass workers so enrichment and investigations cannot exhaust them.
2. After a trusted rule match, dispatch incident work using a starting ratio of three critical slots to one standard slot when both queues are busy. Lend idle slots and promote waiting standard work by age. Ignore client priority claims. Monitor oldest age per class and tenant skew during tests.
3. Redis holds scoped expiring rule snapshots, counters and eligible lookup caches. Include policy and schema versions. Rebuild counters from distinct durable events after loss. Mark incomplete windows and schedule recomputation. Never treat a missing counter as proof of no activity. Do not bypass quotas on Redis loss.
4. Enforce tenant limits on events, bytes and concurrent requests. Return 429 with retry guidance on exhaustion. At 80% of the configured safe staging budget pause nonessential work and reduce admission. At 95% reject new work with 503 before committing. Resume normal intake below 60%. These are test settings. Reserve bytes atomically across replicas, protect database disk and WAL separately, and allow authorized existing receipt lookup during overload.
5. On shutdown stop claims, drain bounded work and let expired leases recover. Monitor available bytes, expired leases, pool waits, age by stage and completed EPS. Compare scaled profiles in the [qualification plan](../performance/BASELINE.md).

## 6. Detection and incident consistency

**Rules.** Validate a JSONB expression tree against a field/type registry. Bound depth, predicates, regex cost, group cardinality and window duration. Approve immutable versions before activation. Record tenant exceptions, allowlists and suppression reasons. For example, a synthetic rule matches five failed logins for the same tenant, source IP, principal and asset within ten minutes. Count distinct event IDs by occurrence time. Use a configured lateness allowance. Recompute affected windows for permitted late arrivals, retain older evidence for explicit replay and flag incomplete windows after cache loss.

**Evidence.** Intelligence results carry indicator type, provider, lookup time, expiry, reliability, score, reference and status. Distinguish malicious, suspicious, no known reputation, unknown, unavailable, rate limited and stale. Enforce public-address and tenant release checks before egress. Cache by tenant, provider, policy version, indicator type and normalized digest with provider-approved TTL. Do not infer safety from a timeout.

**ML.** Train offline on licensed data with disjoint groups or time splits. Fit transformations on training data only. Validate feature names, units, direction, observation window and model signature online. An authentication event without flow features yields INELIGIBLE. Reject incompatible Zeek approximations. Keep shadow predictions out of scoring. Only cache validated inputs keyed by tenant, model digest, feature schema and vector digest.

**Risk.** Start by replaying a rule-only baseline against candidate fusion policies. For an experimental policy, collapse correlated signals by evidence group, retain the strongest eligible signal per group and normalize the weighted sum over eligible positive weights. Record omitted reasons, effective weights, original scores and evidence IDs. If no detection signal is eligible, mark the event unassessed with no numeric score. Asset importance alone cannot establish a detection. Apply approved override floors, clamp to 0–100, round once and map through one versioned threshold table. A critical override requires recorded rule evidence. No production weights are assumed.

For example, independent synthetic signals of 80 and 60 with equal weights yield 70. Missing intelligence leaves 80 with reduced evidence coverage. Replaying the same input fingerprint returns its existing revision. Late intelligence creates a new revision and preserves prior assessments. Reject stale writes through optimistic version checks.

**Correlation.** Lock a tenant-scoped grouping record keyed by policy, category, relevant identity, asset and indicators. Find an eligible incident within the policy window, or create one. In one transaction insert the unique event link, update the timeline and revision, record the transition and enqueue any eligible delivery intent. Repeated assessment of the same event updates evidence without inflating the event count. Closed cases require explicit authorized reopening or a new linked incident.

```mermaid
stateDiagram-v2
  [*] --> NEW
  NEW --> TRIAGED
  TRIAGED --> INVESTIGATING
  INVESTIGATING --> CONTAINED
  CONTAINED --> RESOLVED
  INVESTIGATING --> RESOLVED: Documented disposition
  TRIAGED --> RESOLVED: Confirmed false positive
  RESOLVED --> CLOSED
  RESOLVED --> INVESTIGATING: Reopen
  CLOSED --> INVESTIGATING: Authorized reopen
```

Containment records an analyst-reported action. Sentinel makes no infrastructure changes. All transitions require permission, expected version, actor, timestamp and reason. A competing update returns 409. Track assignment and escalation separately from lifecycle state.

**Delivery.** Apply thresholds, tenant timezone, quiet hours, frequency and escalation. Only a committed intent can be claimed. Recheck active recipients and destination policies, use provider idempotency keys where supported and persist attempts. After an uncertain timeout reconcile by provider reference before retrying. If reconciliation is impossible, mark uncertain for review. Provider acceptance and confirmed delivery are separate outcomes.

## 7. Multi-agent investigation and analytics

**Proposed for PBI-041 through PBI-050 and PBI-058 · [D-013 and D-022](../DESIGN_DECISIONS.md)**  
An analyst starts a session through the incident investigation or Copilot endpoint in section 4. A worker runs six logical LangGraph nodes in one workflow. They share a session ID and narrow evidence references. Only recommendation generation requires a language model. Ingestion, authoritative scoring and incident delivery never wait for the graph.

### 7.1 Conditional execution

```mermaid
flowchart TD
  Q[Authorized session] --> S[Supervisor Agent]
  S -->|Exact metrics only| SQL[Typed analytics API]
  SQL --> X[Validate totals and access]
  X -->|Verified| A[Analyst review]
  X -->|Unavailable| F[Verified facts or abstention]
  S -->|Selected branches| P[Dispatch approved plan]
  P -->|Incident or event search| I[Investigation Agent]
  P -->|Policy or playbook| K[Knowledge Retrieval Agent]
  P -->|Mixed metrics| M[Typed analytics API]
  I -->|Eligible indicators| T[Threat Intelligence Agent]
  I -->|No lookup required| J[Join scheduled results]
  T --> J
  K --> J
  M --> J
  J -->|Sufficient evidence| R[Recommendation Agent]
  J -->|Missing required evidence| F
  R --> V[Validation Agent]
  V -->|Verified| A
  V -->|One repair available| R
  V -->|Unsupported or exhausted| F
  F --> A
```

The supervisor selects a finite plan. An ambiguous incident or time range returns a clarification request before data access. Policy-only questions skip incident and reputation tools. Independent evidence branches run concurrently. Intelligence waits for authorized indicators from the investigation. The join waits only for scheduled branches, including their terminal errors. A denied session stops immediately without returning evidence.

### 7.2 Agent contracts and tool permissions

| Logical node | Reads | Allowed operations | Returns |
|---|---|---|---|
| Supervisor Agent | Request, available scopes and remaining budget | Choose an allowlisted route and reserve branch limits | Intent, required evidence, optional branches and deadline |
| Investigation Agent | Authorized incident ID or bounded filters | Read timeline, events, affected assets and assessment revisions | Timestamped facts, source IDs and eligible indicator references |
| Threat Intelligence Agent | Indicator references and release policy | Read stored reputation. Request a fresh lookup only through the approved adapter | Provider, status, freshness and evidence IDs. An outage remains unknown |
| Knowledge Retrieval Agent | Question, authorized collection and filters | Hybrid search, rerank and retrieve permitted sections | Document IDs, immutable versions, offsets and relevance |
| Recommendation Agent | Redacted evidence bundle and validation feedback | Generate structured output through the LLM gateway. No direct tool access | Observations, hypotheses, suggested steps, uncertainty and citation IDs |
| Validation Agent | Draft, evidence map and current permissions | Resolve references, verify numeric facts, enforce policy and schema | Verified answer, bounded repair feedback or abstention |

The host intersects the node allowlist with the caller's current permissions, tenant entitlements and source policy on every call. Optional MCP endpoints wrap these same typed operations. No model-supplied tenant, arbitrary URL, database statement or infrastructure command is accepted.

### 7.3 Shared state and checkpoint ownership

Proposed types for the workflow contract follow. Keys ending in `_ref` point to authorized, encrypted records. Credentials and raw logs stay outside graph state.

```python
from typing import Literal, TypedDict

class BranchResult(TypedDict):
    status: Literal["ok", "empty", "unavailable", "denied", "timeout"]
    evidence_ids: list[str]
    reason_code: str | None

class InvestigationState(TypedDict):
    session_id: str
    tenant_id: str
    actor_id: str
    request_ref: str
    graph_version: str
    intent: Literal["metrics", "policy", "incident", "mixed", "clarify"]
    required: list[str]
    scheduled: list[str]
    results: dict[str, BranchResult]
    budget_ref: str
    deadline_utc: str
    draft_ref: str | None
    repair_count: int
    outcome: Literal["running", "clarify", "verified", "partial", "abstained", "denied"]
```

The host sets immutable identity fields. Workers emit branch-specific updates. Merge by branch ID and attempt number, reject conflicting duplicate writes and sort evidence IDs before generation. Store each evidence ID with its tenant, resource version, locator, access policy and retrieval time. Never let a generated draft add entries to that map.

Checkpoint after planning, evidence collection and validation. Bind checkpoints to tenant, actor, session and graph version. On resume reauthorize the actor and evidence, restore the existing budget and discard invalidated drafts. Expire session memory under tenant retention rules. Never share conversation memory across tenants.

### 7.4 Failure, validation and human review

Proposed starting limits for synthetic tests are 30 seconds per run, 12 tool calls, two generation attempts including repair and 8,000 total input and output tokens. Enforce a configured spend cap before hosted inference. Reserve counters atomically before parallel calls and reconcile actual usage afterward. A transient read may retry once with jitter within all original limits. Expiry cancels outstanding work and prevents late results from changing the answer.

Every factual claim needs an authorized evidence ID. Resolve citations against the saved snapshot and current access. Copy exact counts and scores from typed records. A valid citation alone cannot establish that free text is true. Omit unsupported claims, label hypotheses and request at most one repair using the same evidence. Authorization failures never trigger model repair. If inference is unavailable, return a deterministic list of permitted facts and gaps.

The analyst reviews recommendations and can record a disposition through the separately authorized incident API. Review cannot execute a recommendation. No graph edge modifies customer systems or the authoritative score.

### 7.5 Worked example and evaluation

For “Investigate the failed logins on demo-host and suggest our policy response,” the supervisor schedules timeline and playbook reads in parallel. The timeline returns six linked failures and an indicator. The provider times out. The join includes the failure count, the unavailable reputation status and the permitted playbook section. The analyst sees six failures with timeline references and the cited policy step. The answer leaves intent and reputation unresolved. If playbook access is revoked, omit its contents and any recommendation derived from it.

Trace session and node durations, tool outcomes, budget use, retries, abstention reasons and cited versions in restricted audit records. Keep identifiers out of metric labels. Test branch routing, evidence completeness, unsupported claims, citation precision and cost against versioned synthetic cases.

### 7.6 Supporting retrieval and analytics services
- Quarantine uploads, verify size and content type, scan, redact, parse and version before indexing. Apply access constraints to both lexical and vector candidate queries. Fuse ranks, deduplicate, rerank bounded candidates and recheck access before presenting snippets. Remove revoked versions from results immediately.
- Validate output schema, citations against retrieved IDs, claim support and policy. Treat retrieved text as data. Never expose arbitrary tools. Optional MCP adapters call the same authorized services. Log redacted outcomes, model and prompt versions, latency and usage. Evaluate faithfulness, citation quality, retrieval metrics, abstention and isolation before enabling.
- Count accepted events by unique receipt commit time, processed events by first successful local assessment completion and incidents by creation time. Report terminal failures separately. Use half-open UTC ranges, explicit tenant timezone boundaries for calendar questions and a freshness watermark. Compute acknowledgement and resolution durations from audited transitions. Exclude pending cases from duration averages and display their count.

## 8. Acceptance tests for the proposed design

| Scenario | Required observation | PBIs |
|---|---|---|
| Alternate two tenants on one pooled connection, then omit context | No foreign rows or writes, including joins, exports and resumed jobs | 005–011, 064 |
| Submit the sample concurrently, lose the response and resend | One receipt, one accepted usage unit and one normalized event. Changed payload with same key conflicts | 012–018 |
| Kill a worker after archive upload and before metadata commit | Lease recovery reconciles the checksum and object without losing staged evidence | 014, 017–018 |
| Submit five unique synthetic failures, one duplicate and an out-of-order sixth | One grouped incident under the example policy, six unique links if the rule links its full window, no duplicate alert | 019–022, 028–033 |
| Remove Redis, intelligence, model and AI independently | Receipt survives and incomplete evidence is explicit. No inferred benign verdict or unsafe fallback | 023–027, 041, 055 |
| Fail delivery after incident commit and race two analysts | Incident remains visible, attempt is traceable and only one conflicting transition succeeds | 029–033 |
| Switch tenant during an outstanding dashboard request | Old response is discarded and aggregates match permitted fixtures | 034–040 |
| Revoke a document and inject instructions into a playbook | No revoked citation or unauthorized tool call, including cached or resumed sessions | 042–050, 058 |
| Ask for an exact count, then a mixed incident and policy report | First request invokes no LLM. Second joins only scheduled branches and preserves exact totals | 046–049 |
| Race parallel calls against the last budget slot and resume after a checkpoint | Only one reservation succeeds. Resume preserves spend and retry limits. No duplicate evidence | 041, 046, 050 |
| Return fabricated citations twice with a provider offline | One repair at most, then authorized facts or abstention. No score change or remediation | 046, 048–050 |
| Replay missing features and correlated evidence | Ineligible ML is excluded, scores remain bounded and revisions reproduce exactly | 027, 051–057 |
| Disable an entitlement, offboard and restore a backup | Access remains denied and deletion obligations are reapplied before reopening | 059–068 |
| Run sustained, burst and recovery exercises for each pilot profile | Publish latency, loss, cost, recovery and residual risk evidence before release | 069–072 |

These are planned tests. Resolve policy values, staging permissions, operational budgets and acceptance thresholds in the relevant PBI before implementation.
