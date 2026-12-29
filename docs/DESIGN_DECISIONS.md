# Sentinel AI design decisions

Use this log alongside the [feature tracker](FEATURES.md) and [engineering standards](../AGENTS.md). The baseline comes from the PBI-001 review of `275a260` on 2026-12-17. Proposals describe a possible target. They do not establish implementation, test results or approval.

## Maintenance

Append durable IDs in order. Record a decision when a choice affects interfaces, security, cost, data, deployment, operations or migration. Link the ID in the affected tracker history. For major decisions include a detailed entry here or link a supporting ADR. Record the approval date and source when accepted. For a reversal, append a replacement, mark the old entry superseded and link both. Preserve the original rationale. Use Rejected for declined proposals.

**Entry template**

- D-NNN · Date · Title · Proposed / Accepted / Rejected / Superseded
- Related PBIs, owner, approval reference and any replaced ID
- Problem, requirements, evidence and constraints
- Choice, mechanism, boundaries and affected contracts
- Alternatives considered and reasons for declining them
- Security, privacy, licensing, operational costs and scaling limits
- Failure behavior, migration, rollback, validation and revisit trigger

## D-001 · 2026-12-17 · Project records · Accepted

The user authorized three repository documents following PBI-001. Keep engineering rules in AGENTS.md, delivery status in FEATURES.md and decision history here. Stable IDs keep conversations and code reviews traceable. Chat alone makes historical decisions harder to find. Manual updates can drift, so verify links and tracker history during review. Revisit if an external tracker is adopted and define one authoritative status source before migrating. This approval covers documentation only.

## Constraints from the product brief

Preserve working functionality incrementally. Derive tenant identity from verified credentials. Keep customer infrastructure read-only. Never give an LLM authority over risk scores. Use licensed data, require explicit release approval and substantiate performance and compliance claims. These constraints apply during evaluation of all options below.

## Initial proposals · 2026-12-17

Each row is an independent proposal from the audit. Review the linked PBIs before adoption. Use synthetic data and isolated dependencies during migration. Keep legacy data quarantined until ownership is established.

| ID and PBIs | Problem and proposed choice | Alternative and trade-off | Migration, failure test and reason to revisit |
|---|---|---|---|
| D-002 · 002–004, 063 | Keep FastAPI and React in one repository. Separate domain modules and worker processes so expensive tasks can scale independently. | Early microservices add networking, deployments and distributed transactions. Shared releases still couple modules. | Characterize current APIs, move one boundary at a time and retain adapters. Extract services if measured contention or isolation requirements persist. |
| D-003 · 005, 009 | Consolidate duplicate SQLAlchemy mappings. Use PostgreSQL, Alembic, tenant-aware keys and transaction-local RLS under non-owner roles without bypass privileges. | A document store complicates relational integrity. Per-tenant databases add fleet management but may suit dedicated contracts. | Snapshot and restore a legacy copy first. Test pooled reuse, failed transactions, joins and writes. Revisit partitioning on measured query and retention costs. |
| D-004 · 006–011, 034 | Delegate sign-in, SSO, verification, recovery and MFA to OIDC. Resolve roles and memberships in Sentinel. Use scoped, revocable, hashed machine keys. | Self-hosted Keycloak needs upgrades and availability planning. Managed identity adds fees and residency review. Avoid custom passwords. | Test issuer and audience failures, revocation and switching. Deny unverifiable access. Choose provider per deployment before onboarding. |
| D-005 · 012–018 | Persist acceptance and processing work atomically before returning 202. Use at-least-once delivery, idempotent consumers, backpressure and dead letters. | Compare PostgreSQL job claiming with Celery dispatch. Redis dispatch requires recovery from the ledger. RabbitMQ adds a broker. Kafka adds operational cost for replay. | Keep dispatch choice open. Test database loss, broker loss, crash after commit and duplicate replay. Escalate to streaming if workload and replay tests justify it. |
| D-006 · 012, 015, 017, 064 | Normalize through versioned connectors. Store raw evidence under tenant-scoped encrypted object keys with relational references and checksums. | Database blobs simplify transactions but increase backup volume. Object storage requires orphan reconciliation and access policies. | Start with synthetic Zeek fixtures. Test missing objects, interrupted upload, retention and deletion. Fail acceptance if required evidence cannot be made durable. |
| D-007 · 019–022 | Convert fixed conditions into approved, versioned JSONB rule definitions and a bounded evaluator. Record matches and exceptions. | Arbitrary code is prohibited. Sigma import needs semantic mapping. Dynamic rules add validation and simulation cost. | Replay old and new results side by side, test resource limits and revert by activating a prior version. Evaluate Sigma when import demand exists. |
| D-008 · 021, 023–025, 055 | Evaluate Redis for scoped window counters, short-lived reputation and approved prediction caches. Include policy, tenant, model and feature versions as applicable. | Local dictionaries diverge between workers. Memcached covers simple values. Redis requires memory limits, expiration and availability monitoring. | Disable optional cache on outage, flag incomplete windows and rebuild from durable events. Test invalidation and tenant collisions. Drop prediction caching if hit rate does not justify cost. |
| D-009 · 023–025 | Wrap local and external feeds behind a typed status contract. Check egress policy, rights, freshness and budgets before lookup. | Direct provider calls are simple but conflate failures with negative results and increase latency. | Mock outages, rate limits and private identifiers. Disable external providers until cleared. Review plan costs, caching rights and reliability per provider. |
| D-010 · 026–028, 056 | Replace conflicting scales with one deterministic 0–100 risk policy, explicit evidence, missing inputs, overrides and versioned thresholds. | Clamping the current score makes the 120 critical threshold unreachable. Fixed weights remain hypotheses. | Replay boundary, correlated and absent signals before activation. Keep historical assessments unchanged. Roll back policy versions if reviewed errors rise. |
| D-011 · 028–033 | Correlate events into incidents and commit notification intent with incident changes. Dispatch via independent workers with attempt history. | Inline email currently precedes persistence. An outbox adds polling and storage. Provider timeouts can leave delivery uncertain. | Test rollback, ambiguous responses, deduplication and provider outages with fakes. Pause dispatch without stopping ingestion. Revisit batching at sustained lag. |
| D-012 · 034–040, 047 | Keep React, TypeScript and a configurable versioned API. Use cursor paging, incremental activity and authorized SQL aggregates. | Full-history polling grows with retention. Push channels require additional connection and authorization management. | Compare metrics to fixtures and invalidate state on switch. Revisit streaming UI or OpenSearch when measured freshness or search latency misses targets. |
| D-013 · 041, 046–050, 058 | Keep deterministic monitoring independent of LangGraph. Use typed conditional workflows, authorized read-only tools, budgets and evidence checks for investigations. | Fixed code is simpler for linear detection. Graph checkpoints and MCP adapters introduce sensitive state and operational cost. | Migrate behind an investigation boundary. Test denied tools, loops and unavailable AI. Disable AI independently. Add MCP only for demonstrated interoperability. |
| D-014 · 041, 048 | Put Ollama and approved enterprise endpoints behind a gateway with redaction, response validation, usage limits and fallback. | Local inference needs hardware. Hosted inference adds variable spend and contractual review of residency and retention. | Preserve deterministic explanations. Test timeout and prompt injection. Disable unapproved routing and revisit providers using quality, cost and latency evidence. |
| D-015 · 042–045, 050 | Evaluate PostgreSQL text search and pgvector with authorized filtering, rank fusion, reranking and citations. Use SQL for exact analytics. | Qdrant and OpenSearch add separate access controls, backups and synchronization. Shared database indexes compete with transactional work. | Benchmark retrieval and tenant denial on versioned fixtures. Maintain index versions for rollback. Separate stores if measured recall or latency remains inadequate. |
| D-016 · 051–057 | Keep Random Forest as a candidate flow baseline. Validate source semantics, held-out groups, calibration and signed artifacts before shadow inference. | Compare XGBoost and anomaly baselines on compatible tasks. Autoencoders need evidence of improvement. Model tracking services add maintenance. | Consolidate duplicate ML nodes. Reject invalid features, preserve deterministic detection and roll back model versions on drift. Revisit MLflow as experiment volume grows. |
| D-017 · 003–004, 065–068 | Consolidate Python manifests, evaluate uv, keep npm lockfile and use Compose and GitHub Actions for reproducible isolated builds. | Kubernetes and Terraform add maintenance before topology is known. Compose alone does not supply high availability. | Verify a clean setup, scan artifacts, test rollback and restore. Revisit orchestration after measuring availability and deployment needs. |
| D-018 · 059–064, 071 | Use server-side entitlements, quotas and tenant configuration across SaaS, dedicated and restricted deployments. | Customer forks multiply patch costs. Shared infrastructure needs noisy-neighbor controls. Dedicated profiles cost more per customer. | Test enabled, disabled and offboarded states. Maintain export and deletion procedures. Review dedicated infrastructure when contracts require isolation. |
| D-019 · 065, 069–072 | Introduce redacted OpenTelemetry traces, Prometheus metrics and Grafana dashboards incrementally. Derive reliability targets from load and recovery evidence. | Logs alone cannot reliably measure backlog or percentile latency. High-cardinality labels and long trace retention inflate costs. | Avoid raw evidence and tenant identifiers in metric labels. Verify exporter outages do not block ingestion. Tune sampling and retention using measured cost. |

## Design draft additions · PBI-002 · 2026-12-17

See the [HLD](architecture/HLD.md) and [LLD](architecture/LLD.md) for the proposed workflows and planned tests.

### D-020 · Durable staging before evidence archival · Proposed

PBIs 012–018. Commit a bounded encrypted payload, receipt and job together in PostgreSQL. Archive asynchronously and remove the staged copy only after checksum confirmation and completion of required reads. This isolates detection from archive outages but increases WAL, backup volume and sensitive-data handling. Enforce tenant retention and storage limits. If staging is prohibited, require verified object persistence before acceptance and reconcile orphan objects. Test outage, recovery and deletion before selecting a profile. Drain staged work before changing strategy.

### D-021 · Revisioned assessment and incident reconciliation · Proposed

PBIs 027–033, 056. Commit local results without waiting for providers. Append a revision when the evidence fingerprint changes, retain provenance and reconcile existing incident links. Notify only on policy-defined transitions. Overwriting scores loses history and waiting for providers delays detection. Revisions add storage and concurrency costs. Test concurrent updates, late evidence, retries and alert suppression. Disable optional enrichment and restore the prior scoring policy for new revisions if reconciliation fails.

### D-022 · Six logical investigation agents · Proposed

PBIs 041–050 and 058. [LLD section 7](architecture/LLD.md#7-multi-agent-investigation-and-analytics) expands D-013. Use a single bounded graph with scoped evidence readers, a recommendation generator and independent validation. Separate services would add network calls and distributed authorization state. A single unrestricted agent would obscure evidence provenance and tool permissions. Shared workers require atomic budget reservations and isolated checkpoints. Test parallel failures, revocation, repair limits and cost. Disable generation independently and retain typed analytics if validation fails. Revisit process separation if measured resource contention warrants it.

## PBI-002 performance baseline · 17 December 2026 · Proposed for review

[HLD](architecture/HLD.md) · [LLD](architecture/LLD.md) · [STRIDE](security/STRIDE.md) · [Benchmark design](performance/BASELINE.md)

| Decision and scope | Choice and rationale | Trade-off, fallback and review trigger |
|---|---|---|
| D-023 · 004, 013, 067 | Start with NGINX and one private stateless API, compare two under identical load. Keep TLS, admission and routing independent of application releases. | A managed balancer reduces maintenance but depends on provider and region. NGINX requires patching and remains a single failure domain. Drain back to one healthy replica if overhead outweighs gains. |
| D-024 · 014, 016, 018 | Refine D-005 with PostgreSQL leases and Python worker processes for the pilot. Atomic acceptance simplifies replay and avoids broker operations. | Polling and updates consume I/O. Celery with a broker adds dispatch recovery and credentials. Revisit when queue contention persists after indexing and batching. Keep the ledger authoritative during any broker trial and revert to polling on failure. |
| D-025 · 021, 027–032, 060 | Reserve local detection separately. Use tenant fairness, then trusted post-detection priority and bounded staging. Keep Redis rebuildable. | Strict priority can starve ordinary work. Extra scheduling and pool limits can lower utilization. Revert to fair rotation if standard work stalls. Retain safety caps and test Redis loss. |
| D-026 · 004, 065, 069 | Start with Locust for Python fixtures and per-receipt reconciliation. Measure generator arrival fidelity and server-side timing independently. | Fixed client counts can hide saturation. Compare k6 arrival scheduling if pacing is inaccurate. Invalidate generator-limited runs. Isolate test credentials and networks and account for generator cost. |

### D-027 · Offline characterization with unittest · Adopted for PBI-003

Use the [standard-library runner](PBI-003.md) for isolated synthetic checks. Existing script paths remain stable and default pytest discovery is narrowed. The Python audit hook catches common accidental network and process calls but is not a security sandbox. Pytest remains optional. Reconsider a development dependency when shared fixtures, parametrization or integration plugins justify the added maintenance. No production dependency or schema changes.

### D-028 · Isolated Compose development profile · PBI-004

Use a [dedicated FastAPI entry point](PBI-004.md) and existing engine and ORM. Importing the legacy graph would require private provider settings and trusted model artifacts and could send real messages. The development API exposes synthetic history and local rule previews only. Its smaller hash-locked dependency set and digest-pinned base images avoid changing the legacy environment. A dedicated Compose project, internal network and generated credentials keep data services away from host ports.

NGINX serves the compiled UI and routes same-origin requests to one or more API replicas, avoiding per-replica ports. Redis is a readiness dependency for local integration checks. Optional Ollama adds image and memory overhead only when enabled. The extra entry point risks drift. Retire its bootstrap table creation with PBI-005 and replace demo paths as versioned authenticated APIs pass isolated contract tests. Stop the project to revert local infrastructure without touching legacy data.

### D-029 · One local branch per feature · Accepted 23 December 2026

The user requested separate branches for new features. Follow the [Git workflow](../AGENTS.md#git-workflow) and record branch creation in the [tracker](FEATURES.md). Separate branches allow each feature to be reviewed and reverted independently. Uncommitted edits can follow a branch switch, so check the working tree and dependency baseline before starting another feature. Remote publication remains separately authorized.

### D-030 · Versioned development history · PBI-005

[PBI-005](PBI-005.md) implements the mapping and migration portion of D-003 and replaces D-028's startup table creation. Both import paths share one ORM class. A frozen Alembic revision upgrades compatible history and records its version under the same PostgreSQL transaction lock as demo seeding. Table creation alone could never repair existing drift. A separate deployment migrator would remove DDL privileges from API replicas and remains preferable before customer rollout. The demo keeps its isolated owner role and existing startup command.

Keep historical IDs and timestamps. Missing legacy detection times stay unknown. New rows require detection times. Reject incompatible history in full and recover from a separately restored backup. This avoids a lossy universal downgrade. Tenant keys and RLS depend on authenticated ownership and remain separate work. See [verification and recovery](PBI-005.md#verification-and-recovery) and the [tracker](FEATURES.md).

## Open sizing assumptions for PBI-002

The brief proposes 10 organizations at 20 events per second each, 1,000 peak events per second, 1 KB per event and 30 days of raw retention. This implies 518.4 million events and 518.4 GB raw over 30 days before indexes, replicas and backups. Validate ingestion p95 below 250 ms and local detection p95 below 5 seconds under documented loads. No capacity, cost, SLO, RPO or RTO has been verified.

## Decision history

| Date | IDs | Change |
|---|---|---|
| 2026-12-17 | D-001 | User approved maintaining the three project records. |
| 2026-12-17 | D-002 through D-019 | Recorded initial options for review. Implementation and architecture approval remain pending. |
| 2026-12-17 | D-020 and D-021 | Proposed in the PBI-002 architecture drafts. Awaiting review. |
| 2026-12-17 | D-022 | Expanded the proposed investigation workflow in LLD section 7. |
| 2026-12-17 | D-023 through D-026 | PBI-002 baseline prepared for review. No runtime rollout or performance claims. |
| 2026-12-17 | D-027 | PBI-003 uses unittest without installing pytest. |
| 2026-12-22 | D-028 | PBI-004 isolates the local demo from live integrations and the host database. |
| 2026-12-23 | D-029 | Adopted the user-requested feature branch workflow starting with PBI-004. |
| 2026-12-24 | D-030 | PBI-005 replaces development bootstrap DDL with an ordered migration and tests restore paths. |
