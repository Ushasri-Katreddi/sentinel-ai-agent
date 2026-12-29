# Sentinel AI 2.0 feature tracker

This file is the source of truth for delivery. See [engineering standards](../AGENTS.md) and [design decisions](DESIGN_DECISIONS.md). Initial baseline on 2026-12-17 at `275a260`.

**Current checkpoint** — PBIs 001–005 closed for local development. [PBI-005](PBI-005.md#closure-review) merged into main at `c9ba66f`. Hosted CI remains unverified. PBI-006 is planned.

**Baseline** — Existing FastAPI routes, React pages, PostgreSQL analyses, Zeek adapter, fixed LangGraph graph, rule scoring, Random Forest, local IOC lookup, AbuseIPDB, Ollama and email are migration inputs. Their presence does not satisfy the 2.0 checks. Keep legacy routes away from customer traffic pending access controls and reliable persistence.

## Performance baseline and follow-up checks

**Proposed for review.** Set the workload and pass criteria before choosing replica counts. These steps refine the existing PBIs and preserve their dependencies. Check a box only when the linked evidence is available.

- [x] **002 · Document the baseline.** [Scaling design](architecture/HLD.md), [worker contracts](architecture/LLD.md), [D-023 through D-026](DESIGN_DECISIONS.md) and [test assumptions](performance/BASELINE.md) prepared.
- [ ] **004, 017, 069 · Validate assumptions.** Confirm pilot scope, staging policy, hardware, event mix, batch sizes, test duration and thresholds before deployment qualification.
- [ ] **003–004 · Prepare isolated tests.** Add synthetic fixtures, Docker Compose, early latency and queue metrics, and a Locust or k6 harness. Disable real email and external provider calls.
- [ ] **005–011 · Establish safe concurrency.** Budget PostgreSQL connections across API replicas and workers, reserving maintenance capacity. Verify authenticated source access, tenant isolation and per-tenant limits under load.
- [ ] **012–018 · Test durable ingestion.** Benchmark one API instance first. Acknowledge only committed events. Vary worker count, cap backlog, test overload responses, restart workers and reconcile receipts after replay.
- [ ] **004, 013–014, 065, 067, 069 · Compare deployment options.** Repeat identical workloads with NGINX and multiple healthy FastAPI replicas. Remove a replica during traffic. Compare latency, throughput, database pressure and cost against the single-instance baseline. Keep a single-instance profile for smaller customers.
- [ ] **019–033 · Measure detection priority.** Run local rules and aggregation before optional enrichment. Test Redis failure, reserve capacity for server-classified critical work, and verify ordinary events and other tenants still progress. Confirm incident commit and alert dispatch can proceed while ML, intelligence or AI is offline.
- [ ] **065–070 · Qualify the release.** Repeat tests under sustained load, bursts and recoverable failures. Publish p50/p95/p99, errors, oldest job age, drain time, resource use and operating cost. Reconcile accepted IDs and incident links. Require zero acknowledged losses, duplicate incident effects and unauthorized tenant access in the defined cases.

### Proposed performance tests

Run **200 events/s sustained**, **1,000 events/s peak**, **1,000 events released together** and **1,000 concurrent HTTP requests** as separate scenarios. Report actual concurrency, request count, accepted events, retries and rejections for each. Repeat early tests as components become available instead of waiting for PBI-069.

| Metric | Proposed p95 target | Measurement |
|---|---|---|
| Ingestion | Under 250 ms | Edge arrival to durable receipt response |
| Local detection | Under 5 s | Receipt commit to first local assessment commit, including queue delay |
| Critical local detection | Under 2 s | Triggering receipt commit to first correct critical assessment. Missed expected detections fail qualification |

No benchmark results yet. Report notification delivery separately from detection latency.

## How to track progress

- Start each new feature on its own local branch following [the Git workflow](../AGENTS.md#git-workflow). Record its name in history when created. See D-029.

- Use stable IDs. Update the row and append a dated history entry below for each status change. Record owner when assigned, decision IDs, change links, commands, outcomes and blockers. Use linked test reports for detailed evidence.
- Planned → Approved → Active → Review → Done. Use Blocked with a reason and recovery step. Done requires acceptance evidence and review. Only explicit approval opens implementation. Dependencies below are minimum prerequisites, not permission to start.
- Split large items into suffix IDs such as PBI-015a before implementation. Track every connector or channel separately. Keep the parent open until its agreed scope is verified. Add new independent items after 072 without renumbering.
- Every applicable item requires tenant denial tests, failure handling, documentation and rollback evidence. APIs require permissions, validation, safe errors, quotas, audit, idempotency and paging where applicable. UI requires accessible loading, empty, error and responsive states. Apply isolation, monitoring and CI from the first relevant change. Later qualification verifies them end to end.

## Epic 0 · Baseline

| PBI | Deliverable | Needs | Status | Completion check |
|---|---|---|---|---|
| PBI-001 | [Repository audit](PBI-001.md) | — | Done | Recorded findings, gaps and verification limits for commit 275a260. |
| PBI-002 | [Product requirements and architecture](PBI-002.md) | 001 | Done | Documented scope, HLD, LLD, STRIDE, migration, capacity and test criteria. Deployment assumptions remain subject to qualification. |
| PBI-003 | [Repository standards](PBI-003.md) | 002 | Done | Nine offline checks and dataset manifest reviewed. Legacy scripts kept separate. |
| PBI-004 | [Reproducible development](PBI-004.md) | 003 | Done | [Local verification](PBI-004.md#closure-review) covers one and two replicas, nine offline tests and the dashboard build. Clean checkout CI and optional Ollama runtime remain unverified. |

## Epic 1 · Identity and tenant isolation

| PBI | Deliverable | Needs | Status | Completion check |
|---|---|---|---|---|
| PBI-005 | [Database foundation](PBI-005.md) | 004 | Done | Unified mapping, Alembic baseline, constraints and indexes. [11 offline checks and five PostgreSQL recovery cases](PBI-005.md#evidence-on-24-december-2026) passed. |
| PBI-006 | OIDC authentication | 005 | Planned | Verify issuer, audience, expiry and signatures. Exercise SSO, MFA, email verification and recovery through the provider. |
| PBI-007 | Organizations and membership | 006 | Planned | Register, invite, accept, switch and revoke membership. Deny unauthorized switching and persist organization settings. |
| PBI-008 | RBAC | 007 | Planned | Test platform and tenant admins, managers, analysts, auditors, viewers and machine identities against a deny-by-default permission matrix. |
| PBI-009 | Tenant isolation | 008 | Planned | Prove RLS for reads, writes, joins, pooled transactions and worker roles. Test tenant-aware foreign keys and privileged exceptions. |
| PBI-010 | Machine API keys | 009 | Planned | Issue once, store digests, scope to source and tenant, rotate, expire and revoke. Reject client assertions of ownership. |
| PBI-011 | Audit trail | 009 | Planned | Record actor, tenant, action, target, outcome and request ID for privileged changes and denials. Test restricted access and redaction. |

## Epic 2 · Ingestion and processing

| PBI | Deliverable | Needs | Status | Completion check |
|---|---|---|---|---|
| PBI-012 | Canonical event v1 | 010,011 | Planned | Validate IPs, ports, timestamps, identity, asset, source, category, attributes, evidence reference and correlation ID. Preserve provenance through normalization. |
| PBI-013 | Single and batch ingestion | 014,016,018 | Planned | Test versioned HTTPS endpoints, per-item outcomes, size limits, quotas and durable 202 receipts. Return safe errors under overload. |
| PBI-014 | Durable work dispatch | 012 | Planned | Commit acceptance and job atomically. Recover stranded jobs after worker or broker failure with bounded backlog and graceful shutdown. |
| PBI-015 | Connector framework | 012 | Planned | Test plug-in contracts and Zeek mapping. Stage CSV/JSON uploads, secure syslog, Windows/Linux, application, firewall, cloud and SIEM collectors with fixtures per source. |
| PBI-016 | Idempotency | 012 | Planned | Replay concurrent and out-of-order submissions. Scope identity by tenant and source, reject conflicting reuse and avoid duplicate effects. |
| PBI-017 | Raw evidence | 012 | Planned | Store encrypted, tenant-isolated objects with checksums, retention and access audit. Test outages, orphan cleanup and deletion. |
| PBI-018 | Retries and dead letters | 014,016 | Planned | Bound retries with jitter. Quarantine malformed payloads, monitor lag and test authorized replay without duplicate writes. |

## Epic 3 · Detection and intelligence

| PBI | Deliverable | Needs | Status | Completion check |
|---|---|---|---|---|
| PBI-019 | Rule catalog | 012 | Planned | Validate global and tenant JSONB rules with immutable versions, priority, severity, contribution, enablement and rollback. |
| PBI-020 | Restricted evaluator | 019 | Planned | Exercise typed comparisons, membership, logic and bounded regex. Record matches and enforce tenant exceptions and allowlists. |
| PBI-021 | Windowed detection | 020,016 | Planned | Test late events, expiring tenant counters and repeated failures across workers without double counting. |
| PBI-022 | Rule governance | 021 | Planned | Simulate historical impact, review changes, approve activation and audit rollback and suppression. |
| PBI-023 | Intelligence contract | 012 | Planned | Support IPs, domains, URLs and hashes with provenance, confidence, status, lookup time, expiry and evidence. Enforce egress policy. |
| PBI-024 | Local and AbuseIPDB adapters | 023 | Planned | Test local feeds, tenant lists, reputation thresholds and private-IP exclusion. Distinguish no known reputation from unavailable. |
| PBI-025 | Provider resilience | 024 | Planned | Test scoped TTLs, invalidation, request coalescing, rate budgets, timeout, backoff, breaker, fallback and usage metrics. |
| PBI-026 | Asset inventory | 012 | Planned | Track owner, addresses, environment, type, criticality, sensitivity, zone, tags and last seen with tenant isolation. |
| PBI-027 | Risk fusion | 020,023,026 | Planned | Replay versioned components and thresholds. Test missing and correlated signals, freshness, overrides, all severities and 0–100 bounds. |

## Epic 4 · Incidents and notifications

| PBI | Deliverable | Needs | Status | Completion check |
|---|---|---|---|---|
| PBI-028 | Correlation | 021,027 | Planned | Group related events by tenant, identity, indicators, asset, rule and window. Suppress duplicates and test concurrent updates. |
| PBI-029 | Incident lifecycle | 028 | Planned | Audit new, triaged, investigating, contained, resolved and closed transitions, escalation, false positives and reopening. |
| PBI-030 | Analyst workflow | 029 | Planned | Authorize assignment, notes, evidence timelines and exportable reports. Prevent cross-tenant links. |
| PBI-031 | Transactional outbox | 029,014 | Planned | Commit incident changes and delivery intents together. Verify rollback produces no external notification. |
| PBI-032 | Delivery workers | 031,018 | Planned | Record attempts, deduplicate, retry and dead-letter safely. Test provider outages and ambiguous delivery outcomes. |
| PBI-033 | Channels and policies | 032 | Planned | Verify email, Teams, Slack and secured webhooks with tenant recipients, thresholds, quiet hours, escalation and frequency limits. |

## Epic 5 · SOC interface

| PBI | Deliverable | Needs | Status | Completion check |
|---|---|---|---|---|
| PBI-034 | Login and administration | 011 | Planned | Exercise login, invitations, switching, roles, keys, audit views and logout. Clear previous tenant state on switch. |
| PBI-035 | Security overview | 013,029,034 | Planned | Display backend counts, severity, processing outcomes, source health and incident trends with defined time windows. |
| PBI-036 | Event and threat explorer | 013,027,034 | Planned | Replace full-history polling with cursor paging, filters, incremental updates and evidence details. |
| PBI-037 | Incident workspace | 030,034 | Planned | Exercise triage, assignment, notes, investigation timeline, resolution and reopening under appropriate permissions. |
| PBI-038 | Rule builder | 022,034 | Planned | Validate edits, preview matches, request approval and show version history and rollback. |
| PBI-039 | Assets and integrations | 026,033,034 | Planned | Manage sources, intelligence, assets and notification settings. Confirm persisted changes after reload and show failures. |
| PBI-040 | Analytics and reports | 035,037 | Planned | Reconcile SQL totals, affected assets, rule hits, false positives, EPS, detection, acknowledgement and resolution times against fixtures. |

## Epic 6 · AI investigations

| PBI | Deliverable | Needs | Status | Completion check |
|---|---|---|---|---|
| PBI-041 | LLM gateway | 011 | Planned | Support local and approved hosted providers. Enforce redaction, budgets, timeouts, structured responses, usage tracking and deterministic fallback. |
| PBI-042 | Document ingestion | 017 | Planned | Validate, scan, parse, redact, authorize and version policies, playbooks, approved references and incident reports. |
| PBI-043 | Embedding pipeline | 042 | Planned | Compare chunking strategies, version embeddings and test reindexing and deletion of documents and vectors. |
| PBI-044 | Hybrid retrieval | 043 | Planned | Measure lexical and semantic retrieval, rank fusion, reranking, deduplication and context limits against a baseline. |
| PBI-045 | Tenant RAG | 044,009 | Planned | Filter by tenant and document permissions before retrieval. Verify citations, revocation and abstention on insufficient evidence. |
| PBI-046 | Investigation graph | 030,041,045 | Planned | Exercise conditional supervisor, investigation, intelligence, retrieval, recommendation and validation stages with bounded retries, budgets and checkpoints. |
| PBI-047 | Structured analytics tools | 040 | Planned | Route counts and event searches to authorized parameterized APIs with exact fixture results. |
| PBI-048 | Evidence validation | 046,047 | Planned | Reject invented references, unsupported claims, injected instructions and unauthorized actions. Bound correction attempts. |
| PBI-049 | SOC Copilot | 048,037 | Planned | Show sources, uncertainty, investigation context and knowledge administration. Verify read-only behavior and tenant switching. |
| PBI-050 | AI evaluation | 049 | Planned | Version cases for recall and precision at K, MRR, nDCG, relevance, faithfulness, completeness, citations, abstention, isolation, latency and cost. |

## Epic 7 · Machine learning

| PBI | Deliverable | Needs | Status | Completion check |
|---|---|---|---|---|
| PBI-051 | Dataset and feature audit | 004 | Planned | Verify licenses, lineage, units and Zeek compatibility. Separate training, validation and test groups before fitting transformations. |
| PBI-052 | Supervised baseline | 051 | Planned | Reproduce Random Forest training and compare justified alternatives on held-out network flows. |
| PBI-053 | Anomaly baseline | 051 | Planned | Evaluate Isolation Forest and behavioral baselines by event family with measured false-positive burden. |
| PBI-054 | Evaluation and calibration | 052,053 | Planned | Publish precision, recall, F1, PR-AUC, error rates, calibration and latency on uncontaminated data. |
| PBI-055 | Versioned inference | 054,012 | Planned | Unify ML nodes, verify signed artifacts, reject incompatible features and test unavailable states and version-scoped caching. |
| PBI-056 | ML risk integration | 055,027 | Planned | Compare shadow and baseline outcomes before activation. Demonstrate rollback and no duplicate contributions. |
| PBI-057 | Model monitoring | 056 | Planned | Measure drift, prediction distribution, missing features and latency. Exercise rollback thresholds. |

## Epic 8 · Commercial capabilities

| PBI | Deliverable | Needs | Status | Completion check |
|---|---|---|---|---|
| PBI-058 | Read-only MCP tools | 048 | Planned | Authorize each bounded tool, redact outputs, audit use and verify monitoring survives MCP failure. |
| PBI-059 | Tenant features | 011 | Planned | Test server-enforced flags and default-off behavior for optional integrations. |
| PBI-060 | Usage and quotas | 013,059 | Planned | Meter ingestion, storage and AI per tenant. Test quota enforcement, reporting and noisy-neighbor isolation. |
| PBI-061 | Entitlements | 060 | Planned | Verify Starter, Professional and Enterprise access server-side and expose usage and plan limits without payment processing. |
| PBI-062 | Customer configuration | 059 | Planned | Test branding, templates and rule packs without customer-specific forks. |
| PBI-063 | Deployment profiles | 004,059 | Planned | Exercise SaaS, dedicated and self-hosted configurations, including provider-disabled restricted networks. |
| PBI-064 | Export and offboarding | 017,060 | Planned | Test authorized export, credential revocation, retention, deletion across stores and documented backup expiry. |

## Epic 9 · Release readiness

| PBI | Deliverable | Needs | Status | Completion check |
|---|---|---|---|---|
| PBI-065 | Observability | 014,032 | Planned | Trace API and worker requests. Monitor latency, queue lag, DB, cache, providers, ML, AI and delivery with redacted, bounded labels and alerts. |
| PBI-066 | CI/CD and security checks | 004 | Planned | Gate builds on tests, secret, dependency and container scanning, SBOM, licenses, migrations and staging smoke tests. |
| PBI-067 | Production packaging | 063,065,066 | Planned | Validate TLS, private networking, managed secrets, resource limits, readiness, controlled upgrades and rollback. |
| PBI-068 | Backup and recovery | 067 | Planned | Restore encrypted backups and evidence, exercise failure runbooks and measure RPO and RTO. |
| PBI-069 | Performance qualification | 067 | Planned | Measure p50/p95/p99, sustained and peak loads, backlog recovery, resource costs and error budgets. |
| PBI-070 | Security qualification | 067 | Planned | Test isolation, privileges, tokens, uploads, injection, egress, tool permissions and sensitive output. Retest fixes. |
| PBI-071 | Customer documentation | 061,063,064,068 | Planned | Walk through onboarding, configuration, upgrades, recovery, incident response and offboarding with a clean environment. |
| PBI-072 | Pilot review | 068,069,070,071 | Planned | Review selected edition scope, unresolved risks, evidence, support ownership and rollback criteria before requesting deployment authorization. |

## Epic 10 · Conditional scale work

Open new PBIs only after measurement justifies streaming, dedicated search, ML or inference services, managed orchestration, high availability or multi-region operation. Record evidence and cost in the decision log.

## History

| Date | Item | Change and evidence |
|---|---|---|
| 2026-12-17 | PBI-001 | Review. Audit presented in chat for `275a260`. Inventory of 132 files, 78 Python files parsed, 19 test scripts identified. Isolated checks observed 70 features from empty input and risk reaching 170. No full suite, live integration, load or model accuracy verification. |
| 2026-12-17 | Project tracking | User authorized AGENTS.md, feature tracking and a living decision log. See D-001. |
| 2026-12-17 | PBI-002 | Design drafts requested and prepared. See D-002 through D-021. Full baseline, STRIDE review and architecture acceptance remain open. No runtime changes. |
| 2026-12-17 | PBI-002 | Expanded [LLD section 7](architecture/LLD.md#7-multi-agent-investigation-and-analytics) with six agent contracts, graph routing, budgets and review tests. See D-022. PBIs 041–050 and 058 remain planned. |
| 2026-12-17 | PBI-002 | Added the proposed performance baseline, early load tests and replica comparison checklist. No benchmark run or implementation status change. |
| 2026-12-17 | PBI-002 | Active → Review. User authorized design work. Product scope, threat model and performance plan added. HLD, LLD and D-023 through D-026 updated. Runtime verification belongs to later PBIs. |
| 2026-12-17 | PBI-001, PBI-002 | Review → Done for the audit and design deliverables on user direction to proceed. Detailed records linked above. No production readiness implied. |
| 2026-12-17 | PBI-003 | Approved → Active → Review. [Offline runner and results](PBI-003.md), D-027. Nine checks passed with unittest. No package installation. |
| 2026-12-22 | PBI-003, PBI-004 | User approved closing PBI-003 and starting PBI-004. |
| 2026-12-22 | PBI-004 | Active → Review. [Verification](PBI-004.md#local-test-record), D-028. Single and dual replica smoke checks passed after one transient timeout. |
| 2026-12-23 | PBI-004 | Switched to local branch `feature/pbi-004-reproducible-development` at `275a260` with existing changes still uncommitted. D-029 applies to future features. |
| 2026-12-24 | PBI-004 | Review → Done on user direction for the local development scope. [Closure review](PBI-004.md#closure-review) records the checks and outstanding verification. D-028 remains unchanged. |
| 2026-12-24 | PBI-005 | Planned → Approved → Active on user instruction. Created `feature/pbi-005-database-foundation` from `c47ab8c`. See [D-030](DESIGN_DECISIONS.md). |
| 2026-12-24 | PBI-005 | Active → Review. [Local evidence and manual demo](PBI-005.md). No migration of existing installations. |
| 2026-12-28 | PBI-005 | Review continues. [Manual Docker rehearsal](PBI-005.md#docker-rehearsal-results) passed on sentinel_restore_check. The sentinel_dev upgrade and replica verification remain open. |
| 2026-12-29 | PBI-005 | [Two-replica smoke test](PBI-005.md#smoke-test-on-29-december-2026) passed after starting the stack. Review continues pending direct sentinel_dev schema verification. |
| 2026-12-29 | PBI-005 | [Final local schema check](PBI-005.md#main-database-verification) passed on sentinel_dev. Awaiting review before closure. |
| 2026-12-29 | PBI-005 | [Local review complete](PBI-005.md#closure-review). User merged and pushed `c9ba66f` to main. Hosted CI remains unverified. |
