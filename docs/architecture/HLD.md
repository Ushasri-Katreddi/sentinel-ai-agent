# Sentinel AI 2.0 · High-level design

**PBI-002 · Architecture baseline for review · 17 December 2026**  
[Product](../PRODUCT.md) · [STRIDE](../security/STRIDE.md) · [Performance plan](../performance/BASELINE.md)  
[Low-level design](LLD.md) · [Feature tracker](../FEATURES.md) · [Decision log](../DESIGN_DECISIONS.md)

Sentinel helps security teams answer three questions. What happened? Which events belong to the same incident? What evidence supports the next response? Customers can keep their collectors, SIEM and endpoint controls. Sentinel initially reads customer infrastructure and records analyst decisions inside Sentinel. It never automatically blocks an address or disables an account.

This is the intended architecture. The audited application at `275a260` runs synchronous analysis, can email before saving results and lacks tenant isolation. The deployment gates below remain open.

## 1. What a customer should experience

A tenant administrator registers an authentication log source, limits who can view evidence and selects an alert policy. A collector submits repeated failed logins. It receives durable receipts even when email and AI services are offline. The analyst sees one incident with linked events, the matched rule version and a risk breakdown. A permitted analyst can ask for the applicable playbook and receive citations or an explicit statement that evidence is insufficient.

Start with one isolated pilot using synthetic authentication events. Add Zeek only after validating the connector. Keep ML in shadow evaluation and external intelligence disabled until each meets its release criteria. This slice exercises identity, ingestion, detection, correlation, evidence and delivery before expanding the UI or AI scope.

## 2. System context and trust boundaries

```mermaid
flowchart TB
  subgraph Customer
    Browser[React SOC and administration UI]
    Sources[Collectors and integrations]
  end
  subgraph Access
    Edge[NGINX TLS proxy and request limits]
    IdP[OIDC identity provider]
  end
  subgraph Private["Sentinel private network"]
    API[Stateless FastAPI replicas and authorization]
    DB[(PostgreSQL and job ledger)]
    Detect[Normalization and detection workers]
    Enrich[Intelligence and ML workers]
    Send[Delivery workers]
    Investigate[Investigation and document workers]
    Cache[(Redis)]
    Objects[(Encrypted evidence and documents)]
    Obs[Redacted telemetry]
  end
  Browser --> IdP
  Browser --> Edge
  Sources --> Edge
  Edge --> API
  API --> IdP
  API <--> DB
  DB <--> Detect
  DB <--> Enrich
  DB <--> Send
  DB <--> Investigate
  Detect --> Cache
  Detect --> Objects
  Investigate --> Objects
  API --> Obs
  Detect --> Obs
  Enrich -->|Policy approved| TI[Reputation providers]
  Send -->|Approved destinations| Channels[Email, Teams, Slack, webhooks]
  Investigate -->|Approved context| Model[Local or hosted inference]
```

Arrows represent logical dependencies. Workers use scoped database transactions. Only the edge exposes application traffic. External adapters each require tenant authorization, destination policy, redaction, a timeout and an audit trail. Authentication traffic uses configured issuers. Operational telemetry excludes customer payloads and secrets.

## 3. Ownership and boundaries

Use one modular Python application with separately runnable API and worker processes. Shared transactions simplify acceptance, correlation and delivery intent. Separate process limits protect detection from slow inference or providers. The cost is shared schema and release coordination. Extract a component only when measurements justify its independent lifecycle.

| Owner | Responsibility | Durable record |
|---|---|---|
| Identity and administration | Membership, invitations, roles, source credentials, integration secrets by reference, plans and quotas | Tenant, membership, key, policy and audit history |
| Ingestion and connectors | Authenticate source, validate envelope, deduplicate, normalize and retain evidence | Receipt, work item, normalized event and object reference |
| Detection | Versioned rules, event windows, allowlists, assets, provider status and eligible ML | Rule matches, evidence and risk revisions |
| Incident management | Group related detections, assign, track status and preserve timelines | Incident, links, notes and transition history |
| Notifications | Apply tenant preferences, quiet hours, suppression and retries | Outbox and delivery attempts |
| Analyst experience | Search, cursor paging, activity, aggregated dashboards, reports and exports | Authorized projections over source records |
| Investigation | Governed document ingestion, hybrid retrieval, typed workflows and optional read-only MCP adapters | Document versions, access grants, sessions, checkpoints and citations |
| Operations | Usage, redacted telemetry, recovery and release controls | Usage ledger, audit trail and recovery evidence |

Each module owns its writes. Cross-module behavior uses application services or durable work contracts. React cannot grant permissions. AI cannot change risk, authorize tools or bypass data access checks.

## 4. Processing paths

```mermaid
flowchart LR
  Input[Authenticated event] --> Accept[Commit receipt and job]
  Accept --> Ack[202 receipt]
  Accept --> Normalize[Normalize and preserve evidence]
  Normalize --> Rules[Local rules and asset context]
  Rules --> Score[Versioned assessment]
  Score --> Group{Incident policy met?}
  Group -->|Yes| Save[Commit incident changes and outbox]
  Group -->|No| History[Searchable event history]
  Save --> Deliver[Independent delivery]
  Normalize --> Optional[Eligible ML or intelligence]
  Optional -->|New evidence| Score
  Save -->|Analyst request| AI[Read-only investigation]
```

1. **Acceptance** ends when PostgreSQL commits a recoverable payload and job. A receipt says nothing about detection or delivery success.
2. **Local detection** evaluates evidence without waiting for external calls. Late evidence creates a new assessment revision. Correlation reuses existing links and only meaningful transitions create further alerts.
3. **Delivery** starts after incident commit. Duplicate work must have idempotent database effects. External delivery can remain uncertain after a timeout.
4. **Investigation** reads authorized snapshots. Exact counts come from analytics. Playbook questions use retrieval. Mixed questions combine both with traceable evidence.

### Scaling the critical path

```mermaid
flowchart TB
  C[Collectors] --> N[NGINX]
  N --> A[API replica A]
  N --> B[Optional API replica B]
  A --> D[(PostgreSQL receipts and jobs)]
  B --> D
  D --> W[Fair scheduling and local detection]
  W -->|Trusted critical match| H[Reserved processing capacity]
  W -->|Ordinary work| S[Guaranteed standard capacity]
  H --> I[Incident and outbox transaction]
  S -->|Policy match| I
  I --> O[Independent notification workers]
  D --> E[Optional enrichment pool]
  E -->|Versioned evidence| W
```

Start with one stateless API behind NGINX. Compare two with the same total resource budget. An API replica handles connections and validation. Only detection capacity can drain a growing processing backlog once ingress is healthy. CPU, database contention and queue age determine the next change. Two processes sharing a host do not survive host failure.

All new arrivals need prompt first-pass evaluation. Priority assigned after evaluation can expedite incident creation and delivery but cannot shorten the wait for that first pass. Reserve local capacity independently of optional enrichment. Keep the six-agent [investigation graph](LLD.md#7-multi-agent-investigation-and-analytics) in a separate pool. Its supervisor selects investigation, threat intelligence and knowledge retrieval branches before recommendation and validation.

## 5. Deployment and data policy

| Profile | Isolation and operations | Provider behavior |
|---|---|---|
| Shared SaaS | Shared runtime, membership checks, PostgreSQL row policies, tenant-scoped storage, quotas and fair scheduling | Separate tenant policies and credentials |
| Dedicated | Separate application, database, keys and storage for a customer. Retain tenant controls | Customer-approved endpoints and identity federation |
| Self-hosted or restricted | Same binaries, local identity, local object storage, offline artifact verification and customer-operated backups | Deny external traffic by default. Local feeds and optional local inference |

Store transactional state in PostgreSQL. Use pgvector and text search for authorized documents when retrieval is enabled. Redis accelerates short-lived state and has no authority over accepted events. Object storage retains raw evidence and documents according to tenant policy. Encrypt storage, backups and transport. Separate key administration from routine analyst access. Track retention across indexes, embeddings, caches, exports and restored backups.

Development uses locked dependencies, Compose and synthetic fixtures. Staging uses separate identities, keys and disposable integrations. Production requires private data networks, controlled migrations, rolling or staged deployment, tested restore and rollback, health checks and resource limits. Gate optional dependencies by profile.

## 6. Capacity and operating objectives

These are planning inputs, not measured results. Use decimal KB and GB.

| Input or target | Consequence |
|---|---|
| 10 tenants × 20 events/s, 1 KB each | 200 events/s, 17.28 million events and 17.28 GB raw per day |
| 30 days of raw retention | 518.4 million events and 518.4 GB before compression, indexes, backups or replicas |
| Illustrative 0.5–1 KB normalized row, indexes 30–70% of row storage, same retention | Additional 337–881 GB. Measure actual row, index and WAL growth before sizing |
| Five minutes at 1,000 events/s with processing stopped | 300,000 queued events, at least 300 MB payload. At 500/s processing and 200/s ongoing intake, recovery takes 1,000 seconds |
| Ingestion p95 below 250 ms | Measure edge arrival through durable receipt response. Report rejects, errors and duplicates separately |
| Local detection p95 below 5 s | Measure new receipt commit to first local assessment commit, including queue delay. Report unprocessed age and failures separately |
| Critical detection p95 below 2 s | Measure from the triggering receipt commit to the first correct critical assessment. Missing expected detections fail qualification |

Use the [performance plan](../performance/BASELINE.md) for separate burst, peak, concurrency, fairness and outage scenarios, cost assumptions and proposed hardware. Decisions D-023 through D-026 define the experiment. No replica count is a production default yet.

Load-test sustained traffic, burst duration, skew across tenants and recovery with optional services unavailable. Measure CPU seconds per event, database I/O, queue age, delivery lag, cache hits and provider costs. Estimate monthly cost from compute hours, storage by tier, requests, backup copies, egress, provider calls, tokens and operating time. Set SLOs, error budgets, RPO and RTO after measuring restore and failure drills.

Scale stateless APIs by request saturation and worker pools by oldest-job age. Cap connections and enforce per-tenant fairness before adding workers. Evaluate partitioning when retention or index maintenance misses targets, dedicated search when indexed queries miss agreed latency, and streaming when replay or fan-out exceeds ledger capacity.

## 7. Failure and release boundaries

| Failure | Required behavior |
|---|---|
| Identity or database unavailable | Deny unverifiable access. No new acceptance without commit. Retry uncertain submissions with the same key |
| Redis or worker unavailable | Preserve jobs, recover expired leases, rebuild windows and mark incomplete evidence |
| Object store down | Keep encrypted staged data within bounds. Stop new acceptance before storage exhaustion |
| Intelligence, ML or LLM unavailable | Preserve local detection. Record missing evidence or return a deterministic investigation summary |
| Destination unavailable | Preserve incident and retry delivery independently. Surface dead letters and ambiguous attempts |
| Invalid input or exhausted quota | Reject safely, isolate tenants, expose bounded retry guidance and audit the outcome |

Before customer use, require cross-tenant denial tests, replay and outage drills, alert reconciliation, model and dataset provenance, provider rights review, encrypted restore evidence and operator sign-off. No compliance certification is implied.

## 8. Migration and roadmap

| PBIs | Checkpoint and exit condition | Decisions |
|---|---|---|
| 001–004 | Freeze legacy contracts in isolated tests, reconcile dependencies and build a reproducible environment | D-001, D-002, D-017 |
| 005–011 | Establish identity, schema, RLS and audit. Quarantine legacy rows with unknown ownership | D-003, D-004 |
| 012–018 | Run versioned acceptance and replay in isolation. Compare counts and evidence with synthetic fixtures | D-005, D-006, D-020 |
| 019–033 | Replay rule, score and correlation results. Enable only one delivery path after verifying outbox recovery | D-007 through D-011, D-021 |
| 034–040 | Move React to authorized paginated APIs and reconcile aggregate counts | D-012 |
| 041–050, 058 | Enable retrieval, investigations and optional tools only after isolation and citation checks | D-013 through D-015 |
| 051–057 | Validate ML offline, then shadow, then consider risk weighting | D-016 |
| 059–064 | Verify plan enforcement, profiles, exports, deletion and offboarding | D-018 |
| 065–072 | Qualify instrumentation, build, recovery, load, security and pilot support | D-017, D-019 |

Use additive migrations and feature flags. Roll back to the last tenant-safe release, preserve accepted work and reconcile receipts before resuming. Never route customer traffic to the unauthenticated legacy API. Retire legacy contracts only after compatibility review, backup and explicit approval.

**Review questions** — Which pilot profile and log source come first? Can encrypted staged evidence reside temporarily in PostgreSQL? Which retention rules, late-event limits and notification destinations apply? Which provider contracts and recovery objectives are required? See the [decision log](../DESIGN_DECISIONS.md) before implementation.
