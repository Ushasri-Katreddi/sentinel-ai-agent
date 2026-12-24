# Sentinel AI 2.0 · Performance qualification plan

PBI-002 · 17 December 2026 · Proposed experiment, no measured results  
[Product](../PRODUCT.md) · [Architecture](../architecture/HLD.md) · [Worker contracts](../architecture/LLD.md) · [Decisions](../DESIGN_DECISIONS.md)

## Question and controls

Can Sentinel identify a critical event among 1,000 arrivals while continuing to serve other tenants? Measure ingress and local detection separately. A successful 202 response measures durable acceptance only.

Use Locust in an isolated environment with disposable PostgreSQL, synthetic keys, fake time-controlled providers, a local mail sink and outbound network denial. Never point the harness at legacy analysis routes. Start with ingestion after PBIs 012–018. Add scoring and incident checks after 019–033. Re-run on each candidate deployment at 069.

**Reference envelope for review.** Separate generator (4 vCPU, 8 GiB), application host (8 vCPU, 16 GiB shared by proxy, APIs, workers and cache), private PostgreSQL (4 vCPU, 16 GiB, SSD) and isolated object storage. Record actual CPU limits, storage throughput, network, TLS, pool settings, versions, cache state and clock skew. This is an experiment allocation, not a purchase recommendation.

| Run | Routing | Detection processes | Question |
|---|---|---:|---|
| A | Same TLS edge, one API process | 2 | What limits the smallest profile? |
| B | Same NGINX edge, two API processes | 2 | Does balancing improve receipt latency? |
| C | Same edge and two API processes | 4 | Does worker capacity reduce detection lag? |
| D | Repeat C, drain one API during steady state | 4 | Can clients retry safely during removal? |

Hold total host and pool budgets constant. Reset fixtures between runs. Warm for 2 minutes, run each independent case three times and drain to zero outstanding work before comparing. Report each run, including failures. Reject an invalid generator run if scheduled traffic was missed or clocks were inconsistent. Record offered versus achieved rates and generator saturation.

## Workload

Use ten tenant IDs, unique source-bound keys, UTF-8 JSON averaging 1,000 bytes per event and a reproducible fixture seed of 42. Per 1,000 events use 900 routine successes, 90 isolated failures and 10 independent expected-critical cases using an approved synthetic local rule. Keep the five-failure window fixture separate. Spread critical cases across the start, middle and tail of bursts. Repeat with one tenant producing 80% of total traffic.

| Case | Driver contract | Evidence |
|---|---|---|
| Sustained | Schedule 200 events/s for 15 minutes, independent of response time | 180,000 offered events, queue slope, percentiles and CPU |
| Peak | Schedule 1,000 events/s for 60 seconds | 60,000 offered events, pool waits and recovery |
| Burst | Release 1,000 events at one barrier. Compare 1,000 single POSTs with 20 batches of 50 | Actual first-to-last arrival spread, per-event latency, per-request latency and completion time |
| Concurrency | Maintain 1,000 simultaneous clients for 60 seconds, at most one outstanding single POST each | Report actual overlapping in-flight requests, achieved rate and response codes. Do not claim 1,000 concurrent requests unless observed |
| Fairness | Repeat steady load with skew, then exceed one tenant quota for 60 seconds | Per-tenant p95, oldest waiting job, bounded 429s and progress for ordinary traffic |
| Recovery | Stop workers for 5 minutes at 200/s, then resume with arrivals continuing | 60,000 offered during pause. Reconcile receipts, stale leases, recovery throughput and drain time |

Use a paced producer and bounded pool of sending clients for fixed-rate tests. Record generator scheduling delay separately. Count each accepted item in a batch from its own commit. Maintain independent expected IDs and rule outcomes. Repeat fault tests with duplicate submissions, Redis loss, object outage, database unavailability, unavailable ML and slow notifications. Restore one dependency at a time.

## Pass criteria and reporting

- Healthy runs A–C are comparisons. A candidate must meet targets on all healthy workload cases within its declared capacity. Set test quotas high enough for valid traffic. No unexpected rejects, missing expected detections or silently dropped arrivals. Report faults and deliberate quota cases separately.
- Ingestion p95 below 250 ms from edge arrival through receipt response. Local detection p95 below 5 s from receipt commit to first assessment commit. Critical p95 below 2 s from receipt commit to the **first correct critical assessment** for prelabelled cases. Also report client submission to critical assessment, including retries. A quick incorrect result cannot satisfy the critical target.
- Publish p50, p95, p99, maximum, sample count and unfinished count by scenario, run and traffic class. For window rules start timing at the receipt completing the condition. Include queue wait. Report notification and enrichment independently. Require zero foreign records, lost acknowledged events, duplicate logical incidents or duplicate notification intents in the defined fixtures.
- For failure runs, reconcile distinct receipt IDs against terminal outcomes after recovery. Confirm no silent losses or unexpected dead letters, no unbounded memory growth, normal traffic progresses and backlog returns to baseline. Explicitly report ambiguous sends. Measure recovery before agreeing on RTO.
- Compare pool checkout waits, disk latency, queue age, worker utilization and retries. Scale replicas only if API saturation is limiting. Investigate database or worker bottlenecks first when receipt latency is stable but detection is slow.

## Capacity and cost worksheet

At 200/s, 10 ms of measured CPU per event would consume two fully utilized cores. At a proposed 70% utilization limit budget at least three equivalent cores for that work alone. At 1,000/s this becomes fifteen cores for sustained processing. The burst test determines whether buffering fits the delay target. Do not infer CPU from network wait time.

For a five-minute pause at 1,000/s, 300,000 staged events at 1 KB consume 300 MB before metadata, encryption, indexes and WAL. Size headroom from measured amplified bytes per event and reserved recovery capacity. Drain seconds equal backlog divided by processing EPS minus arrival EPS, with the difference in parentheses. If service rate does not exceed intake, throttle or expand capacity.

For 30 days at steady load, estimate monthly cost as 720 × total hourly compute rates plus 518.4 × raw GB-month rate, measured database and backup GB-month charges, storage operations, egress, provider calls, tokens and support hours. Count replicas and cache only once. As an illustrative sensitivity check, an additional dedicated process host at a hypothetical $0.10/hour adds $72 per 30 days. A second process on the same fixed host adds no host rental by itself. Obtain region-specific quotes and contractual rates before pricing.

Store a report per run with revision, command, environment, traffic mix, initial and final counts, histograms, cost inputs, anomalies and pass/fail rationale. No benchmark, provider quote or availability guarantee is recorded here.
