# Sentinel AI 2.0 · Product requirements baseline

PBI-002 · 17 December 2026 · Design review  
[Delivery tracker](FEATURES.md) · [Architecture](architecture/HLD.md) · [Contracts](architecture/LLD.md) · [Security](security/STRIDE.md) · [Qualification](performance/BASELINE.md)

## First customer outcome

A small SaaS security team needs to investigate repeated login failures without reading every log. Pilot on a dedicated, isolated deployment using synthetic application authentication events. Exercise two independent test tenants for isolation and ten for load. No customer data, real recipients or public deployment during qualification.

| User and need | Acceptance evidence | PBIs |
|---|---|---|
| Administrator connects a source and restricts access | Register an organization, invite an analyst, issue a source key and show a revoked key cannot ingest. Another tenant cannot read the receipt | 005–011, 034 |
| Collector survives retries | Single and batch envelopes preserve source identity, occurrence time and evidence. Repeat a lost response with one resulting event and usage charge | 012–018 |
| Analyst distinguishes suspicious from routine activity | Replay five distinct failures in ten minutes for the same principal, address and asset. The fifth completes the example rule. Replaying one attempt leaves the count at five | 019–027 |
| Analyst sees one case with reproducible evidence | Link the five triggering events to one incident. A sixth in-window failure adds evidence. Preserve the rule, score version and actor history through triage and closure | 028–030, 035–040 |
| Operator trusts alerts | Route one eligible transition to a local mail sink. Stop the sink, confirm persistence and observe recovery without a second logical intent | 031–033 |
| Customer can leave safely | Export authorized records, revoke access, apply deletion policy and verify obligations after restore | 059–064, 068–072 |

**Boundaries.** No automatic remediation, payment processing, guaranteed uptime, compliance certification or replacement of existing SIEM controls. Defer external reputation, model-driven risk, Copilot, additional collectors and outbound integrations until their independent verification gates. The [tracker](FEATURES.md) retains the full roadmap including AI, ML and commercial features.

## Delivery and review

1. PBI-002 delivers design and test specifications only. Existing behavior remains the audited baseline. PBI-001 closure is still pending.
2. PBI-003 and 004 first establish offline characterization and reproducible environments. Separate the legacy notification path from all performance fixtures. No new credentials or dependencies are required for this document.
3. Implement tenant controls before ingestion, then qualify the thin detection path before optional providers. Follow the [migration sequence](architecture/HLD.md) and dependency table. Reconcile receipts and incidents before cutover.
4. Before a paid deployment, agree on residency, evidence retention, support hours, provider rights, costs, RPO and RTO. Require the [threat model](security/STRIDE.md) tests and [benchmark](performance/BASELINE.md) results for the selected profile. A successful demo alone cannot establish readiness.

**Review decisions.** Confirm the synthetic pilot scope, encrypted staging policy, ten-minute example rule and benchmark assumptions. Record changes in the [decision log](DESIGN_DECISIONS.md). The 30-day raw retention assumption is for sizing only.
