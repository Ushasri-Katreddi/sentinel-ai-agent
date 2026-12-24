# Sentinel AI 2.0 · STRIDE threat model

PBI-002 · 17 December 2026 · Proposed controls, pending implementation and verification  
[Product scope](../PRODUCT.md) · [Trust diagram](../architecture/HLD.md) · [Contracts](../architecture/LLD.md)

Protect identities, signing and integration secrets, source attribution, evidence, rules, models, scores, incident history, audit records and service capacity. Assume hostile logs and documents, compromised collector credentials, malicious tenant members, unreliable providers and operational mistakes. Use [OWASP threat modeling guidance](https://owasp.org/www-community/Threat_Modeling_Process) to revisit the model when trust boundaries change.

## Boundaries

1. Untrusted browsers and collectors cross TLS ingress. Only configured issuers and authenticated sources establish identity. The proxy replaces inbound forwarding headers.
2. API and workers access private tenant data through scoped services. Job messages and object keys confer no authority. Separate application, dispatcher, migration and backup privileges.
3. Data leaving the tenant for intelligence, delivery, telemetry or models requires policy enforcement. Uploaded content and provider responses cannot authorize actions.
4. Build, artifact, secret and recovery systems can affect all tenants. Separate operational administration from customer evidence access.

## Release checks

Priority P0 blocks exposure of the affected path. P1 requires remediation or documented residual-risk review before pilot. Owners are responsible modules. Each row requires a test record tied to the release candidate.

| Category and boundary | Threat and impact | Owner and required mitigation | Negative test and evidence | Priority / PBIs |
|---|---|---|---|---|
| Spoofing · 1 | Stolen, expired or wrong-source identity injects events | Identity validates issuer, audience, expiry and active membership. Bind rotating keys to sources | Revoke during traffic. Verify no new receipt after revocation takes effect and redacted denial audit | P0 · 006–011 |
| Tampering · 1, 2 | Conflicting replay or stale lease changes evidence | Ingestion enforces tenant-scoped digest, immutable IDs, lease fencing and checksums | Change payload under same key, expect conflict. Resume obsolete worker and verify no duplicate effect | P0 · 012–018 |
| Tampering · 4 | Unapproved rule or model changes risk | Detection verifies immutable versions, signatures, approvals and provenance | Reject modified artifact before deserialization. Reproduce previous score revision | P0 · 019–027, 051–056 |
| Repudiation · 2, 4 | Analyst denies a policy change or operator erases evidence | Audit writes attributable append-only transitions with correlation IDs and restricted export | Attempt mutation with runtime role. Reconcile denied and successful actions after restore | P1 · 011, 029, 068 |
| Information disclosure · 2 | A pooled connection, cache, search or export exposes another tenant | Data services enforce transaction-local RLS, scoped keys, object grants and document ACLs | Alternate tenants on one connection and revoke grants during queued exports and retrieval. Verify zero foreign results | P0 · 009, 017, 045, 064 |
| Information disclosure · 3 | Raw identifiers or tokens reach providers, logs or recipients | Integrations deny unapproved egress, redact content and verify destination policy on each attempt | Use synthetic markers and local sinks. Check outbound captures, traces and errors for forbidden values | P0 · 023–025, 033, 041, 065 |
| Denial of service · 1, 2 | One tenant consumes storage, CPU, database pools or queue capacity | Operations caps requests, decompressed files, rule work and staged bytes. Reserve fair service | Run skew and outage cases in the [load plan](../performance/BASELINE.md). Reconcile all accepted receipts | P0 · 013–018, 060, 069 |
| Elevation of privilege · 2, 3 | Prompt injection or forged job requests unauthorized data or actions | Workflow host enforces read-only tool allowlists and current permissions on every resume | Include hostile instructions in a synthetic playbook. Verify denied tool audit and no infrastructure action | P0 · 046–050, 058 |
| Elevation of privilege · 4 | Compromised build or restore grants excessive runtime rights | Release owner separates credentials, signs artifacts and reapplies revocations before reopening | Reject untrusted build and verify restored runtime lacks owner privileges and revoked access | P0 · 066–070 |

**Residual risks.** Valid stolen credentials remain useful until detected and revoked. Cluster administrators can bypass ordinary application controls. Single-host failure can interrupt all replicas. Provider timeouts can leave delivery uncertain. Record incident response owners, rotation procedure, restore results and accepted exceptions before release. The current unauthenticated legacy API must remain isolated.
