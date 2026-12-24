# Sentinel AI engineering standards

Build a security monitoring, intelligence enrichment and investigation platform for SaaS, dedicated and self-hosted deployments. Preserve useful behavior while migrating incrementally. Keep customer differences in authorized configuration. Make capability claims only where evidence supports them.

## Start every task

1. Read [the feature tracker](docs/FEATURES.md) for scope, dependencies, current status and evidence. Read [the decision log](docs/DESIGN_DECISIONS.md) for approved constraints and pending proposals.
2. Check the working tree and applicable instructions. Trace the actual call path, schemas, consumers and tests. Preserve unrelated work. Never infer runtime behavior from a README or a similarly named implementation.
3. Identify the PBI and what the user authorized. A proposed decision or a backlog entry does not authorize implementation.

## Git workflow

- Create a separate local branch for each new feature before editing code. Use `feature/pbi-NNN-short-description` with a lowercase hyphenated description. For independently delivered subfeatures use the tracker suffix, for example `feature/pbi-015a-zeek-connector`.
- Check `git status --short --branch` and the base commit first. Start from the reviewed baseline containing the required dependencies. Resume the matching branch for existing work. Keep unrelated edits out of feature commits and never silently discard or stash them.
- Record the branch name in the feature tracker. Keep the feature, its tests and its documentation together. Branch creation does not authorize implementation, merging or pushing.

## Work one PBI at a time

- Before implementation, present the problem, business value, dependencies, acceptance checks and exclusions. Describe high-level boundaries, low-level contracts, data flow, security, alternatives, API and schema impact. List files, dependencies, configuration, migration, recovery, risks and test sequence.
- Wait for explicit approval before implementing each new PBI or making major architectural changes. Respect existing approvals within scope. Do not advance automatically.
- Keep changes focused, typed and testable. Use clear names, validated configuration, explicit failure states and dependency injection where useful. Explain new dependencies, operating costs and licensing. Avoid empty scaffolding and premature services.
- Add characterization tests before replacing working behavior. Use managed, reversible schema changes with backups and a tested recovery path before destructive migrations. Document compatibility and retirement plans.
- Update the tracker as status changes. Add material design decisions and their rationale to the decision log in the same change. Link both directions. Keep superseded decisions. Update affected README, API contracts, configuration examples, diagrams and runbooks.
- Run relevant checks. Record exact commands, outcomes, failures, skips, coverage if measured and unverified integrations. Separate isolated, mocked, integration, live and performance evidence. Fix failures or document the blocker before requesting closure.
- Report the PBI, changes, decisions, security controls, verification, demonstration steps, limitations, suggested commit and recommended next item. Explain failure behavior, scaling and commercial implications. Wait for review.
- Never push, release, deploy or contact external recipients without explicit authorization.

## Security and data boundaries

- Use synthetic or appropriately licensed public fixtures. Never commit credentials, customer or employer data, or transmit private evidence to unauthorized providers. Verify dataset, dependency, model and provider rights before distribution.
- Use a trusted identity provider and vetted libraries. Resolve tenant access from authenticated identities and active memberships or scoped machine credentials. Authorize every operation server-side, including jobs, exports, retrieval and tools. Deny missing or invalid context.
- Enforce tenant isolation in storage, queries, relationships, caches, object access, queues and search. Test cross-tenant denial and connection reuse. Never relax isolation to pass tests.
- Treat events, uploads, retrieved documents and provider output as hostile input. Bound sizes, rates, timeouts and execution. Redact logs and errors, audit privileged actions and protect evidence through retention and deletion.
- Use secrets management, least privilege and encrypted transport and storage. No unrestricted code, SQL, shell or customer-defined execution. Keep customer infrastructure read-only. Consequential remediation requires separate approval, auditing and reversibility.

## Detection, reliability and AI

- Acknowledge asynchronous ingestion only after durable acceptance. Make retries idempotent, bound queues and isolate optional providers. Persist incidents before delivery. Model unknown, stale, missing and unavailable evidence explicitly.
- Keep authoritative scoring deterministic, versioned, explainable and bounded to 0–100. Separate risk, classification and confidence. Never present heuristic values as calibrated probabilities.
- Validate ML feature semantics, model provenance and data splits. Keep training separate from inference. Use exact authorized analytics for counts. Ground AI answers in authorized evidence, validate citations and abstain when evidence is insufficient. Bound tools, tokens, retries and time.
- The legacy graph can send email and query external services before persistence. Some test scripts run on import. Inspect side effects first, isolate networking, use disposable databases and verify artifact provenance before loading models. Never assume a blanket test run is offline.
