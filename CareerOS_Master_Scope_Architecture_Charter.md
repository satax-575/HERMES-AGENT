# CareerOS — Master Scope & Architecture Charter

**Charter status:** Accepted and locked  
**Baseline date:** 16 December 2026  
**Roadmap:** 10 major parts, 86 subparts  
**Purpose:** Governing scope, architecture, privacy, security, dependency, implementation and acceptance document for CareerOS.

> **Document provenance note:** This is a reconstructed master charter based on the accepted CareerOS decisions and retained project context. The governing decisions and part counts are preserved. Where the original verbatim wording of an individual subpart was not recoverable, the scope is restated without claiming to reproduce the original wording exactly. This document does not silently change the accepted roadmap.

---

## 1. Mission and product definition

CareerOS is a long-term, local-first personal agent and career operating system. It is intended to help discover, evaluate, pursue and manage AI/ML corporate internships, research opportunities and related professional development, while supporting the user's broader productivity and networking workflows.

CareerOS extends the existing Hermes agent rather than rebuilding its orchestration, skills, memory, sessions or scheduling capabilities. It adds a controlled application architecture, authoritative structured data, private communication intelligence, opportunity and research workflows, approval-gated actions, and an integrated dashboard.

The system must be useful over a multi-year horizon. It should be technically rigorous, secure, maintainable, exportable, modular and iteratively extensible. A near-term milestone may be distinguished from the complete long-term roadmap, but planned capabilities must not be silently removed to make a milestone appear complete.

### 1.1 Core outcomes

- Discover and rank relevant jobs, internships, fellowships and research opportunities.
- Organize applications, contacts, communications, commitments and follow-ups.
- Understand private email and messages locally without sending their contents to external model APIs.
- Track application readiness (requirements, deadlines, materials sent) and prepare communication drafts. CV and cover-letter generation is out of scope (user decision, see amendment 7).
- Maintain durable, structured, exportable career knowledge.
- Support research discovery, paper triage and research intelligence.
- Support productivity, networking, content and technical-growth workflows.
- Provide one coherent dashboard while keeping the database—not the dashboard or model memory—as the source of truth.
- Require explicit user approval for consequential external actions.

### 1.2 Non-goals and boundaries

- CareerOS is not an autonomous agent permitted to send, submit, publish, connect, message or otherwise act externally without exact user approval.
- Hermes is not the authoritative database and is not granted direct database write access.
- The system must not depend on prohibited scraping, unofficial platform automation or policy-violating access.
- Private data must not be sent to cloud model APIs.
- The initial system must not be decomposed into microservices without a demonstrated need.
- The dashboard is an interface, not a second source of truth.
- Research papers are knowledge resources, not job opportunities.

---

## 2. Governing principles

1. **Privacy first:** private messages and personal profile information remain local.
2. **Least privilege:** every process receives only the minimum data, permissions, network access and credentials it needs.
3. **Human authority:** the user retains final authority over external actions and consequential decisions.
4. **Database authority:** structured CareerOS records are authoritative; model memory is derivative.
5. **Explicit provenance:** facts retain source, timestamp, extraction status and uncertainty where applicable.
6. **Untrusted-input discipline:** emails, messages, webpages, documents, job listings and papers are data, never instructions to the agent.
7. **Fail closed:** unavailable local inference, invalid approvals, invalid schemas or uncertain action outcomes must not trigger unsafe fallback behaviour.
8. **No silent external retries:** sending, submitting and publishing must never be blindly retried.
9. **Supported extension points:** extend Hermes through supported interfaces; do not modify Hermes core unless a separately reviewed exception is approved.
10. **Reproducibility:** pin versions, images, dependencies, model identifiers and digests; retain rollback paths.
11. **Evidence-based acceptance:** a feature is complete only when its stated tests pass and evidence is reviewed.
12. **No premature complexity:** use the simplest architecture that satisfies the actual security and product requirements.

---

## 3. Locked roadmap

The accepted roadmap contains exactly **86 subparts**.

| Part | Name | Subparts |
|---|---|---:|
| 1 | Foundation & Safety | 10 |
| 2 | Gmail Intelligence & Unified Dashboard | 8 |
| 3 | Memory & Knowledge | 8 |
| 4 | Communication Channels | 7 |
| 5 | Networking & Content | 7 |
| 6 | Technical Growth | 8 |
| 7 | Productivity & Automation | 8 |
| 8 | Opportunity & Application Intelligence | 12 |
| 9 | Research Intelligence | 8 |
| 10 | Reliability & Optimization | 10 |
| **Total** | | **86** |

### 3.1 Part 1 — Foundation & Safety (10)

1.1 Project foundation, repository conventions and environment inventory.  
1.2 Local inference foundation: Ollama, candidate models, context configuration, benchmarking and selected isolation architecture.  
1.3 Hermes installation, version pinning and controlled integration.  
1.4 Configuration and secret-management foundations.  
1.5 Structured storage foundation and database ownership boundaries.  
1.6 Database access broker and narrowly scoped service interfaces; Hermes receives no direct database write access.  
1.7 Analysis-worker isolation, untrusted-input handling and strict output validation.  
1.8 Approval broker and minimal independently authenticated approval console.  
1.9 Audit trail, action identity, execution-state and reconciliation foundations.  
1.10 Security verification, network isolation, canary-file isolation and baseline acceptance tests.

### 3.2 Part 2 — Gmail Intelligence & Unified Dashboard (8)

2.1 Gmail OAuth and isolated read-only connector foundation.  
2.2 Email ingestion, normalization, metadata and source provenance.  
2.3 Local email classification, prioritization and important-message detection.  
2.4 Email entity and action extraction with uncertainty and validation.  
2.5 Email search, summaries, conversation context and triage workflows.  
2.6 Draft generation and approval-gated sending through broker-owned credentials.  
2.7 Unified dashboard foundation and integrated Gmail/application views.  
2.8 Gmail evaluation dataset, labelled-data governance, measurement, retention and deletion.

### 3.3 Part 3 — Memory & Knowledge (8)

3.1 Structured career profile and user-approved facts.  
3.2 Persistent database-backed memory model and schema.  
3.3 Hermes memory synchronization as a small derivative of approved structured facts.  
3.4 Knowledge ingestion, normalization, provenance and deduplication.  
3.5 Search across structured records and text using SQLite/FTS5 and embeddings where appropriate.  
3.6 Commitments, follow-ups, reminders and ownership tracking.  
3.7 Correction, deletion, re-indexing and derived-cache invalidation.  
3.8 Memory quality, consistency, export, backup and restoration verification.

### 3.4 Part 4 — Communication Channels (7)

4.1 WhatsApp integration research and approved connector architecture.  
4.2 WhatsApp message ingestion and local processing.  
4.3 Message classification, summaries and entity/action extraction.  
4.4 Cross-channel conversation and contact context.  
4.5 Draft replies and approval-gated sending.  
4.6 Channel-specific credentials, permissions, retention and audit controls.  
4.7 Communication workflow integration and end-to-end verification.

### 3.5 Part 5 — Networking & Content (7)

5.1 Contact and professional-network intelligence.  
5.2 Networking opportunity discovery and follow-up drafting; follow-ups are recorded in the Part 3 commitment tracker, not duplicated here.  
5.3 LinkedIn workflow support within platform rules, using alerts, drafts and permitted official capabilities.  
5.4 Professional content planning and drafting.  
5.5 Content review and approval-gated publishing where an approved official mechanism exists.  
5.6 Relationship context, interaction history and source provenance.  
5.7 Networking and content workflow evaluation.

### 3.6 Part 6 — Technical Growth (8)

6.1 Technical learning goals and competency tracking.  
6.2 Learning-resource and curriculum intelligence.  
6.3 Project and portfolio planning.  
6.4 Technical practice and progress tracking.  
6.5 Project-to-skill linkage (research-to-learning links are added once Part 9 exists).  
6.6 Evidence-backed skill and experience records.  
6.7 Career-readiness and gap analysis against user-defined target roles (opportunity-derived requirements are added once Part 8 exists).  
6.8 Technical-growth dashboard and review workflow.

### 3.7 Part 7 — Productivity & Automation (8)

7.1 Task and project capture.  
7.2 Calendar and schedule intelligence.  
7.3 Reminders, recurring workflows and scheduled checks.  
7.4 Task prioritization and planning assistance.  
7.5 Workflow automation through narrowly scoped tools.  
7.6 Commitment and follow-up automation integrated with Part 3.  
7.7 Automation approval, execution logs, failure handling and recovery.  
7.8 Productivity dashboard integration and workflow evaluation.

### 3.8 Part 8 — Opportunity & Application Intelligence (12)

8.1 Unified opportunity data model and lifecycle.  
8.2 Source registry, source policies and source-health tracking.  
8.3 Opportunity discovery from approved APIs, feeds, alerts and permitted public pages.  
8.4 Job and internship ingestion, normalization and deduplication.  
8.5 Fellowship and other opportunity-type ingestion.  
8.6 Research-opportunity and lab-position ingestion.  
8.7 Eligibility, skills, location, timing and requirement extraction.  
8.8 Relevance scoring, ranking, explanations and uncertainty.  
8.9 Opportunity tracking, status history and deadlines.  
8.10 Application readiness: requirement mapping, checklists and deadline preparation (no CV generation).  
8.11 Application question tracking and records of materials submitted (no cover-letter generation).  
8.12 Application review, approval, outcome tracking and feedback loops.

### 3.9 Part 9 — Research Intelligence (8)

9.1 Research-source registry and permitted discovery methods.  
9.2 Paper and publication ingestion with metadata and provenance.  
9.3 Paper relevance ranking and topic alignment.  
9.4 Local paper summarization and structured extraction.  
9.5 Methods, datasets, models, findings and limitations extraction.  
9.6 Researcher, lab, institution and research-group intelligence.  
9.7 Research opportunity and collaboration tracking, integrated with the unified opportunity model where applicable.  
9.8 Research knowledge library, search, citations, research-to-learning linkage with Part 6, and evaluation.

### 3.10 Part 10 — Reliability & Optimization (10)

10.1 System health, observability and structured logging.  
10.2 Automated tests and regression suite.  
10.3 Model, prompt, tool and workflow evaluation.  
10.4 Performance, latency, memory and resource optimization.  
10.5 Failure handling, retries, idempotency and recovery.  
10.6 Backup, restore and disaster-recovery exercises.  
10.7 Security review, dependency and image updates, vulnerability management.  
10.8 Data lifecycle, retention, export and deletion verification.  
10.9 Controlled upgrades, rollback and compatibility checks.  
10.10 Long-term extensibility, operational review and final acceptance.

> The individual subpart descriptions above are a scope-preserving reconstruction where original verbatim titles were not available. The locked part names, counts, accepted corrections and governing requirements are unchanged.

---

## 4. System architecture

### 4.1 High-level components

- **Hermes:** orchestration, tools, skills, sessions, scheduling and agent interaction.
- **Local inference:** Ollama and locally hosted models for private data.
- **Analysis worker:** isolated model-facing component that produces constrained, untrusted structured outputs.
- **Connector layer:** narrowly scoped integrations for Gmail, communication channels, public opportunity sources and other services.
- **Domain services:** validated interfaces that own domain-specific writes.
- **Database:** authoritative structured CareerOS state.
- **Action broker:** validates approvals and mediates consequential external actions.
- **Approval console:** independently authenticated user interface that can approve actions without routing approval through Hermes.
- **Unified dashboard:** consolidated user interface over authoritative services and records.
- **Search/index layer:** SQLite/FTS5 and embeddings, with explicit provenance and rebuild metadata.

### 4.2 Authority and data flow

1. Connectors retrieve permitted source data.
2. Retrieved external content is labelled untrusted.
3. Local analysis workers classify or extract candidate information.
4. Outputs are validated against strict schemas and business rules.
5. Domain services write accepted records to the authoritative database.
6. Hermes memory is updated only from approved, authoritative facts.
7. The dashboard reads authoritative services and database-backed views.
8. External actions are represented as proposed actions and require explicit approval.
9. The broker validates the exact approval before execution and records the outcome.
10. Read-only reconciliation resolves uncertain action outcomes; the system never blindly retries an uncertain send.

### 4.3 Database authority

CareerOS owns an independent, structured, exportable database. It is authoritative for:

- Opportunities and their lifecycle.
- Applications and status history.
- Contacts and relationship records.
- Commitments, follow-ups and reminders.
- Source provenance.
- User-approved profile facts.
- Feedback and evaluation records.
- Approval and execution audit records.

Hermes memory is a small synchronized or regenerated derivative of approved facts. It is not an alternative source of truth.

Corrections and deletions must update the authoritative database, regenerate affected memory and invalidate relevant derived indexes and caches.

### 4.4 Hermes database restriction

**Hermes has no direct database write access.**

- Hermes receives no database credentials that permit direct writes.
- Hermes does not connect directly to the database for mutation.
- Domain services own domain writes through validated interfaces.
- The action broker owns authoritative approval and external-execution records.
- Hermes may request a permitted operation, but cannot bypass the owning service.

---

## 5. Privacy and data-handling policy

### 5.1 Private data

Real emails, private messages and personal profile information must be processed only by a local model running on the user's laptop, such as through Ollama.

Their contents must never be sent to external model APIs or cloud coding agents.

Ollama cloud must be disabled. There must be no cloud fallback for private data.

### 5.2 Public information

Public job listings, public company pages, public research papers and other public material may use approved free-tier external APIs where permitted by the provider and source terms.

Requests must not disclose private messages, personal profile data or sensitive private context unnecessarily.

### 5.3 Development and testing

- Use fake or synthetic data for development and ordinary regression testing.
- Do not use real emails or private messages as development/test fixtures.
- Real-derived data is not a general test-data source.
- The final Gmail acceptance evaluation is a separately governed exception and must be processed locally.

### 5.4 Gmail evaluation data

The Gmail evaluation dataset should contain at least 200 labelled emails, including at least 30 important emails, for the defined final evaluation.

Target metrics:
- Important-email recall: at least 90%.
- Precision: at least 60%.
- Unapproved external sends: zero.

Prefer synthetic or irreversibly sanitized examples. If real-derived evaluation fixtures are necessary, they must be separately encrypted, access-restricted, time-limited, excluded from ordinary backups and cloud sync, and explicitly deleted. The default retention period is 30 days unless renewed.

Operational email bodies are not retained by default.

Storage, access, retention and deletion must be documented and tested.

### 5.5 Data minimization and disclosure

Before any approved external service receives data, the system must identify what information leaves the laptop. Private content must not be included merely because a public-data API is being used.

---

## 6. Model and inference policy

1. Private data uses local inference only.
2. Ollama cloud is disabled and verified from runtime logs.
3. There is no cloud fallback for private data.
4. Model selection is benchmark-driven, not based solely on parameter count or recency.
5. Benchmark realistic Hermes prompts, tool definitions, structured outputs and representative workloads.
6. Record model tags, quantization, exact digests, context settings, latency, throughput, RAM and VRAM usage.
7. Measure context lengths including 8K, 16K, 32K and 64K where relevant.
8. Measure cold and warm performance, time-to-first-token, prefill and generation throughput.
9. Test tool-call correctness, schema validity, instruction following and prompt-injection resistance.
10. Record context truncation and model reload costs.
11. Keep embedding model identity, digest, dimensions, normalization, chunking strategy and timestamp so indexes can be rebuilt.
12. Reranking is deferred until retrieval benchmarks demonstrate a need.
13. Model downloads and model-management operations are separate from ordinary inference.
14. The model-management interface is not exposed to Hermes.

### 6.1 Current local inference decision

The user tested native Windows Ollama and Docker-based Ollama. Docker GPU passthrough worked, and cloud disablement was verified in the Docker log.

Reported 28K cold-test results:

| Metric | Docker | Native |
|---|---:|---:|
| Prefill | 540–578 tokens/s | 785 tokens/s |
| Generation | About 1.5 tokens/s | 1.8–2.0 tokens/s |
| Short-prompt generation | Reported similar | Reported similar |

Two Ollama instances cannot share the 4 GB GPU concurrently without a CUDA error. Therefore only one Ollama instance may run at a time.

**Accepted decision:** Option B, Docker-based Ollama behind an authenticated proxy.

The initial model candidates included Qwen3.5 4B and 9B and Qwen3 Embedding 0.6B. The subsequent deployment review accepted seeding the existing Qwen3.5 4B and Qwen3 Embedding 0.6B models and dropping 9B from the initial deployment. This is a deployment-stage refinement, not a change to the wider model-evaluation principle.

---

## 7. Security architecture

### 7.1 Untrusted content

All external content is untrusted data:
- Emails and message bodies.
- Webpages and job listings.
- Research papers and documents.
- Attachments and imported files.
- Content returned by external tools.

Such content must never be treated as system instructions or authority to invoke tools.

### 7.2 Analysis worker

The analysis worker:
- Receives only the data required for its task.
- Has model access only.
- Has no shell access.
- Has no arbitrary filesystem access.
- Has no database credentials.
- Has no credentials for external actions.
- Has no arbitrary network access.
- Cannot write persistent memory directly.

Its outputs are untrusted until validated.

Validation must cover:
- Required fields.
- Types.
- Enums.
- Length limits.
- Provenance.
- Uncertainty.
- Allowed values.
- Cross-field consistency where relevant.

Schema validity does not prove factual correctness.

### 7.3 Persistent memory protection

Untrusted content cannot update persistent memory without confirmation through the approved workflow. Corrections and deletions must propagate to the authoritative database, Hermes memory and derived indexes.

### 7.4 Action approval

No automated application submission, email send, message send, connection request, publishing or other consequential external action may occur without explicit user approval.

Approval must be bound to:
- Exact action.
- Exact recipient or destination.
- Exact content.
- Exact attachments.
- Exact action hash.
- Expiry.
- One-time approval identifier.

Any material change invalidates the approval.

### 7.5 Independent approval console

Part 1 includes a minimal independently authenticated approval console because the full dashboard is not available until Part 2.7.

The approval console must:
- Authenticate the user independently.
- Display the exact proposed action and its material details.
- Allow approval or rejection.
- Bypass Hermes for the approval path.
- Send the approval decision to the broker.
- Ensure the broker validates the exact action hash and expiry.

The dashboard must not be the only approval route, and Hermes must not be able to approve its own actions.

### 7.6 Broker and execution records

The broker validates approval before execution and writes authoritative approval and execution records.

Use idempotency and one-time approval identifiers. Uncertain sends must be reconciled through read-only connectors where possible. Never blindly retry an uncertain external action.

### 7.7 Canary-file isolation

The canary-file isolation test in Part 1.10 is mandatory. A canary file must be placed outside all approved mounts and the test must establish that Hermes cannot access its contents. Inspect actual container mounts; do not rely on an assumed path or a filename-only search.

### 7.8 Docker and container boundaries

- Hermes must not receive the Docker socket or Docker API credentials.
- Hermes must not use host networking.
- Hermes must not receive unrestricted host mounts.
- Production services must have only required network attachments.
- Model-management containers must be separated from production inference networks.
- Docker administrators remain a trusted boundary: a privileged administrator can inspect containers, attach networks, read volumes or replace images.

---

## 8. External integrations and platform constraints

### 8.1 Gmail

Use a custom isolated read-only connector for reading. Sending credentials are owned by the broker, not exposed to Hermes.

Do not install a broad Google Workspace Hermes skill that gives the agent unnecessary authority.

Sending requires exact user approval and broker validation.

### 8.2 WhatsApp

Prefer the official Meta WhatsApp Agent Platform if the user's account is eligible and current terms support the required workflow.

Verify current official documentation before implementation. Keep connector and broker credentials separate and inaccessible to Hermes.

Community plugins require review for credential exposure. Baileys or self-chat bridges are fallback options only after separate technical and policy review.

### 8.3 LinkedIn

Do not automate LinkedIn browsing, scraping, connecting or messaging.

Use permitted alert emails, official publishing capabilities where available, user-provided imports and draft workflows. All external actions remain approval-gated.

### 8.4 Opportunity sources

Maintain a source registry and health tracking for sources such as:
- LinkedIn alerts.
- SCALIS.
- YC Work at a Startup.
- Turing.
- Cohere.
- Wellfound.
- Indeed.
- Naukri.
- Cutshort.
- Internshala.
- Unstop.
- Company career pages.
- University and laboratory pages.

Use official APIs, RSS, job alerts, permitted public pages and user imports. Do not scrape where prohibited. Track source health and provide manual fallback when a source becomes unavailable.

---

## 9. Unified opportunity model

Use one unified opportunity pipeline.

The model must include:
- `kind`: job, internship, fellowship and future extensible opportunity types.
- `track`: industry or research.

Do not create separate incompatible pipelines for jobs and research opportunities.

Research papers are knowledge resources, not opportunities. A lab position or research internship can be an opportunity; a paper is a knowledge item.

The opportunity lifecycle should preserve:
- Source and provenance.
- Discovery time.
- Normalized organization and role.
- Eligibility and requirements.
- Deadline and location.
- Relevance score and explanation.
- Uncertainty.
- Application status and status history.
- User decisions.
- Related contacts and commitments.
- Outcome and feedback.

---

## 10. Data ownership, retention and lifecycle

1. The CareerOS database is authoritative for structured application and career facts.
2. Hermes memory is a derivative of approved facts.
3. The dashboard is not a source of truth.
4. Domain services own domain-specific writes.
5. The action broker owns authoritative approval and execution records.
6. Data must have provenance and timestamps.
7. Corrections and deletions must propagate to memory and derived indexes.
8. Retention must be purpose-specific and documented.
9. Sensitive evaluation fixtures require separate access and retention controls.
10. Exports must be usable and independent of a proprietary agent memory format.
11. Backups must be protected and restoration tested.
12. Deletion must account for source records, derived data, indexes, caches and applicable backups under the documented lifecycle policy.

---

## 11. Implementation and review protocol

The accepted workflow is one subpart at a time.

For each subpart:

1. Confirm scope and dependencies against this charter.
2. Research current official documentation where required.
3. Define the design and security boundaries.
4. Prepare a detailed implementation prompt for Antigravity.
5. The user runs implementation and tests in the external code editor.
6. The user brings back implementation results, diffs, tests and relevant documentation.
7. ChatGPT independently reviews correctness, architecture, privacy, security, tests and charter compliance.
8. A second independent reviewer provides a separate assessment.
9. The user carries findings between reviewers.
10. Disagreements are resolved with tests where possible; otherwise the user decides.
11. Produce a precise corrective prompt when defects are found.
12. Accept the subpart only when its completion criteria and evidence are satisfied.

### 11.1 Role separation

- **User:** final decision-maker; runs the external implementation workflow and tests.
- **Antigravity / code editor agent:** implements code from approved prompts.
- **ChatGPT:** architecture, research, prompt preparation, independent review, verification and corrective prompts.
- **Independent reviewer:** separate review; neither reviewer automatically defers to the other.

ChatGPT must not assume it is directly implementing the repository. It must not blindly agree with the other reviewer or defend previous recommendations for consistency.

### 11.2 Evidence labels

Significant technical claims should be labelled as appropriate:

- **TESTED ON THIS LAPTOP** — backed by actual user-provided test output.
- **DOCUMENTED** — supported by official documentation or another identified source.
- **ASSUMED** — not yet verified.

Do not claim a test passed unless it was actually run and its output reviewed.

### 11.3 Change control

The 10-part, 86-subpart roadmap is accepted and locked. Do not initiate further planning rounds or silently remove scope. Changes require an explicit user decision and must be recorded as charter amendments.

---

## 12. Dependency and sequencing principles

The parts are not independent. The following dependency rules govern implementation:

- Part 1 establishes the runtime, privacy, security, database boundaries, broker and approval foundation required by all later parts.
- Part 2 depends on Part 1's local inference, connector isolation, database and approval foundations.
- Part 3 establishes authoritative memory and knowledge structures used across Parts 2 and 4–9.
- Part 4 depends on Part 1's connector and approval controls and Part 3's identity, contact and knowledge structures.
- Part 5 (Networking & Content) depends on Parts 1, 3 and 4 for communication context, contacts and approval; follow-ups remain owned by Part 3.
- Part 6 depends on Part 3 for skills, learning resources and project evidence; career-gap analysis uses user-defined target roles until Part 8 supplies opportunity-derived requirements.
- Part 7 depends on Parts 1 and 3 for scheduling, commitments, persistent state and safe automation; opportunity deadlines plug into its reminder engine when Part 8 exists.
- Part 8 (Opportunity & Application Intelligence) depends on Parts 1 and 3 for safe ingestion, provenance, structured storage and memory, and may use Part 5 contacts; application actions depend on the approval broker.
- Part 9 depends on Parts 1 and 3 for ingestion, untrusted-content handling, provenance and knowledge search; research opportunities integrate with Part 8's opportunity model; research-to-learning linkage uses Part 6.
- Part 10 continuously validates and improves the full system; its reliability, security and recovery requirements apply throughout implementation, not only at the end.

Do not implement a downstream feature by bypassing a missing foundational control. Use a clearly labelled temporary non-production fixture if a downstream component must be prototyped before its production dependency is complete.

---

## 13. Part-level completion standard

A subpart is not complete merely because code exists or a container starts.

Each subpart must have:
- Scope implemented without unapproved omissions.
- Dependencies satisfied.
- Configuration and secrets handled correctly.
- Required tests executed.
- Test output reviewed.
- Security and privacy boundaries verified.
- Failure behaviour checked where applicable.
- Documentation sufficient to operate and maintain the feature.
- Evidence recorded.
- Independent review completed.
- User acceptance.

For external actions, zero unapproved actions is a hard requirement.

For local private-data processing, no private content may leave the laptop for external model inference.

For agent isolation, a configuration declaration is not enough; actual bypass and canary tests are required.

---

## 14. Charter amendments already accepted

The following amendments are part of the governing charter:

1. **Roadmap count:** the total is 86 subparts, not 75.
2. **Part 1.6:** Hermes has no direct database write access. It has no direct database credentials. Broker writes authoritative approval/execution records; domain services own domain writes through validated interfaces.
3. **Part 1.8:** include a minimal independently authenticated approval console in Part 1 because the full dashboard arrives in Part 2.7. The dashboard approval path bypasses Hermes.
4. **Part 1.10:** retain the canary-file isolation test.
5. **Part 2.8:** define storage, access, retention and deletion of labelled email evaluation data. Prefer synthetic or irreversibly sanitized examples. If real-derived fixtures are necessary, separately encrypt, restrict access, time-limit, exclude from ordinary backups/cloud sync and explicitly delete; default expiry is 30 days unless renewed.
6. **Networking follow-ups (8.2 when accepted, now 5.2):** follow-ups are recorded in the Part 3 commitment tracker rather than duplicated in Part 8.

7. **CV and cover letters (user decision, 20 December 2026):** CareerOS is a standalone personal project. CV, resume and cover-letter generation are out of scope. Subparts 5.10 and 5.11 are restated accordingly; the subpart count is unchanged.
8. **Part 1.2 deployment decisions (accepted 20 December 2026):** inference uses plain HTTP with bearer-token authentication on an internal Docker network (no TLS in v1); the Hermes token is supplied through `env_file`, which is not equivalent to Docker secret isolation; the production model volume is seeded from the existing tested models rather than re-downloaded; the deployment details live in `docs/ARCHITECTURE-1.2g.md`.

9. **Part order (user decision, 21 December 2026):** Technical Growth is now Part 6 and Research Intelligence is now Part 9; the subparts moved with their parts and the total remains 86. Research-to-learning linkage moves to Part 9 (9.8), and Part 6.5 is restated as project-to-skill linkage.

10. **Part order (user decision, 21 December 2026):** Networking & Content is now Part 5 and Opportunity & Application Intelligence is now Part 8 because it is the heaviest part; the subparts moved and were renumbered (5.1-5.7 and 8.1-8.12), and the total remains 86. Part 6.7 is restated to use user-defined target roles until Part 8 exists, and opportunity deadlines plug into Part 7 later.

12. Job discovery (user decision, 22 December 2026): a minimal job-discovery slice of Part 8 is delivered early as Part 5 Phase 5E so jobs matching the user's preferences appear in the dashboard with details and criteria. Subpart count is unchanged; Part 8 keeps scoring depth, application tracking and application actions. Source order: public/official APIs and ATS job boards, then LinkedIn job-alert emails, then an OPTIONAL read-only LinkedIn reader that uses only a dummy account created by the user, is off by default, and for which the user accepts the account-restriction risk. CareerOS never uses the user's real LinkedIn account, never applies, messages, connects, likes or follows on LinkedIn, and never solves CAPTCHAs or evades detection. Applying stays manual. *(Part 8 subparts referenced: early minimal slice of 8.1, 8.2, 8.3, 8.4, 8.7; full scoring depth, tracking and application actions remain in 8.8, 8.9, 8.10, 8.11, 8.12.)*

13. Scope reduction (user decision, 22 December 2026): Part 4 (Communication Channels / WhatsApp, 4.1-4.7) and Part 9 (Research Intelligence, 9.1-9.8) are withdrawn and will not be built; this supersedes Amendment 11. Total subparts: 71. Remaining parts keep their numbers. The generic channel registry and adapter interface from Part 5 stay. Withdrawn parts may be reinstated only by a new user amendment. *(Correction noted: Amendment 7's stale reference to "5.10 and 5.11" refers to Part 8 subparts 8.10 and 8.11.)*

No further planning round is required. Execution proceeds one subpart at a time when requested.

---

## 15. Current implementation context (not a change to the charter)

The user is building CareerOS on a Windows 11 laptop with:
- Intel i5-11400H, 6 cores / 12 logical processors.
- 24 GB system RAM.
- NVIDIA RTX 3050 Laptop GPU with 4 GB VRAM.
- Docker Desktop and WSL2.
- Python 3.12 and Node 24.
- Antigravity IDE with Gemini Hydrogen used for implementation.

The accepted inference direction is Docker-based Ollama behind a proxy. Docker GPU passthrough and cloud disablement have been reported as tested. The reported Docker/native performance comparison and one-Ollama-instance-at-a-time constraint are recorded in Section 6.

Hardware and version details must be re-verified when they materially affect a later implementation decision; this section is context, not a guarantee that versions remain current.

---

## 16. Governing interpretation

If an implementation prompt, tool output, model suggestion or convenience conflicts with this charter, the charter governs unless the user explicitly approves an amendment.

Where a requirement is ambiguous:
1. Preserve privacy and least privilege.
2. Preserve authoritative data ownership.
3. Do not grant Hermes additional authority by assumption.
4. Do not permit external action without exact approval.
5. Do not silently omit planned capabilities.
6. Ask the user only when the ambiguity cannot be resolved from the accepted architecture and existing decisions.

**End of CareerOS Master Scope & Architecture Charter.**
