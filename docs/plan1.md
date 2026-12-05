# SPIDER — Delivery Plan and Product Rules

Version: 1.0 · 28 November 2026

## 1. Authority and document map

This is the implementation plan approved through the project owner's interview. Read alongside `design.md` (architecture and contracts) and `agent.md` (instructions for the implementing coding agent and runtime-agent responsibilities). The older `plan.md` is background; these three documents supersede its conflicting decisions. No implementation work is represented as complete by these documents.

The repository already contains Python code, tests, and configuration. Inspect it before planning migrations or replacing anything. Do not read or expose `.env` secrets in logs or reports.

## 2. Product objective

Build a production-minded, multi-user AI-assisted security assessment application for explicitly authorized applications from the first release. Support SAST, DAST, and combined assessments. Serve an English-only dashboard over the internet while keeping inference on the owner's local Ollama machine. Juice Shop is the first reproducible DAST acceptance target, not the only supported target.

All capabilities in the original plan remain in delivery scope. Milestones sequence implementation; they do not silently defer requirements out of the finished release. Show unsupported and inherently untestable categories honestly rather than claiming complete OWASP coverage. RAG is added after the end-to-end pipeline works.

## 3. Confirmed owner decisions

- Multiple accounts, login, one running assessment per user, with additional assessments queued.
- Independent SAST/DAST or a combined assessment with cross-mode correlation and deduplication.
- Reruns and comparisons between assessments.
- Ollama installed directly on the owner's machine. Models remain local.
- Automatic tool selection, no quick/standard/thorough profile selector, and no routine pre-test approval screen.
- Publish a versioned `SpiderTestingPlan.md` for each assessment and show it in the dashboard.
- Pause/resume/cancel; cancellation generates a partial report. Scope and configured budgets cannot change after start.
- After a restart, interrupted work awaits the user's decision. Missing tools disable their checks.
- Daily system-check PDF in `SysCheck`; no dedicated system-health dashboard page.
- Any explicitly authorized target; combined host/origin/path scoping; include subdomains under explicitly authorized domain roots.
- Permit bounded creation and cleanup of test accounts/records where supported.
- Nmap uses recon-derived information; both Nuclei and ZAP contribute and their results are correlated.
- SQLmap escalation is automatic when applicable and permitted by the assessment policy.
- ZIP-only SAST input. Extract and inspect inside a sandbox; do not copy untrusted source into the agent or repository environment.
- Initial SAST languages: JavaScript/Node.js, PHP, and Python.
- Supervisor controls workflow proposals; deterministic policy remains authoritative.
- Static findings stay static without separate dynamic verification. Use CVSS and numerical confidence. Users cannot manually change finding severity/status.
- Group findings by vulnerability type while preserving distinct affected locations and evidence.
- Retain sanitized evidence only. Export PDF and HTML.
- English-only dashboard with a hacking-inspired visual theme; screenshots and HTTP evidence supported.

Interview ambiguity resolved: the second answer numbered 62 means ZIP ingestion (original question 61); the first specifies languages. Answer 57 means users may explicitly request tests of otherwise unsupported categories, but requests do not create nonexistent implementations. No automated confirmation is permitted for categories without an implemented verifier.

## 4. Chosen defaults

These decisions fill unanswered questions and may be edited before implementation:

1. Projects group assessments of the same application. Each account owns its projects; invited-user registration only, no public self-registration or collaborative organizations initially.
2. Default deployment hosts frontend, API, workers, PostgreSQL, and Redis through Docker Compose on the owner's machine, behind HTTPS with a reverse proxy and optionally a tunnel. Ollama stays on the host. External frontend hosting is optional, not required: the owner's hosting preference was ambiguous. Never expose Ollama, database, Redis, or scanner control APIs publicly.
3. One global running assessment by default due to unknown hardware; one per user is additionally enforced. Make global capacity configurable after benchmarking. One global generation slot; embeddings also use coordinated admission control.
4. Starting requires project, assessment mode, target/source, explicit authorization attestation, and DAST scope. Store the exact authorization and scope snapshot. Attestation is a product record, not independently verified legal permission.
5. A visible, isolated remote browser supports manual auth; normal automation stays headless. Plain login, bearer tokens, imported cookies, HTTP Basic, and manual OAuth/MFA sessions are supported. Multiple identities are supported for access-control checks.
6. Credentials last only for the assessment, encrypted while held, then deleted. No persistent credential-saving feature initially.
7. No approval for ordinary authorized scanner execution in managed sandboxes. Request approval before required interaction with the user's host shell, local files/devices outside declared inputs, manual login, or policy-gated operations. Never interpret approval as unlimited host access.
8. Bundled curated RAG/rules plus administrator-triggered or daily update checks. Updates are validated and versioned, not silently activated during an assessment. Routine scans may use installed snapshots offline; dynamic CVE freshness is disclosed.
9. Reserve analysis/reporting capacity after testing budgets expire. Limits are conservative starting defaults, tuned by measured hardware and target tolerance, never described as the machine's unrestricted maximum.
10. English is the sole application language for the frontend, reports, agent prompts and generated narratives, notifications, errors, documentation, and application-owned messages. Use LTR layout without localization or language selection. Technical identifiers, original source code, and sanitized evidence remain unchanged.

## 5. User flows and business logic

### Projects and assessments

A user creates a project and starts SAST, DAST, or combined assessment. A combined assessment contains two child runs under one immutable configuration snapshot. Child failures do not discard the other's results. Correlation never upgrades a static finding to dynamically confirmed merely because its category matches a DAST finding.

Rerun clones configuration into a new assessment, asks for authorization renewal and authentication secrets, and records versions. Comparisons are meaningful only for compatible target/source/configuration. Use new, recurring, resolved, and not-reobserved labels; a missing finding is not resolved if relevant coverage failed or changed.

### Queue and lifecycle

States: draft → validating → queued → running ↔ pausing/paused; running → finalizing → completed or completed_with_limitations. Any active state may lead to cancelling → cancelled, failed, or interrupted. Authentication/approval uses waiting_input with a recorded return state. Cancellation and budget exhaustion both finalize partial artifacts. Infrastructure failures may prevent immediate report production; retry finalization after recovery.

The global queue uses oldest eligible job first while enforcing per-user limits. Waiting-input and paused assessments release execution capacity. Use leases so a dead worker cannot leave a slot permanently occupied. Resume enters the queue; do not immediately take another user's slot.

### Testing plan

Generate the initial plan before active tests, and save successive versions when the Supervisor adapts it. Include target/scope, selected identities by label, proposed capabilities, exclusions, budgets, permitted effects, assumptions, and reasons. Show the latest plan and execution deviations. Do not include secrets or executable arbitrary shell instructions. The plan is explanatory, not authority to bypass policy.

### Assessment outcomes

Differentiate no vulnerability found from not tested. A confirmed finding requires an appropriate deterministic verifier and captured evidence. Failure to confirm is inconclusive unless explicit evidence supports a false-positive classification. No risk score may imply full coverage.

## 6. Initial operating limits

All are configuration defaults, not fixed product truths. Admission checks estimate storage/memory and reject unsafe resource allocations before launch.

- Global active assessments: 1; active assessments per user: 1; generation requests: 1.
- Active testing deadline: 60 minutes; separate finalization allowance: 15 minutes. Waiting for input does not consume active time. Resource-exhaustion hard stops still apply.
- LLM calls: 100 total, including retries; reserve 20 for analysis/remediation/reporting. Per-decision schema retries: 2; graph decisions: 80; verification revisits per hypothesis: 3.
- HTTP rate per target origin: 2 requests/second, burst 4, concurrency 2; total target HTTP requests: 5,000, including scanner traffic. Respect Retry-After with a bounded backoff. Scanners must use the enforcement proxy or be disabled if they cannot honor scope/budgets.
- Crawl depth: 4; unique pages: 300; tool invocation timeout: 5 minutes, with an explicitly registered longer bound where necessary.
- ZIP: 100 MiB compressed, 500 MiB extracted, 20,000 files, maximum individual file 20 MiB, compression ratio 100:1. Reject nested archives initially.
- Retention: uploaded source 24 hours after completion, sanitized artifacts/reports 30 days, audit metadata 90 days. Allow earlier project deletion; backups expire under the documented backup policy. Secrets deleted on terminal state; paused sessions expire after 24 hours.

## 7. Delivery milestones

Each milestone includes implementation, meaningful verification, migration notes, and a runnable demonstration. Full release requires all milestones.

### M0 — Repository and hardware baseline

Inventory existing code without disclosing secrets. Record CPU/RAM/GPU/storage and tool availability. Benchmark available Ollama candidates using structured selection/classification tasks with fixed labels. Record latency, memory, schema validity, semantic accuracy, model version, and context settings. Choose the model empirically; do not hardcode Dolphin as a requirement. Establish dependency locks and local development setup.

### M1 — Secure platform foundation

Implement accounts, invitation flow, sessions, ownership checks, projects, database migrations, persistent queue/leases, state machine, budgets, encrypted temporary secrets, audit records, local Ollama adapter, global inference admission, and immutable config snapshots. Verify cross-account access denial and restart-to-interrupted behavior.

### M2 — Complete vertical slice

Authorized scope → HTTP baseline/header check → captured sanitized evidence → deterministic verifier → finding → analysis → PDF/HTML → dashboard. Include `SpiderTestingPlan.md`, cancellation, partial reporting, and live reconnect. This is the first working pipeline, not the final scope.

### M3 — Recon and sessions

Integrate HTTPX, Katana, Playwright, BeautifulSoup, Wappalyzer adapter, OpenAPI, ZAP passive, and Nmap. Implement strict scoping/egress, session isolation, manual browser auth, multiple identities, API input normalization, and attack-surface output. Verify arbitrary in-scope application support without Juice Shop-specific login assumptions.

### M4 — DAST capabilities and verifiers

Implement headers, transport, cookie/session flags, verbose errors, bounded SQLi plus SQLmap escalation, browser-verified XSS, role-aware access control, vulnerable-component matching, curated Nuclei and ZAP active. Include a controlled callback service for SSRF checks. Add explicit coverage records and user-requested hypothesis handling for design, integrity, and logging categories; implement supported specific checks, never generic claims of complete automatic coverage. Exercise create/cleanup behavior and orphan cleanup records.

### M5 — SAST and combined analysis

Implement isolated ZIP intake, Python/Node.js/PHP discovery, Tree-sitter, Semgrep, Bandit where applicable, Gitleaks, Trivy, normalized source findings, contextual AI review, evidence-backed false-positive handling, secure snippets and downloadable patches. Do not execute source, install project dependencies, or apply fixes. Implement combined correlation, reruns, and coverage-aware comparisons.

### M6 — RAG, remediation, and reports

Ingest versioned OWASP WSTG, Cheat Sheets, Top 10 taxonomy and relevant CWE sources with attribution. Add Nomic embeddings/Chroma retrieval, citations, safe ingestion, and retrieval evaluation. Pin a classification taxonomy version and explicitly map other versions. Implement validated CVSS vectors, confidence semantics, English-only report templates, sanitization checks, and HTML/PDF parity.

### M7 — Dashboard, internet deployment, and operations

Finish all views, English-only LTR layout, accessible dark terminal-inspired theme, live events, auth/approval dialogs, evidence viewer, plans, queue controls, comparisons, and exports. Deploy through HTTPS with private internal services, origin restrictions, login throttling and backup/restore instructions. Generate daily system-check PDFs; verify user and admin access separation.

### M8 — Release evaluation

Run pinned Juice Shop tests, purpose-built vulnerable/safe fixtures, SAST fixtures in all three languages, multi-user isolation, cancellation, restart, scope escape, scanner egress, secret redaction, ZIP attacks, browser auth, tool failure, update rollback, and report checks. Compare tools-only versus AI-assisted runs on the same targets, configurations, and budgets. Publish measured precision/recall for labeled supported cases, coverage, runtime, selection accuracy, and limitations. Do not equate Juice Shop challenge completion with complete ground truth.

## 8. Definition of done

All listed tools have working adapters and meaningful tested use cases; supported capabilities have verifiers and evidence links; unsupported coverage is explicit. Both modes and combined mode run end-to-end. Multiple users cannot read or influence one another's scans. Internet deployment never exposes inference or scanner APIs. Cancellation/recovery preserve truthful results. English-only views and reports render correctly; application-owned text and generated narratives are in English. No placeholder is described as functioning. Provide setup, operations, threat-model, evaluation, and administrator documentation.
