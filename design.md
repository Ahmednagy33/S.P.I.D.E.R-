# SPIDER — System Design

Version: 1.0 · 28 November 2026 · Implementation companion to `plan1.md`

## 1. Architecture and trust boundaries

```text
Internet browser (English/Arabic)
  → HTTPS reverse proxy / optional tunnel
    → React frontend + FastAPI API
      → PostgreSQL (accounts, projects, state, events, metadata)
      → Redis (job dispatch, notifications, coordination)
      → Worker / LangGraph supervisor workflow
        → host Ollama through private authenticated gateway
        → Chroma knowledge retrieval
        → isolated scanner/browser jobs through policy executor
          → scope/rate enforcing egress proxy → authorized targets
        → sanitized artifact store
      → report and daily health scheduler
```

Default frontend is served with the local deployment. External static hosting can use the same API only through HTTPS, an exact origin allowlist, and properly configured authentication/CSRF controls. Do not expose local Ollama directly to browser code. The host must remain online for assessment execution; remote frontend hosting does not supply local compute.

Compose is for repeatable service packaging. Uploaded code and tools require separate hardened sandboxes; containers alone are not a sufficient hostile-input boundary. Never mount the Docker socket in the API/worker. A narrow local job-launch service accepts registered job templates and validated identifiers, not arbitrary container specs. Prefer rootless execution, read-only images, dropped capabilities, no-new-privileges, seccomp, PID/CPU/RAM/disk quotas, and private per-job volumes. Evaluate a stronger sandbox runtime for hostile archives and browser targets; if isolation prerequisites are absent, fail closed on those jobs.

Internal services bind to private interfaces. API requests never reach tool executables directly. All user-provided content, retrieved documents, scanner text, source comments, and web pages are untrusted data, never instructions to the coding assistant or runtime system.

## 2. Components

- API: auth, ownership checks, configuration validation, uploads, lifecycle commands, artifact downloads, WebSocket transport.
- Scheduler/worker: persistent jobs, leases, recovery, per-user/global admission and orchestration.
- Supervisor: proposes next graph node and bounded plan updates. It cannot execute tools or bypass budgets.
- Tool registry: versioned definitions of schemas, modes, required permissions, applicability, resource limits, network behavior, side effects and parsers.
- Capability registry: vulnerability checks and matching verifier definitions; independent of RAG text.
- Executor: validates canonical requests, authorizes, launches isolated adapters, collects sanitized results and audit events.
- Session manager: encrypted temporary auth/session lifecycle with isolated identities and origin-scoped release of secrets.
- Evidence service: sanitized artifacts, immutable hashes, ownership-aware metadata and downloads.
- Correlator: deterministic identity/dedup rules with AI-assisted proposals requiring validated location mappings.
- Report service: deterministic facts/tables plus validated AI narrative, PDF via ReportLab and sanitized HTML.
- Health scheduler: daily component checks and PDF production, separate from assessment execution.

## 3. Data model

Use UUID primary keys, UTC timestamps, explicit schema versions and migrations. Owner identity is derived from authenticated context, never trusted from request bodies. Put owner/project identifiers on tenant records and verify access at every query and download; add PostgreSQL row-level protection where practical.

Core entities:

- User: email, password hash, role (user/admin), language, active flag. Invite tokens are hashed, single use, expiring.
- Project: owner, name, application identity, source/target defaults. Sharing is not included initially.
- Assessment: owner/project, mode, immutable config, authorization snapshot, status, budgets/usage, versions, timestamps, interruption reason.
- Run: assessment, SAST/DAST mode, graph checkpoint/version, lifecycle, coverage summary.
- Job/Lease: owner/run, eligibility, queue sequence, worker lease/heartbeat, cancellation state.
- Identity: scan-local label/role and encrypted secret reference; no credentials in labels or prompts.
- Asset: normalized origin/path/method, parameter/body schema, discovery provenance, identity visibility.
- Hypothesis/TestExecution: capability/version, target reference, candidate reason, parameters hash, permission decision, counters, outcome.
- Finding: category/type, normalized title, status, numerical confidence, CVSS vector/score/version, CWE/taxonomy mapping, location instances, evidence references, narrative and limitations.
- FindingInstance: concrete file/range or endpoint/method/parameter/identity pair; preserve distinct instances inside type grouping.
- Verification: verifier/version, outcome, structured signals, limitations and captured evidence IDs.
- Evidence: run, kind, artifact type, content hash, sanitized path, producer/tool version, collection time, target identity, redaction version, byte size.
- PlanVersion: run, sequence, sanitized Markdown artifact and structured proposed steps.
- Event/AuditEvent: monotonic run sequence, type, sanitized payload, actor and timestamps.
- Artifact/Report: run/assessment, language, format, version, storage key, retention expiry.
- KnowledgeSnapshot/RuleSnapshot: source URLs/licenses, version/hash, ingestion time, approval/activation state.
- Comparison: compatible baseline/current assessments, coverage qualifications, matched instances and resulting labels.

Raw evidence is not stored permanently. Stream raw tool output through redaction before any durable file, DB record, log, checkpoint or model input. Intermediate raw content may exist only in isolated volatile buffers/tmpfs with bounded lifetime. If safe sanitization fails, retain a redaction-failure record without the raw artifact. Sanitized evidence is still access-controlled.

## 4. State and workflow contracts

Persist graph checkpoints and events in PostgreSQL; Redis is dispatch infrastructure, not the only source of truth. Durable outbox events bridge DB commits and dispatch. On restart mark abandoned leased runs interrupted, terminate orphan jobs, and wait for explicit resume/cancel. Resume revalidates auth, scope, tool/rule versions and remaining budgets; it never repeats non-idempotent actions blindly.

Assessment states and transitions follow `plan1.md`. Child runs have independent progress but share assessment-wide hard budgets and finalization. Use optimistic version checks for lifecycle changes; retries must not start duplicate tools. Idempotency keys protect start/resume/cancel commands.

Shared graph state contains IDs and compact summaries, not raw evidence or credentials. Node-specific write ownership is declared in code. Long-running tool progress emits events independently of LLM calls. Every tool result can update state only after schema/policy validation.

SAST: discovery → SAST reasoning/tool selection → scanners/context review → analysis → remediation → reporting.
DAST: scope validation → auth/baseline → recon → testing → analysis → bounded recon/testing revisit → remediation → reporting.
Combined: execute child runs under resource admission, then correlate and produce consolidated reports. Start sequentially on the default hardware.

## 5. Model and runtime-agent contracts

One provider interface: `generate(schema, messages, deadline, cancellation)`, `embed(texts, deadline)`, `health()`. Record model digest, inference settings and latency. Use constrained output plus Pydantic validation; semantic validation is separate. No free-form tool execution. Supply 3–5 deterministically applicable candidate IDs, not arbitrary shell/URL/payload generation.

Use a process-wide/distributed inference lease rather than only an asyncio lock: multiple worker processes share one Ollama capacity. Coordinate embeddings with generation to avoid unplanned model swapping/memory contention. Support model availability failure without falsely completing AI-dependent stages; deterministic collection may continue and reports disclose missing analysis.

Runtime outputs include decision enum, referenced candidate IDs, concise rationale, evidence IDs, limitations and requested next node. No hidden reasoning trace is requested or persisted. Invalid evidence IDs, unauthorized actions, unavailable tools and fabricated source locations are rejected.

Supervisor selects among valid next nodes; Analysis proposes more context/evidence or finalization. Policy selects the actual transition. Tool failure, repeated state and budget counters terminate loops predictably. Model unavailability uses deterministic fallback scheduling where defined, otherwise marks analysis incomplete.

## 6. Network scope and permissions

Scope consists of explicitly authorized roots/origins, included subdomains for authorized domain roots, allowed schemes/ports, path inclusions and exclusions, and optional network permissions. Including web subdomains does not authorize scanning every resolved IP or neighboring host. Wildcard domain authorization must be explicitly visible in the start form and stored snapshot.

Normalize IDNA/hostnames, ports, paths and URLs. Validate each destination and redirect, including browser subrequests, DNS resolutions, WebSocket connections, callback routes and scanner traffic. Revalidate DNS at connection time; pin validated resolution to prevent rebinding. Deny cloud metadata, loopback, link-local, management and internal service destinations unless an explicit lab target policy permits the exact destination. Juice Shop's private address is an explicit lab exception, not a blanket internal-network exemption. Block cross-origin auth header/cookie leakage.

Use separate capability flags for web testing, record creation, account creation, bounded SQLi proof, network discovery and callback testing. Nmap automatically derives a bounded host/service plan from recon only within authorized network scope. No unrestricted `-A`/all-port/aggressive defaults merely because recon discovered an address. Excluded destructive routes take precedence. Ordinary authorized tools run automatically; host interaction and unsupported side effects enter a recorded approval state.

Network budgets apply across adapters through a shared enforcement proxy. Tools unable to route through it require equivalent independently verified enforcement or remain disabled. Nmap uses a separate destination/packet-rate policy and sandbox network boundary.

## 7. Recon, authentication, and DAST

Recon tools contribute observations with provenance, then normalized assets merge their results; useful overlap is permitted. HTTPX establishes baseline, Katana breadth, Playwright rendered routes/network calls, BeautifulSoup static structure, Wappalyzer technology evidence, OpenAPI documented schemas, ZAP passive observations, Nmap scoped network services. Do not require success from every tool to continue.

Support REST JSON bodies and user-uploaded OpenAPI specs. Treat docs as untrusted and scope-check every server URL. Avoid crawling logout/destructive controls. Fingerprinting without a proven version cannot confirm a vulnerable component.

Auth setup offers automatic discovery or explicit user configuration. Forms use bounded deterministic interaction. Successful auth requires configured protected-resource probes or multiple reliable indicators; 200, redirect, or cookie presence alone is insufficient. Manual OAuth/MFA uses a per-scan, isolated visible browser streamed through an authenticated short-lived session; users perform provider interactions manually. Scanner egress remains separately scoped. Normal crawling remains headless.

Multiple identities have separate browser contexts, HTTP sessions and credential jars. IDOR requires declared roles/resource ownership and controlled cross-identity requests. If assumptions are unavailable, mark applicability/verification limitations instead of guessing. Retry an expired session once where safe; otherwise request input, then continue public checks if the user skips.

Capabilities include headers, TLS/transport, cookies/session configuration, verbose errors, SQLi, XSS, access control, component checks, SSRF and curated signature/behavioral checks. Nuclei and ZAP both run when applicable, regardless of whether the other finds something. SQLmap runs automatically only for a qualifying hypothesis and constrained proof: no bulk extraction, host takeover, file writes or destructive options. SQLi evidence requires repeatable controlled comparisons, not generic errors alone. XSS confirmation requires execution evidence in an isolated browser, not reflection alone. SSRF uses a controlled per-test callback token and distinguishes target callbacks from scanner requests; redact tokens in persisted artifacts.

For insecure design, integrity and logging, implement explicit observable checks and user-supplied hypotheses, with manual/inconclusive results for properties that cannot be established externally. Maintain a coverage matrix, not invented all-category verification.

Created accounts/records are tagged when feasible, bounded, and entered in a cleanup ledger. Cleanup is separately scoped, idempotent and audited. Failure records remaining objects and remediation; cancellation does not erase cleanup obligations.

## 8. ZIP-only SAST isolation

Upload streams into quarantine outside application/repository directories. Inspect inside an isolated intake job before extraction. Reject absolute paths, traversal, symlinks/hardlinks, devices, encrypted archives, nested archives, duplicate/case-colliding entries and quota violations. Enforce limits during streaming extraction, not just archive-header inspection. Never trust MIME/extension alone.

Extract into a disposable per-run volume inaccessible to the coding assistant environment. Run scanners there with no network or source execution, read-only source mounts, pinned rule sets and strict output quotas. Do not run package scripts, install dependencies or honor project configuration that executes commands. Source remains in sandbox; only bounded, sanitized text snippets and normalized results cross the boundary. Never copy the tree into the host environment after a superficial check.

Tree-sitter extracts structure; Semgrep covers supported JS/PHP/Python rules; Bandit handles Python; Gitleaks secrets; Trivy lockfile/dependency and configuration analysis. Offline databases may reduce freshness and must be disclosed. AI reviews scanner findings and bounded selected high-risk files; it cannot claim exhaustive manual review. Remediation outputs snippets/patches, never automatic application.

## 9. Finding and verification semantics

Check execution outcomes: `indicator_found | no_indicator | error | not_applicable | not_implemented | budget_skipped | cancelled`. Verifier outcomes: `confirmed | rejected | insufficient_evidence | error`. Do not overload “passed.”

Finding statuses: Potential, Confirmed, Static Finding, False Positive, Inconclusive, Not Tested. Coverage records track unexecuted checks rather than generating thousands of Not Tested vulnerability claims. A failed verifier normally produces Inconclusive, not False Positive. False Positive requires a recorded rejection reason/evidence.

Only policy can assign Confirmed after a capability-specific verifier confirms and at least one valid captured artifact exists. Never attach a dynamic-confirmed status to SAST-only evidence. Synthetic demonstrations, if any, are explicitly labeled and excluded from confirmation/scoring evidence.

CVSS: use a pinned supported CVSS version (default 4.0), validated vector parser and deterministic score calculator. Model proposes metric rationale; unavailable metrics are disclosed, not invented. Preserve scanner scores separately. Confidence is 0–100 evidence-confidence, not an uncalibrated probability; use documented signal-based bands and evaluate calibration before probability claims.

Group by canonical vulnerability type for presentation. Deduplicate the same instance using category/type plus normalized location, parameter, method and identity context; never merge every SQLi into one occurrence. Cross-mode correlation needs an explicit route-to-handler/file mapping or other defensible linkage. Preserve static and dynamic subfindings and evidence even in one grouped report entry.

## 10. API, events, and frontend

Versioned REST resources: `/api/v1/auth`, `/projects`, `/assessments`, `/uploads`, `/findings`, `/artifacts`, `/comparisons`. Assessment subresources: `/start`, `/pause`, `/resume`, `/cancel`, `/input`, `/approvals`, `/plan`, `/events`, `/reports`. ZIP upload uses streamed multipart with quotas. Input/approval responses use typed schemas and expiring request IDs tied to user/run; duplicate answers are idempotent.

Authenticated WebSocket `/api/v1/assessments/{id}/live` supports event subscriptions, typed user responses and control messages. REST controls remain available if WebSocket is disconnected. Every event has run ID, sequence, type, timestamp and sanitized data. Reconnect supplies last sequence to replay from PostgreSQL; fall back to a full state snapshot when needed. Disconnect never cancels a scan. No secrets in event URLs or payload history.

Use secure HttpOnly session cookies with rotation, CSRF protection for mutations, exact origin validation, password hashing, login throttles, session revocation and administrator invitations. Browser-based auth and artifact access enforce ownership too. Apply API upload/rate quotas per user and global resource limits. Prevent stored XSS in scanner text, source snippets and Markdown plans. Render downloadable HTML as escaped/static content without scripts or remote resources.

Pages: login/invite; project list/detail; assessment creation; queue/live assessment; testing plan; findings and grouped instances; evidence/source diff; reports; history/comparison; account language/settings. No dedicated system-health screen. Show stage completion, counts and consumed budgets instead of a fabricated total percentage. Dark terminal-inspired green/cyan accents, readable severity colors, keyboard access, Arabic RTL and light-readable report styling. Raw sanitized logs are available behind a detail toggle.

## 11. Reports, RAG, and operations

Report facts/tables/coverage are generated deterministically from validated records. AI writes attributed descriptions, executive narrative and remediation; validate every finding/evidence reference. PDF/HTML include scope, authorization summary without secrets, versions, methodology, CVSS, confidence, status, locations, captured evidence, limitations, coverage, cleanup outcomes and partial-run reason. False positives/inconclusive/untested coverage go in separate appendices. Missing AI produces a factual partial report. Arabic PDFs require embedded fonts, shaping and bidi-aware layout verified by rendering.

RAG: one versioned Chroma corpus, metadata filtering by task/language/framework/taxonomy. Start at 400-token section-aware chunks, 60-token overlap and top-4 retrieval; tune using labeled questions. Store source URLs, titles, licenses, source version and chunk IDs. Do not assume every source permits redistribution; verify source terms during ingestion. Retrieved text is non-executable untrusted reference material. Missing guidance yields explicit uncertainty, not invented citations. Corpus updates are staged, tested and activated between scans.

Daily health at 03:00 Africa/Cairo, plus startup availability checks. Store `SysCheck/YYYY-MM-DD/system-check-<timestamp>.pdf` in administrator-only artifact storage and a configured local export directory. Include CPU/RAM/disk, GPU if available, tool/model versions and availability, DB/queue/storage/connectivity, update freshness, backup status and actionable failures. Do not send synthetic attack traffic or expose secrets. Daily jobs are idempotent and catch up once after downtime. User reports disclose disabled tools; administrators get critical failure events through operational logs/notifications, without a dedicated health page.

Retention workers delete expired uploads/artifacts/temporary secrets, clean orphan jobs, and audit cleanup. Encrypted backups and restoration checks are documented; sanitized evidence remains sensitive. Pin images/dependencies/model/rule snapshots, document upgrades, and keep rollback paths. Never update scanner rules during a running assessment.

## 12. Required validation

Test ownership isolation, secret redaction in every persistence path, malicious ZIPs and sandbox egress, DNS/redirect/subdomain boundaries, unauthorized Nmap expansion, budget accounting across scanners, concurrent queue admission, idempotent commands, cancel/pause child-process termination, restart recovery, stale sessions, browser auth isolation, known vulnerable/safe fixtures, cross-mode correlation, coverage-aware comparison, English/Arabic UI and rendered reports. Measure tools-only versus AI-assisted results using the same benchmark snapshots and disclose uncertainty.
