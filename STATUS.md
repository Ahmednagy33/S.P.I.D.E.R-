# Implementation Status & Integration Matrix

Last updated: 2026-12-04.
- Automated backend suite: `cd backend && /tmp/v/bin/python -m pytest -q` -> **52 passed**.
- Tools-Only vs AI-Assisted M8 Benchmark: `cd backend && /tmp/v/bin/python -m app.evaluation` -> **verified** (Recall `1.000`, DAST Precision `1.000`, SAST Precision `0.667` tools-only vs `1.000` AI-assisted).
- Frontend TypeScript + Vite production build: `cd frontend && npm run build` -> **verified**.
- Live PostgreSQL schema migrations: `alembic current` -> **`a38c26c09428 (head)`** (8 migrations applied on PostgreSQL 16).

## Capability & Integration Matrix

| Component / Capability | Status | Verification Evidence | Notes / Runtime Prerequisites |
|---|---|---|---|
| Auth, Argon2id, HttpOnly Sessions, CSRF, Invites, Redis/Memory Login Throttle | Implemented & Tested | `tests/test_auth.py` | Cross-tenant lookups return `404` across all resources |
| Projects, Assessments, Optimistic Lock State Machine, Audit & Events | Implemented & Tested | `tests/test_assess.py` | 8 Alembic migrations up to `a38c26c09428` |
| Lease Queue, Per-User & Global Admission, Redis Wake-Up, Heartbeat, Restart->Interrupted | Implemented & Tested | `tests/test_worker.py` | Bounded child PGID & container kill on cancel |
| Redaction Pipeline (JSON leaf-aware) & `0600` Sanitized Evidence Store | Implemented & Tested | `tests/test_tools.py` | Fails closed on redaction error without storing raw bytes |
| Hostile ZIP Intake & Streaming Quota Extraction | Implemented & Tested | `tests/test_zip_llm.py` | Blocks traversal, symlinks, zip bombs, nested archives, case collisions |
| Encrypted Temporary Scan Identities & Origin-Scoped Secret Release | Implemented & Tested | `tests/test_dast_extended.py` | Fernet-encrypted; wiped automatically on terminal state |
| Scope Validator & DNS-Pinning Egress Proxy + Request Budgets | Implemented & Tested | `tests/test_egress.py` | Tested against live local HTTP server |
| Docker Hardened Sandbox (`spider-egress` internal net / `--network none`) | Implemented & Smoke-Tested | `tests/test_sandbox.py`, `docker/` | Dockerfiles & pinned tags in `docker/build.sh` for all CLI templates |
| Recon: `httpx_probe`, `bs4_static`, `wappalyzer`, `openapi` | Implemented & Tested | `tests/test_recon.py` | Built-in Python; runs out of the box |
| Recon: `katana`, `nmap` | Implemented & Smoke-Tested | `tests/test_recon.py` + Docker smoke test | Runs via Docker sandbox when `SANDBOX_ENABLED=true` |
| Recon: `playwright`, `zap_passive` | Implemented (Adapter + Parse) | `tests/test_recon.py` | Requires Playwright Chromium / ZAP daemon at runtime; records explicit coverage gap when absent |
| DAST: Security Headers, Cookie Flags, Verbose Errors, TLS/Transport, SRI | Implemented & Tested | `tests/test_dast.py` | Verified via 2-capture repeatability + negative control |
| DAST: Boolean-Differential SQLi, Reflection+Browser XSS, IDOR, SSRF Callback, Proven Components | Implemented & Tested | `tests/test_dast_extended.py` | Reflection-only XSS and unproven component versions stay `Inconclusive` |
| DAST: Bounded SQLmap, Curated Nuclei, ZAP Active, Cleanup Ledger | Implemented & Tested | `tests/test_dast_extended.py` | Both Nuclei & ZAP scheduled by policy; honest coverage recorded when CLI absent |
| SAST: Tree-sitter AST (Python, JS/Node, PHP) Sinks + Route Mapping | Implemented & Tested | `tests/test_sast_correlator.py` | Native wheels installed; static findings strictly stay `Static Finding` |
| SAST: Semgrep, Bandit (Python-only), Gitleaks, Trivy (`--offline-scan`) | Implemented (Adapter + Sandbox) | `tests/test_sast_correlator.py`, `docker/` | Runs with `--network none` and `:ro` mount when sandbox images are built |
| Cross-Mode SAST <-> DAST Route-to-Handler Correlation | Implemented & Tested | `tests/test_sast_correlator.py` | Never upgrades static findings without dynamic verifier |
| Assessment Reruns & Coverage-Aware Comparisons (`new`/`recurring`/`resolved`/`not_reobserved`) | Implemented & Tested | `tests/test_sast_correlator.py` | Distinguishes `resolved` from `not_reobserved` when a detector errors |
| Curated OWASP/CWE RAG (ChromaDB + Ollama/Lexical) + 7 Runtime Agents + LangGraph Checkpoints & Revisits | Implemented & Tested | `tests/test_agents_rag.py` | Persists `Run.checkpoint` & `Hypothesis` rows; up to 3 bounded revisits; rejects prompt injection |
| Tools-Only vs AI-Assisted M8 Evaluation Harness & Fixtures | Implemented & Tested | `tests/test_evaluation.py`, `fixtures/` | Reproducible via `python -m app.evaluation` |
| Deterministic + AI-Enriched Reports (Static CSP HTML + ReportLab PDF) | Implemented & Tested | `tests/test_dast.py` | English-only LTR; partial-run banner when cancelled/interrupted |
| Authenticated WebSocket Live Stream (`?after=<seq>` replay) | Implemented & Tested | `tests/test_ws_ops.py` | Disconnect never cancels assessment |
| Daily `SysCheck` PDF (`03:00 Africa/Cairo`) & Retention Cleanup Worker | Implemented & Tested | `tests/test_ws_ops.py` | Admin-only `/api/v1/admin/syschecks`; zero public health screen |
| English-only React + TypeScript Terminal Console | Implemented & Built | `frontend/dist` (`npm run build`) | Covers auth/invites, identities, hypotheses, input/approval dialogs, live console, plans, findings, evidence, comparisons, admin SysChecks |
| Threat Model, Operations & Evaluation Docs | Completed | `docs/THREAT_MODEL.md`, `docs/OPERATIONS.md`, `docs/EVALUATION.md` | Includes setup, HTTPS reverse proxy, encrypted backup/restore, and coverage disclosures |

## Known Hardware / Environment Disclosures
1. **Local Ollama Service**: `/usr/local/bin/ollama` is installed on the host, but `ollama serve` is not currently active (and host NVML reported driver/library mismatch `580.196`). Start `ollama serve` and pull your chosen chat + embedding models (`ollama pull llama3.1:8b` and `ollama pull nomic-embed-text`) to switch runtime inference from deterministic fallback to live LLM generation.
2. **Optional Heavy Scanner Images**: Core sandbox images (`spider/nmap:1`, `spider/katana:1`) are built locally; run `./docker/build.sh` (without `--core-only`) when you want to pull/build the remaining heavy images (`nuclei`, `sqlmap`, `semgrep`, `bandit`, `gitleaks`, `trivy`).
3. **HTTPS `CONNECT` Path Visibility**: Forward proxy `CONNECT` tunnels validate destination host, port, IP pinning, and request budgets, while HTTPS path exclusions rely on adapter pre-filtering and scanner flags.

## Generic targets and local web fixtures
- SQL parser-error-only indicators now remain Inconclusive; repeat/control verifier v2 requires boolean differential proof for the built-in SQLi adapter. Regression tests added.
- Preserved discovered query parameter names in DAST target construction and existing query parameters during probes.
- Dashboard scope help and explicit local lab host field added; frontend production build passed.
- `vuln code` contains Python/Flask/SQLite, JavaScript/Node and PHP/SQLite apps, safe controls, Docker Compose and instructions.
- All three containers started; live checks passed on ports 3101/3102/3103, including SQL injection vs parameterized controls and reflected vs escaped HTML.
- Full baseline suite: 52 passed before added regression; targeted DAST suite after changes: 15 passed.
- Llama retained. Bounded context/output and configurable minimum request timeout added for CPU inference. Live Llama validation still pending while Ollama loads/warms the model. Do not describe full AI evaluation as completed.
- Source changes have not yet been rolled into the main SPIDER containers; local fixture containers are running.

- Live Llama structured Supervisor call succeeded: ai_used=True, next=recon, one attempt, 60.61s. Full multi-stage evaluation remains pending.

## Juice Shop results loading fix
- Completed assessment 0347f7d2-f5c5-47b4-a409-12c80d44656f had findings, but the stale API returned 405 for hypotheses, rejecting frontend Promise.all.
- Updated running API source, restarted it, rebuilt/deployed frontend, and made optional hypothesis loading independent of findings.
- Authenticated checks: hypotheses, findings, coverage, HTML and PDF exports all returned 200. Latest findings: three confirmed categories, SQLi inconclusive.
- Runtime source copies are applied; rebuilding backend images from current source is still required for durable deployment parity.

## Findings presentation — 2026-12-05
- Replaced dense technical finding cards with plain descriptions, per-location status, collapsible paths, remediation and optional technical evidence/scoring. Deduplicates identical displayed instances and omits rejected instances from the main list.
- Built-in SQLi and XSS adapters now preserve exact sanitized probes in location.probe through the evidence/verifier pipeline. Only confirmed instances label them verified; old records explicitly say payload unavailable.
- Frontend build passed; 16 targeted DAST tests passed, including sent-payload/proof persistence. Deployed frontend assets and worker adapter to running containers; worker restarted with no active jobs.
- Full immutable image rebuild remains outstanding; source changes are saved.

## Coverage audit — 2026-12-05
- Earlier audit: runtime worker lacked Playwright, nuclei, sqlmap, and a ZAP daemon. See the newer scanner integration section for the current state. Katana and Nmap still need separate sandbox/runtime verification.
- First testing pass now includes every registered capability (permissions still enforced); AI may prioritize/revisit but cannot omit baseline categories.
- Reflected XSS adapter explicitly records DOM/stored/POST limitations; no_indicator is not full XSS coverage.
- Controlled ToolMissing identifiers now appear in coverage reasons; arbitrary error messages remain suppressed.
- 16 targeted workflow/DAST/tool tests passed; worker updated and restarted with no active jobs. Browser DOM/stored XSS implementation and scanner installation remain outstanding.

## Scanner integration — 2026-12-05
- Added loopback ZAP 2.16.1 daemon with a random API key, fresh serialized sessions, a per-assessment egress proxy, scan completion polling, and a curated active policy (XSS/SQLi). ZAP callbacks are reconfigured to loopback at startup. Active findings include ZAP's actual `attack` field.
- Added a private, authenticated Nuclei/SQLmap runner with a fixed tool allowlist, scope validation, resource limits, no host mounts, and explicit proxy routing. Nuclei 3.3.6 uses only the bundled reviewed templates and disables updates, external callbacks, and redirects. SQLmap 1.10.12 uses bounded BE proof and preserves the tested GET query and extracted payload. Failed processes and timeouts are coverage errors.
- Live lab checks: ZAP identified reflected XSS on Flask `/echo` with an attack payload and zero active findings on `/safe`; Nuclei identified missing CSP on HTML `/echo` and zero on JSON `/safe`; SQLmap identified SQLi on `/search?q=Apple` with a payload and zero on parameterized `/safe?q=Apple`. Egress proxy request counts were nonzero for every scan. Tests: 61 backend tests passed after scanner changes; frontend build passed.
- The local Ollama service is managed by `spider-ollama.service`, bound to `127.0.0.1:11434`; `.env` still selects the owner's Llama model. Browser-enabled worker image could not be completed because the Playwright wheel download stalled; the running worker has no Playwright. The required three scanner tools passed the integrated smoke test (6/6 cases, 111 scoped proxy requests). Browser-backed XSS coverage remains unavailable until that dependency is installed and verified.
