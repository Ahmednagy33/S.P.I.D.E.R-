# Checkpoint — Handoff for Next Model (Juice Shop Live Run & UI Refinements)

Last updated: `2026-12-04T22:54:00+02:00`

## 1. What Was Just Completed & Verified
1. **Upgraded 7-Agent LangGraph Workflow & Checkpoints** (`backend/app/agents/contracts.py`, `backend/app/workflows/runner.py`, `backend/app/models_assess.py`):
   - Added `Run.checkpoint` (PostgreSQL state persistence after every node) and `Hypothesis` table (`alembic` revision `a38c26c09428`, applied to live PostgreSQL `head`).
   - Added bounded `revisit_testing` loop (`MAX_TESTING_REVISITS = 3`), SAST contextual AI false-positive review (`run_sast_review_agent`), and schema-retry budget accounting (`last_attempts`).
   - Fixed `Assessment.config` immutability bug in `backend/app/tools.py` & `backend/app/dast/stage.py` by passing transient ORM objects via `runtime_ctx` instead of mutating `a.config`.
2. **Redis Wake-up & Cross-Process Throttle** (`backend/app/security.py`, `backend/app/worker.py`):
   - Wired Redis `LPUSH`/`BLPOP` wake-up and Redis-backed login rate limiting with automatic in-memory fallback.
3. **ChromaDB Persistence, Sandbox Dockerfiles, Fixtures & Handoff Docs**:
   - Added persistent ChromaDB collection indexing in `backend/app/rag.py`.
   - Added `docker/bandit/Dockerfile`, `docker/semgrep/Dockerfile`, `docker/sqlmap/Dockerfile`, and pinned tags in `docker/build.sh`.
   - Upgraded `frontend/src/App.tsx` (identities, hypotheses, input/approval banner, admin `SysCheck` PDF downloads) — `npm run build` passed.
   - Created `fixtures/` and `docs/THREAT_MODEL.md`, `docs/OPERATIONS.md`, `docs/EVALUATION.md`, plus `backend/app/evaluation.py` (`52 passed` in `pytest -q`).

## 2. Live Environment State Right Now (Ready for Juice Shop Scan!)
- **OWASP Juice Shop is ALREADY pulled and running**:
  - Container name: `spider-juiceshop` (`bkimminich/juice-shop:latest`), listening on **`http://127.0.0.1:3000`**.
- **Local Ollama (`ollama serve`) is ALREADY running on `127.0.0.1:11434`**:
  - Installed local models (`ollama list`):
    - `qwen2.5:3b-instruct` (`1.9 GB` — recommended for `OLLAMA_MODEL` on this 14 GiB RAM host)
    - `dolphinlabs/llama3.2-3b-uncensored:latest` (`3.4 GB`)
- **Docker Compose stack (`spider2-*`)**:
  - `spider2-postgres-1` (`127.0.0.1:5432`, migrated to `a38c26c09428 (head)`) and `spider2-redis-1` (`127.0.0.1:6379`) are healthy.
  - **Important**: `spider2-api-1` and `spider2-worker-1` are still running the *older* container image built before the `runtime_ctx` fix (`spider2-worker-1` exited earlier on the old `Asset is not JSON serializable` error). Rebuild/restart `api`, `worker`, `ops`, and `frontend` (`docker compose up -d --build`) OR run the worker locally with `/tmp/v/bin/python` against `127.0.0.1:5432` + `127.0.0.1:11434` (`OLLAMA_MODEL=qwen2.5:3b-instruct`).

## 3. Exact Next Steps for the Incoming Model
1. **Make SPA/Juice Shop Recon & SQLite Error Signatures Shine Before Running the Scan**:
   - Juice Shop (`http://127.0.0.1:3000`) is an Angular SPA (`/` loads JS bundles like `main.js`, while API routes are `/rest/products/search?q=`, `/api/...`, `/ftp`, `/metrics`).
   - Enhance `bs4_static` in `backend/app/recon/adapters.py` to extract same-origin `/rest/...`, `/api/...`, `/ftp`, `/metrics` routes from `<script src="...">` JS bundles so recon discovers Juice Shop's REST attack surface even without Playwright Chromium installed.
   - Add `SQLITE_ERROR` and `SequelizeDatabaseError` to `ERR_SIGNATURES` in `backend/app/dast/checks.py` and `check_sqli` in `backend/app/dast/extended.py` (plus single-quote probe `1'` and wildcard CORS `Access-Control-Allow-Origin: *` check in `check_headers`), and add `db.rollback()` inside `except Exception:` in `backend/app/worker.py`.
2. **Run Full Agentic DAST Assessment Against Live Juice Shop (`http://127.0.0.1:3000`)**:
   - Set `OLLAMA_MODEL=qwen2.5:3b-instruct` and include `allow_lab_private=["127.0.0.1"]` in the assessment `Scope`.
   - Execute the full LangGraph workflow (`recon -> testing -> analysis -> remediation -> reporting`) against `http://127.0.0.1:3000`, export the generated **HTML** and **PDF** reports, and show the user the confirmed vulnerabilities found on Juice Shop.
3. **Apply User's Upcoming Frontend UI Adjustments**:
   - Once the Juice Shop report is verified and shown, ask the user for the UI modifications they mentioned wanting to make.

## Latest continuation
- Resumed assessment `863b5b23-b141-45d8-8cbf-d6e60e240f19` and exported HTML/PDF under `reports/863b5b23-b141-45d8-8cbf-d6e60e240f19/`.
- Report explicitly records AI stages unavailable/skipped. This is NOT a completed live Llama evaluation.
- Deterministic pipeline labels security headers, verbose errors, HTTP transport and SQL injection Confirmed. SQLi adapter currently accepts parser errors alone; independently review this confirmation before using it as verified SQLi evidence.
- `.env` selects `dolphinlabs/llama3.2-3b-uncensored:latest` as requested. Do not switch to Qwen.
- Next: fresh Llama-enabled evaluation with service available before starting; strengthen SQLi proof to require boolean differential evidence rather than parser-error-only confirmation; verify all report pages.
