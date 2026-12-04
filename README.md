# SPIDER — AI-Assisted SAST & DAST Security Assessment Platform

SPIDER is a multi-user, scope-enforced web and source-code security assessment platform combining deterministic security scanners, capability-specific verifiers, and local Ollama + LangGraph reasoning.

## Quick Start (Local Development)

### 1. Backend & Database Setup
```bash
cp .env.example .env
# Start PostgreSQL and Redis (bound to 127.0.0.1)
docker compose up -d postgres redis

cd backend
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Apply database migrations and create the initial administrator account
.venv/bin/alembic upgrade head
.venv/bin/python -m app.create_admin admin@example.com "ChangeThisStrongPassword123!"

# Start API, Lease Worker, and Daily SysCheck/Retention Daemon in separate terminals
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
.venv/bin/python -m app.worker
.venv/bin/python -m app.ops
```

### 2. Optional Hardened Docker Sandbox Setup
```bash
./docker/build.sh
# Set SANDBOX_ENABLED=true and EGRESS_PROXY=true in .env
```

### 3. Frontend Console
```bash
cd frontend
npm install
npm run dev
# Open http://localhost:5173
```

### 4. Running Automated Verification
```bash
cd backend && pytest -q
cd ../frontend && npm run build
```

## Security Architecture Highlights
- **Strict Tenant Isolation**: Owner identity is derived exclusively from HttpOnly server-side sessions (`SameSite=Strict`) + `X-CSRF-Token` validation; cross-account lookups return `404`.
- **Three-Layer Scope & Egress Enforcement**: Pre-execution validation, adapter filtering, and a DNS-pinning forward egress proxy (`backend/app/egress.py`) connected to `--internal` Docker sandboxes (`backend/app/sandbox.py`).
- **Redact Before Storage**: Raw tool outputs and ephemeral tokens are scrubbed in memory (`backend/app/redaction.py`) before touching disk, PostgreSQL, WebSocket events, or LLM prompts.
- **Verifier-Gated Confirmation**: Only deterministic capability verifiers (two independent captures + negative control) can assign `Confirmed`; SAST findings remain `Static Finding`, and AI proposals are schema- and semantically validated (`backend/app/agents/contracts.py`).

## Local Compose deployment

Create `.env` from `.env.example` and replace both placeholder secrets. For the
loopback-only HTTP dashboard, set `COOKIE_SECURE=false` and add
`http://localhost:8080,http://127.0.0.1:8080` to `ALLOWED_ORIGINS`.
Use `COOKIE_SECURE=true` for HTTPS deployments.

```bash
docker compose up -d --build
docker compose exec api python -m app.create_admin admin@example.com 'YOUR_UNIQUE_PASSWORD'
# Dashboard: http://localhost:8080
docker compose ps
docker compose stop
```

The migration service waits for PostgreSQL and applies migrations before API,
worker, and operations services start. Backend dependency versions are fixed in `backend/constraints.txt`, using the
verified test environment. Application containers share evidence
storage and the inference lock. Host Ollama at `127.0.0.1` is not reachable from
inside containers; configure a private reachable endpoint before enabling AI.
The application records AI limitations while that endpoint is unavailable.
