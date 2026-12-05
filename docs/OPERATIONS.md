# SPIDER Operations, Deployment & Recovery Guide

## 1. Environment Configuration Reference (`.env`)

| Variable | Default / Placeholder | Purpose |
|---|---|---|
| `POSTGRES_PASSWORD` | `change-me` | PostgreSQL service password |
| `DATABASE_URL` | `postgresql://spider:...@postgres:5432/spider` | SQLAlchemy / Alembic database DSN |
| `REDIS_URL` | `redis://redis:6379/0` | Optional Redis wake-up signal & cross-process login rate limiter |
| `SECRET_KEY` | *(32+ random bytes)* | Derives Fernet key for temporary `ScanIdentity` secret encryption |
| `ALLOWED_ORIGINS` | `http://localhost:5173` | Exact comma-separated CORS & WebSocket origin allowlist (never `*`) |
| `COOKIE_SECURE` | `true` | Set `true` behind HTTPS reverse proxy; `false` only for loopback HTTP testing |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Private local Ollama endpoint (never exposed publicly) |
| `OLLAMA_MODEL` | `dolphinlabs/llama3.2-3b-uncensored:latest` | Local Llama chat/structured-output model used in this lab |
| `OLLAMA_EMBED_MODEL` | `nomic-embed-text` | Local embedding model for OWASP/CWE RAG |
| `INFERENCE_LOCK` | `/var/lib/spider/inference.lock` | Cross-process `flock` file serializing single-GPU/CPU Ollama calls |
| `SANDBOX_ENABLED` | `false` | Run CLI scanners inside hardened non-root Docker sandboxes |
| `EGRESS_PROXY` | `false` | Route scanner HTTP/HTTPS traffic through DNS-pinning `EgressProxy` |
| `ZAP_API_KEY` | *(64 hex characters)* | Private ZAP API authentication; generate a unique random value |
| `SCANNER_API_KEY` | *(64 hex characters)* | Private Nuclei/SQLmap runner authentication; generate a unique random value |
| `SCANNER_URL` | `http://127.0.0.1:8091` | Worker connection to the private runner |
| `CHROMA_DIR` | `/var/lib/spider/chroma` | Persistent ChromaDB directory for OWASP/CWE vector index |
| `SYSCHECK_DIR` | `/var/lib/spider/SysCheck` | Output root for daily `SysCheck/YYYY-MM-DD/system-check-*.pdf` |

## 2. Production HTTPS Deployment Topology
1. Keep `postgres`, `redis`, `api`, `worker`, `ops`, and host `ollama` bound strictly to `127.0.0.1` or internal Compose networks.
2. Terminate TLS 1.2/1.3 in a front reverse proxy (Caddy or Nginx) forwarding HTTPS traffic to `127.0.0.1:8080` (`frontend`), with `COOKIE_SECURE=true` and `ALLOWED_ORIGINS=https://your-domain.example`.
3. Bootstrap the first administrator account:
   ```bash
   python3 scripts/bootstrap_scanner_keys.py
   docker build -t spider2-backend:local backend
   docker compose up -d --build
   docker compose exec api python -m app.create_admin admin@your-domain.example 'StrongAdminPassphrase!'
   ```

## 3. Database Migrations & Rollback
- **Upgrade to latest schema**:
  ```bash
  cd backend && alembic upgrade head
  ```
- **Step-back rollback (one revision)**:
  ```bash
  cd backend && alembic downgrade -1
  ```
- Never run schema downgrades or scanner rule updates while an assessment is in `running` state; pause/cancel active scans first.

## 4. Worker Restart Recovery & Retention Schedule
- **Crash recovery**: On startup, `app.worker.recover()` detects expired job leases, marks orphaned jobs `failed`, and transitions affected `running` assessments to `interrupted` (`reason="worker lost"`). Assessments never silently restart; the owner explicitly chooses **Resume** or **Cancel** in the console.
- **Daily `SysCheck` & Retention (`app.ops`)**:
  - Generates `SysCheck/YYYY-MM-DD/system-check-<HHMMSS>.pdf` idempotently at `>= 03:00 Africa/Cairo` (downloadable only by `admin` users via `/api/v1/admin/syschecks`).
  - Deletes uploaded source ZIPs after **24 hours**, sanitized evidence artifacts after **30 days**, revokes expired sessions, and guarantees terminal assessments have zero retained `ScanIdentity` secrets.

## 5. Encrypted Backups & Restore Verification
Sanitized evidence and assessment metadata remain sensitive tenant records and must be encrypted at rest in backups:
```bash
# Encrypted PostgreSQL + artifact volume backup
docker compose exec -T postgres pg_dump -U spider -Fc spider \
  | gpg --symmetric --cipher-algo AES256 -o spider-db-$(date -u +%F).dump.gpg

# Restore verification into an isolated scratch database
gpg --decrypt spider-db-$(date -u +%F).dump.gpg \
  | docker compose exec -T postgres pg_restore -U spider -d spider_verify --clean --if-exists
```

## Local scanner verification

Start the local fixtures with `docker compose -f "vuln code/compose.yaml" up -d --build`.
Build the base image first, then run `docker compose up -d --build`. ZAP and the
scanner runner listen on host loopback only. The worker starts a fresh per-assessment
egress proxy and passes its address to ZAP, Nuclei and SQLmap. A missing or failed
scanner produces a coverage error, never a clean-scan result. The Nuclei template
set is limited to the reviewed files in `backend/scanners/templates`; add reviewed
templates there before rebuilding. SQLmap runs only with `web_testing` and
`sqli_proof` permissions.

Run `docker compose exec worker python /tmp/verify_scanners.py --tools-only` after copying the
local lab check script with `docker cp scripts/verify_scanners.py
spider2-worker-1:/tmp/verify_scanners.py`. The script tests known vulnerable and
parameterized control routes and prints a concise JSON outcome for each tool.
Omit `--tools-only` after installing and verifying Playwright to include the
headless browser XSS check.
