# SPIDER Baseline, Coverage Matrix & Release Evaluation (M0 / M8)

## 1. Hardware & Runtime Baseline (M0)
Recorded on the development/deployment host (`2026-12-04`):
- **CPU**: 8 logical cores (`x86_64`)
- **Memory**: 14 GiB total RAM (~2.8 GiB available under desktop load) — directly motivates SPIDER's conservative defaults of `MAX_CONCURRENT_ASSESSMENTS=1`, `max_concurrent_per_user=1`, `512m`–`1024m` sandbox container limits, and a single serialized `inference_lease` slot.
- **GPU / Ollama**: `/usr/local/bin/ollama` installed; NVML driver/library mismatch (`580.196`) noted on host, so local inference runs on CPU until rebooted or connected to an active `ollama serve` daemon. When `ollama serve` is offline, SPIDER automatically degrades to deterministic scheduling and RAG-grounded remediation while setting `ai_incomplete=True` in telemetry and reports.

## 2. Explicit OWASP Top 10 (2021) Coverage Matrix

| Category | SPIDER Coverage | Verification Method & Honest Limitations |
|---|---|---|
| **A01 Broken Access Control** | Supported (IDOR) | Cross-identity replay over declared `owned_paths` + anonymous public-page negative control (`cap_access_control`). Requires `>= 2` configured identities; never guesses ownership |
| **A02 Cryptographic Failures** | Supported | Plain HTTP detection, TLS version (`TLSv1`/`1.1` rejection) & certificate validation (`cap_transport`), plus SAST hardcoded secret detection (`treesitter` / `gitleaks`) |
| **A03 Injection** | Supported | Boolean-differential SQLi (`cap_sqli`) + bounded SQLmap escalation (`cap_sqlmap`), isolated Playwright browser-executed XSS (`cap_xss`), and SAST Python/JS/PHP AST sink & SQL concatenation rules (`treesitter`, `semgrep`, `bandit`) |
| **A04 Insecure Design** | Explicit Manual / Hypothesis | Cannot be proven generically by external scanners; recorded explicitly in `CoverageRecord` (`not_applicable`) and user-supplied hypotheses (`not_implemented` for manual review) |
| **A05 Security Misconfiguration** | Supported | Security headers (`cap_headers`), cookie flags (`cap_cookies`), verbose stack-trace errors with baseline control (`cap_errors`), curated `nuclei` & `zap_active` |
| **A06 Vulnerable Components** | Supported | Proven-version web fingerprinting (`cap_components`; unproven versions remain `Inconclusive`) + SAST lockfile scanning (`trivy --offline-scan`) |
| **A07 Auth & Session Failures** | Supported | Session cookie flags (`HttpOnly`, `Secure`, `SameSite`) and differential protected-resource auth probes (`sessions.verify_authenticated_probe`) |
| **A08 Software & Data Integrity** | Supported (Observable) | Cross-origin script Subresource Integrity (`cap_integrity`) and SAST unsafe deserialization (`loads`/`unserialize`) |
| **A09 Security Logging Failures** | Explicit External Limit | Cannot be confirmed externally without log-sink access; disclosed explicitly in `CoverageRecord` |
| **A10 SSRF** | Supported | Controlled per-test ephemeral callback listener (`cap_ssrf`) distinguishing target backend hits from scanner requests, with callback tokens redacted before persistence |

## 3. Tools-Only vs. AI-Assisted Benchmark (`python -m app.evaluation`)
Reproducible benchmark command:
```bash
cd backend && python -m app.evaluation
```
Evaluates a Combined (SAST + DAST) assessment over multi-language source fixtures (Python, Node.js, PHP + a constant-literal `eval("1 + 1")` false-positive trap in `tests/constant_demo.py`) and a live local HTTP server (vulnerable SQLi, insecure cookies, missing headers + a safe documentation page containing `"Traceback"` as a DAST false-positive trap):

| Mode | LLM Calls | SAST Recall | SAST Precision | DAST Recall | DAST Precision | Key Observation |
|---|---|---|---|---|---|---|
| **Tools-Only (`tools_only=True`)** | `0` | `1.000` | `0.667` (1 FP) | `1.000` | `1.000` | Deterministic baseline control eliminates DAST `Traceback` FP, but static AST flags constant `eval("1 + 1")` in test file |
| **AI-Assisted (`tools_only=False`)** | `21` (within 100 budget) | `1.000` | `1.000` (0 FP) | `1.000` | `1.000` | SAST contextual review downgrades `eval("1 + 1")` with an auditable `Verification` record (`False Positive`), preserving it in the report appendix |

## 4. Running Against OWASP Juice Shop (Authorized Lab Target)
```bash
docker run -d --rm --name spider-juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```
When creating the DAST assessment against a local lab container, specify `http://127.0.0.1:3000` (or its container bridge IP) in `origins` and add `"127.0.0.1"` to `allow_lab_private` in the scope configuration—this exercises SPIDER's explicit lab-exception policy without weakening RFC1918/loopback blocks for general targets.
