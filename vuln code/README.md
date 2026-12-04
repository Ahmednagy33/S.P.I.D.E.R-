# Web DAST fixtures

These deliberately vulnerable applications contain synthetic data only. Run on loopback for local testing.

```bash
docker compose -f "vuln code/compose.yaml" up -d --build
# Stop after testing:
docker compose -f "vuln code/compose.yaml" down
```

| Language | URL | Vulnerable cases | Safe control |
|---|---|---|---|
| Python / Flask / SQLite | http://127.0.0.1:3101 | `/search?q=Apple` SQL injection, `/echo?text=hello` reflected XSS, error disclosure | `/safe?q=Apple` parameterized SQL |
| JavaScript / Node | http://127.0.0.1:3102 | `/echo?text=hello` reflected XSS, `/api/note?id=1` missing ownership check, insecure cookie | `/safe?text=hello` HTML escaping |
| PHP / SQLite | http://127.0.0.1:3103 | `/search?q=Apple` SQL injection, `/echo?text=hello` reflected XSS, error disclosure | `/safe?q=Apple` parameterized SQL |

All fixtures also omit security headers and serve HTTP. XSS confirmation requires Playwright; reflection alone stays inconclusive. Access-control confirmation requires declared identities and ownership; missing authentication alone is not sufficient proof. Static source can additionally be zipped for SAST; DAST requires a running URL.

In SPIDER create a project, choose DAST, enter one of these URLs, explicitly allow lab host `127.0.0.1`, and attest authorization. Ordinary external authorized targets use their own URL and scope, without the private lab exception. There are no Juice Shop-specific handlers in the scanner.

Build and runtime verification status is recorded in the project STATUS.md. Images require network access on first build.
