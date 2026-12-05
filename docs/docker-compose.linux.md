# Local Linux showcase networking

The worker uses host networking on Linux so explicitly authorized loopback targets
and host Ollama remain reachable. PostgreSQL, Redis and dashboard ports remain
bound to loopback. This setup is for the local Linux showcase; Docker Desktop
requires host networking enabled or an adapted host gateway configuration.

For Juice Shop enter `http://127.0.0.1:3000` and enter `127.0.0.1` in
**Explicit Local Lab Hosts**. Enable web testing and bounded SQLi proof, then
attest authorization. URL fragments such as `/#/` are browser routes and are not
sent as HTTP paths. Other authorized websites use their own origin and scope.

Missing tools appear as coverage limitations; “full testing” runs supported checks
and does not imply every vulnerability or Juice Shop challenge is covered.
