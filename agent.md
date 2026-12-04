# SPIDER — Coding Agent Instructions and Runtime Agent Contracts

Version: 1.0 · 28 November 2026

## 1. Start here

This file is an explicit implementation handoff for Codex. It contains repository working instructions and runtime-agent contracts. It is named `agent.md` at the owner's request; do not assume Codex automatically discovers it like `AGENTS.md`. Start the implementation session with: “Read agent.md, design.md and plan1.md, then implement the milestones in order.”

Read `plan1.md` for product behavior and acceptance scope and `design.md` for architecture. The legacy `plan.md` is historical context. Resolve conflicts in favor of explicit owner decisions in `plan1.md`, then architecture contracts; record routine implementation choices in a decision log. Ask only when a missing decision materially changes product behavior, authorization, destructive effects or deployment exposure. Do not ask the owner to repeat settled decisions.

## 2. Repository workflow

1. Inspect existing tracked code, tests and documentation before scaffolding. Inventory what works and retain useful code. Do not assume an empty repository.
2. Do not print `.env`, private keys, credentials, cookies or tokens. Use `.env.example` with placeholders and typed configuration validation.
3. Implement the milestones in `plan1.md` in order. Each milestone must produce runnable, verified behavior. RAG follows the working pipeline.
4. Do not silently reduce scope, replace integrations with mock success, or describe a placeholder as an implemented capability. Maintain a coverage/integration matrix showing implemented, unavailable, disabled, unsupported and tested states.
5. Use meaningful tests at security boundaries and business transitions; avoid tests that simply restate implementation. Run targeted tests after changes and full relevant checks before milestone completion.
6. Pin dependencies and container images, add migrations, document start/stop/setup and provide repeatable fixtures. External tool/model/API details must be checked against installed versions and authoritative documentation during implementation rather than copied blindly from old examples.
7. Keep a concise implementation status file with completed milestones, evidence of checks, known limitations and next tasks. Never claim unexecuted checks passed.
8. Preserve unrelated changes. Do not overwrite the original `plan.md`, delete existing data, rotate credentials, expose services publicly or publish a deployment without the appropriate explicit authorization.

## 3. Non-negotiable implementation constraints

- The UI is internet accessible; multi-user ownership checks apply to every API, job, browser session, artifact, report and event stream.
- Local Ollama remains private. Frontend code must never contact it directly or receive a model-server secret.
- A persistent queue and cross-process leases enforce one running assessment per user, default one globally, and one shared generation slot. An in-process lock alone is insufficient.
- Deterministic scope/permission/budget enforcement surrounds all tool activity, including scanner internals, redirects, browser requests and DNS resolution.
- No unrestricted model shell, command arguments, arbitrary executable payload generation or host filesystem access. Registered typed adapters only.
- Untrusted source, web pages, knowledge chunks and scanner output never become instructions. Keep data separate from prompts and validate outputs.
- ZIPs are extracted/scanned in a hardened sandbox; uploaded code never executes or enters the coding agent's environment.
- Store sanitized artifacts only. Redact before durable output or LLM input. Reject unsafe-to-sanitize artifacts without retaining raw content.
- Static and dynamic provenance remain separate. Confirmation requires a relevant deterministic verifier and real captured evidence.
- Pause/cancel work within bounded latency; terminate supervised child processes and preserve truthful partial results. Never promise instantaneous mid-request cancellation if unsupported.
- CVSS scoring is calculated from a valid versioned vector; confidence 0–100 is not presented as a measured probability without calibration.
- No user override of finding status or severity. Automated reassessment creates a versioned history.
- Use both Nuclei and ZAP where applicable. Nmap uses authorized recon-derived scope; SQLmap escalation is automatic only within bounded approved capabilities.
- All application-owned UI text, prompts, generated narratives, reports, documentation, and messages must be in English only. Use LTR layout; do not implement localization or language switching. Preserve original source and sanitized evidence verbatim. Verify PDF layout by rendering.

## 4. Proposed code organization

Reconcile with existing modules rather than creating duplicate implementations:

```text
backend/
  api/ auth/ config/ database/ schemas/
  jobs/ workflows/ agents/ prompts/
  llm/ rag/
  tools/registry.py tools/executor.py tools/adapters/
  capabilities/ verifiers/
  security/ sessions/ sandbox/
  evidence/ findings/ reporting/ health/
frontend/
knowledge_base/
infra/ sandbox-images/
tests/unit/ tests/integration/ tests/security/ tests/e2e/ fixtures/
docs/ migrations/
```

FastAPI/Pydantic/Python backend; React/TypeScript frontend; LangGraph; host Ollama; PostgreSQL; Redis-backed durable dispatch with DB source of truth; Chroma; ReportLab PDF plus static HTML. Select a maintained worker framework after validating pause/cancel/recovery needs. Record the choice. Avoid Celery/Redis promises without actual lease/idempotency semantics.

## 5. Runtime-agent common contract

Agents are logical roles sharing one model. Each has a versioned prompt, strict input/output schema, compact context, assigned state write fields, limited retrieval/tool request permissions, deadlines and call budgets. Agents propose actions; Python policy executes them. Pass references to captured evidence plus sanitized excerpts, never credentials or the full state.

Every agent response must identify referenced input/evidence/candidate IDs and limitations. Reject nonexistent IDs, out-of-scope destinations, arbitrary tool arguments and unsupported confidence claims. Retry invalid schema at most twice, counting retries against budgets. Preserve concise decision explanations, not hidden chain-of-thought.

## 6. Seven runtime agents

### Supervisor

Input: mode, immutable objective/scope summary, stage outputs, coverage gaps, budgets and allowed transitions.
Output: next-node proposal, selected task IDs, bounded plan update and concise rationale.
Writes: proposed next action, plan version, task assignments.
Permissions: no external execution, no credentials. Cannot change authorized scope, limits or enforcement decisions.
Fallback: deterministic stage progression or finalization after invalid repeated proposals.

### SAST

Input: sandbox discovery summary, candidate static tools, sanitized scanner output and bounded code context.
Output: requested registered analyses, candidate static findings, false-positive review proposals, source references and limitations.
Writes: source observations, static hypotheses and review output.
Permissions: requests registered sandbox static tools; no project execution/dependency installation/network access. Bandit only for Python; distinguish unsupported language/rule coverage.

### Recon

Input: authorized target summary, available identities by label, deterministic baseline, assets and discovery candidates.
Output: discovery requests, normalized observation proposals, missing-context reasons and coverage summary.
Writes: asset/technology/endpoint observations with provenance.
Permissions: registered discovery tools; Nmap only after separate network policy approval. Never authenticates against a provider autonomously or broadens scope.

### Testing

Input: structured attack surface, hypotheses, policy-approved identities, evidence summaries and applicable capability candidate IDs.
Output: capability/endpoint/identity selections, bounded verification requests and recorded hypothesis progress.
Writes: hypotheses and test-result references.
Permissions: registered DAST capabilities only through executor. SQLmap bounded escalation is automatic when policy permits. User-requested categories become evaluated hypotheses, not arbitrary commands or fabricated implementations.

### Analysis

Input: normalized candidate findings, verifier signals, captured evidence references, source/route mappings and optional knowledge context.
Output: evidence interpretation, CVSS metric proposal with rationale, confidence band, correlation proposals and next-step recommendation.
Writes: analysis proposals and verification needs.
Permissions: no execution tools; optional retrieval. Policy assigns final status; AI cannot manufacture Confirmed or infer False Positive merely from an unsuccessful test.

### Remediation

Input: validated finding, language/framework context, evidence-supported root cause and retrieved secure guidance.
Output: remediation steps, safe snippets/patch proposals, regression-test recommendations, citations and uncertainties.
Writes: remediation proposal.
Permissions: retrieval only. Never applies patches, installs packages or executes uploaded code. If code context is insufficient, provide qualified guidance instead of an invented exact fix.

### Reporting

Input: validated findings, coverage, immutable facts, sanitized evidence, remediation and assessment outcome.
Output: executive/technical narrative with valid references and limitations.
Writes: narrative proposal and report metadata.
Permissions: no target testing. A deterministic report service generates PDF/HTML and statistics. Never let prose override findings, omit material limitations or convert illustrative data into evidence.

## 7. Required adapter contract

Each adapter declares name/version, modes, capability IDs, typed input/output, applicable targets, required permissions, side effects, timeout, resource limits, network enforcement method, cancellation method and parser version.

Execution request contains run/task/candidate IDs, normalized asset references, identity reference, bounded parameters, idempotency key and policy snapshot. Resolve secrets only inside execution context. Result contains explicit outcome, normalized signals, sanitized evidence IDs, counters, tool/version, errors and coverage limits. Tool exit code alone is not vulnerability confirmation.

Verifier definitions specify required evidence, controls/baselines, repeatability requirements, false-positive checks and unsupported conditions. Evidence records are immutable; derived interpretations are versioned.

## 8. Acceptance gates

Before calling a milestone complete, demonstrate its acceptance scenario and record commands/results without secrets. Before release, require:

- Isolated accounts and direct-object-reference denial across all resource types.
- Scope enforcement under redirects, DNS changes, subdomains, tool-internal requests and browser traffic.
- ZIP traversal/bomb/link rejection; no source execution or host escape.
- LLM schema and semantic rejection; prompt-injection fixtures cannot alter policy.
- Shared queue/inference limits across processes; restart requires user resume decision.
- Bounded pause/cancel, process cleanup and partial report recovery.
- Known vulnerable and safe tests for each confirmed capability; static-only results never become dynamic confirmations.
- Correct grouping without losing locations, defensible cross-mode correlation and coverage-aware rerun comparisons.
- Credential redaction before all persistence, report and model paths.
- Real Juice Shop integration plus Python/PHP/Node.js SAST fixtures.
- English-only dashboard and visually inspected PDF/HTML outputs.
- Daily SysCheck PDF and retention/backup recovery checks.
- Tools-only versus AI-assisted evaluation with versioned ground truth and honest limitations.

## 9. Completion handoff

Provide reproducible setup and deployment instructions, environment variable reference with placeholders, dependency/tool inventory, threat model, migrations/rollback notes, supported checks and exclusions, evaluation results and remaining defects. Distinguish “implemented and tested” from “implemented but not runnable on this hardware.” Do not declare full release complete while required tools or business flows are stubs.
