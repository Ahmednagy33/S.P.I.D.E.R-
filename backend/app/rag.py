"""Versioned RAG corpus & retrieval over curated OWASP/CWE guidance (design.md §11, plan1.md M6).
- Uses ChromaDB when installed + Nomic embeddings via OllamaProvider when online; falls back cleanly
  to deterministic metadata + BM25-style keyword/taxonomy matching over the bundled snapshot so
  offline/test environments still produce attributed, license-verified citations without hallucination.
- All retrieved chunks are treated strictly as non-executable untrusted reference material.
"""
import hashlib
import math
import re
from dataclasses import dataclass

from .config import settings
from .llm import ModelUnavailable, OllamaProvider

CORPUS_VERSION = "2026.11-owasp-cwe-v1"


@dataclass(frozen=True)
class KnowledgeChunk:
    chunk_id: str
    title: str
    cwe: str
    owasp: str
    source_url: str
    license: str
    task: str  # remediation | analysis
    content: str


# Curated, redistribution-permissive (CC BY-SA 4.0 / MITRE public reference) bundled guidance
BUNDLED_CORPUS: list[KnowledgeChunk] = [
    KnowledgeChunk(
        "owasp-sqli-01", "OWASP SQL Injection Prevention Cheat Sheet", "CWE-89", "A03:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Use parameterized queries (prepared statements) for every database query. Never concatenate or "
        "interpolate untrusted user input into SQL strings. Validate identifier allowlists for dynamic "
        "column or ORDER BY clauses, and apply least-privilege database credentials.",
    ),
    KnowledgeChunk(
        "owasp-xss-01", "OWASP Cross Site Scripting Prevention Cheat Sheet", "CWE-79", "A03:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Apply context-aware output encoding (HTML entity, attribute, JavaScript, URL) before rendering "
        "user-supplied data. Prefer auto-escaping template engines, avoid dangerouslySetInnerHTML/innerHTML, "
        "and deploy a strict Content-Security-Policy without unsafe-inline.",
    ),
    KnowledgeChunk(
        "owasp-headers-01", "OWASP HTTP Headers Cheat Sheet", "CWE-693", "A05:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Set Content-Security-Policy (including frame-ancestors), X-Content-Type-Options: nosniff, "
        "Referrer-Policy: strict-origin-when-cross-origin, and Strict-Transport-Security (HSTS) with a "
        "long max-age over HTTPS.",
    ),
    KnowledgeChunk(
        "owasp-session-01", "OWASP Session Management Cheat Sheet", "CWE-1004", "A05:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Mark session cookies HttpOnly so client-side scripts cannot read them, Secure so they transmit "
        "only over TLS, and SameSite=Strict or Lax to mitigate cross-site request forgery.",
    ),
    KnowledgeChunk(
        "owasp-idor-01", "OWASP Authorization Cheat Sheet", "CWE-639", "A01:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Enforce object-level ownership and role checks on the server for every read/write request using "
        "the authenticated session identity, never trusting client-supplied user or tenant IDs.",
    ),
    KnowledgeChunk(
        "owasp-ssrf-01", "OWASP Server-Side Request Forgery Prevention Cheat Sheet", "CWE-918", "A10:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Validate destination URLs against an explicit allowlist of schemes, hosts, and ports, resolve DNS "
        "once and pin the validated IP address, disable automatic HTTP redirects, and block link-local, "
        "loopback, and RFC1918 private ranges.",
    ),
    KnowledgeChunk(
        "owasp-cmdi-01", "OWASP OS Command Injection Defense Cheat Sheet", "CWE-78", "A03:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Avoid invoking OS shells (shell=True, system, shell_exec, execSync). Use language library APIs or "
        "pass argument arrays directly to execve-style process spawning with strict input allowlists.",
    ),
    KnowledgeChunk(
        "owasp-codeinj-01", "CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code", "CWE-95", "A03:2021",
        "https://cwe.mitre.org/data/definitions/95.html",
        "MITRE-CWE-Terms", "remediation",
        "Remove eval(), exec(), and Function() calls on dynamic strings. Parse structured inputs with safe "
        "parsers such as json.loads or yaml.safe_load instead of dynamic code evaluation.",
    ),
    KnowledgeChunk(
        "owasp-secrets-01", "OWASP Secrets Management Cheat Sheet", "CWE-798", "A07:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Remove hardcoded API keys, passwords, and signing secrets from source control, rotate any exposed "
        "credentials immediately, and inject secrets at runtime from a secret manager or environment store.",
    ),
    KnowledgeChunk(
        "owasp-tls-01", "OWASP Transport Layer Security Cheat Sheet", "CWE-319", "A02:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Serve all endpoints over HTTPS using TLS 1.2 or TLS 1.3 only, redirect HTTP to HTTPS, disable "
        "TLS 1.0/1.1, and maintain valid CA-signed certificates.",
    ),
    KnowledgeChunk(
        "owasp-errors-01", "OWASP Error Handling Cheat Sheet", "CWE-209", "A05:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Return generic error responses with correlation IDs to clients while logging full stack traces "
        "and diagnostic context exclusively on the server side.",
    ),
    KnowledgeChunk(
        "owasp-sri-01", "OWASP Third Party JavaScript Management Cheat Sheet", "CWE-353", "A08:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_JavaScript_Management_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Include cryptographic Subresource Integrity (integrity='sha384-...') and crossorigin='anonymous' "
        "attributes on all third-party CDN script and stylesheet tags, or self-host pinned assets.",
    ),
    KnowledgeChunk(
        "owasp-deps-01", "OWASP Vulnerable Dependency Management Cheat Sheet", "CWE-1104", "A06:2021",
        "https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html",
        "CC-BY-SA-4.0", "remediation",
        "Pin dependency versions in lockfiles, upgrade packages affected by verified CVEs, and remove "
        "unused transitive packages.",
    ),
]


def corpus_hash() -> str:
    h = hashlib.sha256()
    for c in BUNDLED_CORPUS:
        h.update(f"{c.chunk_id}:{c.content}".encode())
    return h.hexdigest()[:16]


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


def _chroma_query(query_vec: list[float], provider: OllamaProvider, cwe: str | None, top_k: int) -> list[KnowledgeChunk] | None:
    """Query persistent versioned ChromaDB collection if `chromadb` is installed; returns None if absent."""
    try:
        import chromadb
    except ImportError:
        return None
    try:
        client = chromadb.PersistentClient(path=settings.chroma_dir)
        col = client.get_or_create_collection(name=f"spider_{CORPUS_VERSION.replace('.', '_')}")
        if col.count() < len(BUNDLED_CORPUS):
            doc_vecs = provider.embed([c.content for c in BUNDLED_CORPUS], deadline_s=25)
            col.upsert(
                ids=[c.chunk_id for c in BUNDLED_CORPUS],
                embeddings=doc_vecs,
                documents=[c.content for c in BUNDLED_CORPUS],
                metadatas=[{
                    "cwe": c.cwe, "owasp": c.owasp, "title": c.title,
                    "source_url": c.source_url, "license": c.license, "task": c.task,
                } for c in BUNDLED_CORPUS],
            )
        where_filter = {"cwe": cwe} if cwe and any(c.cwe == cwe for c in BUNDLED_CORPUS) else None
        res = col.query(query_embeddings=[query_vec], n_results=min(top_k, len(BUNDLED_CORPUS)), where=where_filter)
        ids = (res.get("ids") or [[]])[0]
        by_id = {c.chunk_id: c for c in BUNDLED_CORPUS}
        matched = [by_id[cid] for cid in ids if cid in by_id]
        return matched if matched else None
    except Exception:  # noqa: BLE001
        return None


def retrieve(query: str, cwe: str | None = None, owasp: str | None = None,
             top_k: int = 4, provider: OllamaProvider | None = None) -> list[KnowledgeChunk]:
    """Retrieve top_k relevant chunks via ChromaDB/Ollama vector similarity (with lexical fallback)."""
    pool = BUNDLED_CORPUS
    if cwe:
        exact = [c for c in pool if c.cwe == cwe]
        if exact:
            pool = exact + [c for c in pool if c.cwe != cwe]

    # Try vector similarity through ChromaDB (if installed) or direct Ollama embeddings when online
    if provider is not None:
        try:
            q_vecs = provider.embed([query], deadline_s=15)
            chroma_hits = _chroma_query(q_vecs[0], provider, cwe, top_k)
            if chroma_hits:
                return chroma_hits
            vecs = provider.embed([query] + [c.content for c in pool], deadline_s=15)
            q_vec, doc_vecs = vecs[0], vecs[1:]
            scored = sorted(
                zip(pool, doc_vecs),
                key=lambda pair: _cosine(q_vec, pair[1]) + (0.35 if cwe and pair[0].cwe == cwe else 0.0),
                reverse=True,
            )
            return [c for c, _ in scored[:top_k]]
        except ModelUnavailable:
            pass

    # Deterministic lexical + taxonomy fallback when Ollama embeddings are offline
    q_tokens = set(re.findall(r"[a-z0-9]{3,}", query.lower()))
    scored_lex = []
    for c in pool:
        d_tokens = set(re.findall(r"[a-z0-9]{3,}", (c.title + " " + c.content).lower()))
        score = len(q_tokens & d_tokens)
        if cwe and c.cwe == cwe:
            score += 20
        if owasp and c.owasp == owasp:
            score += 5
        if score > 0:
            scored_lex.append((score, c))
    scored_lex.sort(key=lambda x: -x[0])
    return [c for _, c in scored_lex[:top_k]]
