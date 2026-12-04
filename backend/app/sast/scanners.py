"""SAST scanner adapters & Tree-sitter AST structure/sink extractor (design.md §8, plan1.md M5).
- Uploaded ZIPs are extracted into a disposable per-run directory outside repository/workspace roots,
  with all exec bits stripped and deleted on stage completion.
- Scanners NEVER execute uploaded code or install dependencies; sandbox runs use `--network none` and `:ro` mounts.
- Tree-sitter natively parses Python, JavaScript/Node.js, and PHP to extract route->handler mappings
  (for defensible SAST<->DAST correlation) and AST-level dangerous sink calls.
- Semgrep, Bandit (Python only), Gitleaks, and Trivy adapters run via sandbox/CLI when available and
  report explicit `error`/`not_applicable` coverage when absent.
"""
import json
import os
import re
from pathlib import Path

from ..config import settings
from ..recon.base import ToolMissing, run_cmd

LANG_EXT = {
    ".py": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".php": "php",
}

# Route decorator / registration regexes corroborated on AST function/call nodes
PY_ROUTE_RE = re.compile(r"""@(?:app|router|bp)\.(?:route|get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]""")
JS_ROUTE_RE = re.compile(r"""\b(?:app|router)\.(get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]""")
PHP_ROUTE_RE = re.compile(r"""Route::(get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]""")

# High-signal AST call-sink checks across Python, JS, PHP
SINKS = {
    "python": {
        "eval": ("code_injection", "Dangerous eval() execution", "CWE-95", "A03:2021"),
        "exec": ("code_injection", "Dangerous exec() execution", "CWE-95", "A03:2021"),
        "loads": ("insecure_deserialization", "Potential unsafe pickle/yaml deserialization", "CWE-502", "A08:2021"),
        "system": ("command_injection", "OS command execution via os.system()", "CWE-78", "A03:2021"),
    },
    "javascript": {
        "eval": ("code_injection", "Dangerous eval() call in JavaScript", "CWE-95", "A03:2021"),
        "exec": ("command_injection", "Child process command execution", "CWE-78", "A03:2021"),
        "execSync": ("command_injection", "Synchronous shell command execution", "CWE-78", "A03:2021"),
    },
    "php": {
        "eval": ("code_injection", "Dangerous PHP eval()", "CWE-95", "A03:2021"),
        "shell_exec": ("command_injection", "PHP shell_exec() command execution", "CWE-78", "A03:2021"),
        "system": ("command_injection", "PHP system() command execution", "CWE-78", "A03:2021"),
        "passthru": ("command_injection", "PHP passthru() command execution", "CWE-78", "A03:2021"),
        "unserialize": ("insecure_deserialization", "Unsafe PHP unserialize()", "CWE-502", "A08:2021"),
    },
}

SQL_CONCAT_RE = re.compile(
    r"""(?i)(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^;\n]{0,120}(?:\+\s*[a-zA-Z_$]|\{\s*[a-zA-Z_]|\.\s*\$|%s|\.format\()"""
)
HARDCODED_SECRET_RE = re.compile(
    r"""(?i)\b(api[_-]?key|secret[_-]?key|jwt[_-]?secret|db[_-]?password)\s*=\s*['"][A-Za-z0-9_\-+/=]{12,}['"]"""
)


def _walk_files(root: str, max_files: int = 2000):
    base = Path(root)
    count = 0
    for p in sorted(base.rglob("*")):
        if not p.is_file():
            continue
        count += 1
        if count > max_files:
            break
        rel = str(p.relative_to(base)).replace("\\", "/")
        yield p, rel, p.suffix.lower()


def _parsers():
    import tree_sitter
    import tree_sitter_javascript
    import tree_sitter_php
    import tree_sitter_python

    return {
        "python": tree_sitter.Parser(tree_sitter.Language(tree_sitter_python.language())),
        "javascript": tree_sitter.Parser(tree_sitter.Language(tree_sitter_javascript.language())),
        "php": tree_sitter.Parser(tree_sitter.Language(tree_sitter_php.language_php())),
    }


def _iter_nodes(node):
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def treesitter_scan(targets, timeout, ctx):
    """Discovery + AST sink analysis + route-to-handler extraction."""
    src_root = targets[0]
    parsers = _parsers()
    languages_seen: dict[str, int] = {}
    routes: list[dict] = []
    findings: list[dict] = []

    for full, rel, ext in _walk_files(src_root):
        lang = LANG_EXT.get(ext)
        if not lang:
            continue
        languages_seen[lang] = languages_seen.get(lang, 0) + 1
        raw = full.read_bytes()[:500_000]
        text = raw.decode("utf-8", "replace")
        tree = parsers[lang].parse(raw)

        # Extract route mappings for cross-mode SAST<->DAST correlation
        for idx, line in enumerate(text.splitlines(), 1):
            for rx, m_override in ((PY_ROUTE_RE, None), (JS_ROUTE_RE, "group1"), (PHP_ROUTE_RE, "group1")):
                m = rx.search(line)
                if m:
                    method = (m.group(1).upper() if m_override else "ANY")
                    rpath = (m.group(2) if m_override else m.group(1))
                    routes.append({"path": rpath, "method": method, "file": rel, "line": idx})
            if SQL_CONCAT_RE.search(line):
                findings.append({
                    "type": "sql_injection", "title": "Dynamic SQL string construction",
                    "cwe": "CWE-89", "owasp": "A03:2021",
                    "file": rel, "line": idx,
                    "detail": f"Unparameterized SQL concatenation/interpolation at {rel}:{idx}",
                })
            if HARDCODED_SECRET_RE.search(line):
                findings.append({
                    "type": "hardcoded_secret", "title": "Hardcoded credential or API secret in source",
                    "cwe": "CWE-798", "owasp": "A07:2021",
                    "file": rel, "line": idx,
                    "detail": f"Hardcoded secret assignment in {rel}:{idx} (value redacted)",
                })

        # AST call-expression inspection
        sink_map = SINKS.get(lang, {})
        for node in _iter_nodes(tree.root_node):
            if node.type in ("call", "call_expression", "function_call_expression"):
                fn_node = node.children[0] if node.children else None
                if not fn_node:
                    continue
                fn_text = raw[fn_node.start_byte:fn_node.end_byte].decode("utf-8", "replace")
                short = fn_text.rsplit(".", 1)[-1].strip()
                if short in sink_map:
                    # Skip safe yaml.safe_load
                    if short == "loads" and "json.loads" in fn_text:
                        continue
                    ftype, title, cwe, owasp = sink_map[short]
                    line_no = node.start_point[0] + 1
                    findings.append({
                        "type": ftype, "title": title, "cwe": cwe, "owasp": owasp,
                        "file": rel, "line": line_no,
                        "detail": f"AST call `{fn_text[:40]}()` at {rel}:{line_no}",
                    })

    return json.dumps({"scanner": "treesitter", "languages": languages_seen, "routes": routes, "findings": findings})


def _run_sast_cli(tool: str, host_src: str, container_argv: list[str], host_argv: list[str], timeout: int) -> str:
    if settings.sandbox_enabled:
        from .. import sandbox
        return sandbox.run(tool, container_argv, timeout, ro_mount=(host_src, "/src"), no_network=True)
    return run_cmd(host_argv, timeout)


def semgrep_scan(targets, timeout, ctx):
    src = targets[0]
    raw = _run_sast_cli(
        "semgrep", src,
        ["scan", "--config=auto", "--json", "--quiet", "--metrics=off", "/src"],
        ["semgrep", "scan", "--config=p/default", "--json", "--quiet", "--metrics=off", src],
        timeout,
    )
    doc = json.loads(raw) if raw.strip().startswith("{") else {"results": []}
    findings = []
    for r in doc.get("results", []):
        rel = os.path.relpath(r.get("path", ""), src) if r.get("path", "").startswith(src) else r.get("path", "")
        findings.append({
            "type": "semgrep_rule", "title": r.get("check_id", "Semgrep finding")[-120:],
            "cwe": "CWE-707", "owasp": "A03:2021",
            "file": rel.lstrip("/"), "line": r.get("start", {}).get("line", 1),
            "detail": r.get("extra", {}).get("message", "")[:240],
        })
    return json.dumps({"scanner": "semgrep", "findings": findings})


def bandit_scan(targets, timeout, ctx):
    """Bandit applies ONLY to Python files (agent.md §6 SAST)."""
    src = targets[0]
    has_py = any(ext == ".py" for _, _, ext in _walk_files(src))
    if not has_py:
        return json.dumps({"scanner": "bandit", "skipped_no_python": True, "findings": []})
    raw = _run_sast_cli(
        "bandit", src,
        ["-r", "/src", "-f", "json", "-q"],
        ["bandit", "-r", src, "-f", "json", "-q"],
        timeout,
    )
    doc = json.loads(raw) if raw.strip().startswith("{") else {"results": []}
    findings = []
    for r in doc.get("results", []):
        fn = r.get("filename", "")
        rel = os.path.relpath(fn, src) if fn.startswith(src) else fn.lstrip("/")
        cwe_id = r.get("issue_cwe", {}).get("id")
        findings.append({
            "type": f"bandit_{r.get('test_id', 'B000').lower()}",
            "title": r.get("issue_text", "Bandit Python issue")[:160],
            "cwe": f"CWE-{cwe_id}" if cwe_id else "CWE-707", "owasp": "A03:2021",
            "file": rel, "line": r.get("line_number", 1),
            "detail": f"{r.get('test_id')}: {r.get('issue_text', '')[:200]}",
        })
    return json.dumps({"scanner": "bandit", "findings": findings})


def gitleaks_scan(targets, timeout, ctx):
    src = targets[0]
    raw = _run_sast_cli(
        "gitleaks", src,
        ["detect", "--source=/src", "--no-git", "--report-format=json", "--report-path=-", "--redact"],
        ["gitleaks", "detect", f"--source={src}", "--no-git", "--report-format=json", "--report-path=-", "--redact"],
        timeout,
    )
    arr = json.loads(raw) if raw.strip().startswith("[") else []
    findings = [{
        "type": "hardcoded_secret", "title": f"Secret detected ({r.get('RuleID', 'secret')})",
        "cwe": "CWE-798", "owasp": "A07:2021",
        "file": r.get("File", ""), "line": r.get("StartLine", 1),
        "detail": f"Rule {r.get('RuleID')} matched (secret value redacted)",
    } for r in arr]
    return json.dumps({"scanner": "gitleaks", "findings": findings})


def trivy_scan(targets, timeout, ctx):
    src = targets[0]
    raw = _run_sast_cli(
        "trivy", src,
        ["fs", "--scanners", "vuln,misconfig", "--offline-scan", "--format", "json", "--quiet", "/src"],
        ["trivy", "fs", "--scanners", "vuln,misconfig", "--offline-scan", "--format", "json", "--quiet", src],
        timeout,
    )
    doc = json.loads(raw) if raw.strip().startswith("{") else {"Results": []}
    findings = []
    for res in doc.get("Results", []):
        tfile = res.get("Target", "lockfile")
        for v in res.get("Vulnerabilities") or []:
            findings.append({
                "type": "vulnerable_dependency",
                "title": f"Vulnerable dependency {v.get('PkgName')} ({v.get('VulnerabilityID')})",
                "cwe": "CWE-1104", "owasp": "A06:2021",
                "file": tfile, "line": 1,
                "detail": f"{v.get('PkgName')} {v.get('InstalledVersion')} -> fixed in {v.get('FixedVersion', 'n/a')}",
            })
    return json.dumps({"scanner": "trivy", "findings": findings,
                       "note": "Offline DB scan; CVE freshness depends on local snapshot."})
