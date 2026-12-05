from ..tools import ToolDef, register
from . import checks as C
from . import extended as E

W = ("web_testing",)
register(ToolDef("cap_headers", "1", ("dast",), W, network=True), C.check_headers)
register(ToolDef("cap_cookies", "1", ("dast",), W, network=True), C.check_cookies)
register(ToolDef("cap_errors", "1", ("dast",), W, network=True), C.check_errors)
register(ToolDef("cap_transport", "1", ("dast",), W, network=True), C.check_transport)
register(ToolDef("cap_sqli", "1", ("dast",), W, network=True), E.check_sqli)
register(ToolDef("cap_sqlmap", "1", ("dast",), ("web_testing", "sqli_proof"), network=True, timeout_s=180), E.check_sqlmap)
register(ToolDef("cap_xss", "1", ("dast",), W, network=True), E.check_xss)
register(ToolDef("cap_access_control", "1", ("dast",), W, network=True), E.check_access_control)
register(ToolDef("cap_ssrf", "1", ("dast",), ("web_testing", "callback_testing"), network=True), E.check_ssrf)
register(ToolDef("cap_components", "1", ("dast",), W, network=False), E.check_components)
register(ToolDef("cap_nuclei", "1", ("dast",), W, network=True, timeout_s=240), E.check_nuclei)
register(ToolDef("cap_zap_active", "1", ("dast",), W, network=True, timeout_s=240), E.check_zap_active)
register(ToolDef("cap_integrity", "1", ("dast",), W, network=True), E.check_integrity)
register(ToolDef("cap_sensitive_paths", "1", ("dast",), W, network=True), E.check_sensitive_paths)
register(ToolDef("cap_cmdi", "1", ("dast",), W, network=True), E.check_cmdi)
register(ToolDef("cap_lfi", "1", ("dast",), W, network=True), E.check_lfi)
register(ToolDef("cap_api_security", "1", ("dast",), W, network=True), E.check_api_security)

# capability id -> (tool, finding type, title, CWE, OWASP Top 10 2021, CVSS 4.0 vector)
V = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:{ui}/VC:{c}/VI:{i}/VA:N/SC:N/SI:N/SA:N"
CAPS = {
    "headers": ("cap_headers", "security_headers", "Missing HTTP security headers", "CWE-693",
                "A05:2021", V.format(ui="P", c="N", i="L")),
    "cookies": ("cap_cookies", "cookie_flags", "Insecure cookie attributes", "CWE-1004",
                "A05:2021", V.format(ui="P", c="L", i="N")),
    "errors": ("cap_errors", "verbose_errors", "Verbose error / stack trace disclosure", "CWE-209",
               "A05:2021", V.format(ui="N", c="L", i="N")),
    "transport": ("cap_transport", "transport_security", "Weak or missing transport security",
                  "CWE-319", "A02:2021", V.format(ui="P", c="L", i="N")),
    "sqli": ("cap_sqli", "sql_injection", "SQL injection", "CWE-89",
             "A03:2021", V.format(ui="N", c="H", i="H")),
    "xss": ("cap_xss", "cross_site_scripting", "Reflected Cross-Site Scripting (XSS)", "CWE-79",
            "A03:2021", V.format(ui="P", c="L", i="L")),
    "access_control": ("cap_access_control", "broken_access_control", "Broken object-level access control (IDOR)",
                       "CWE-639", "A01:2021", V.format(ui="N", c="H", i="L")),
    "ssrf": ("cap_ssrf", "ssrf", "Server-Side Request Forgery (SSRF)", "CWE-918",
             "A10:2021", V.format(ui="N", c="H", i="L")),
    "components": ("cap_components", "vulnerable_components", "Vulnerable or outdated web component",
                   "CWE-1104", "A06:2021", V.format(ui="N", c="L", i="L")),
    "nuclei": ("cap_nuclei", "nuclei_findings", "Curated template vulnerability match", "CWE-693",
               "A05:2021", V.format(ui="N", c="L", i="L")),
    "zap_active": ("cap_zap_active", "zap_active_findings", "ZAP active scan vulnerability alert", "CWE-693",
                   "A05:2021", V.format(ui="N", c="L", i="L")),
    "integrity": ("cap_integrity", "subresource_integrity", "External script missing Subresource Integrity",
                  "CWE-353", "A08:2021", V.format(ui="P", c="L", i="L")),
    "sensitive_paths": ("cap_sensitive_paths", "sensitive_exposure", "Sensitive directory or telemetry endpoint exposed",
                        "CWE-538", "A05:2021", V.format(ui="N", c="L", i="N")),
    "cmdi": ("cap_cmdi", "command_injection", "OS Command Injection", "CWE-78",
             "A03:2021", V.format(ui="N", c="H", i="H")),
    "lfi": ("cap_lfi", "path_traversal", "Path Traversal / Local File Inclusion", "CWE-22",
            "A01:2021", V.format(ui="N", c="H", i="N")),
    "api_security": ("cap_api_security", "api_mass_assignment", "API Mass Assignment / CORS Misconfiguration", "CWE-915",
                     "A01:2021", V.format(ui="N", c="H", i="H")),
}

# Categories that cannot be exhaustively verified externally -> honest explicit coverage matrix
EXTERNAL_UNVERIFIABLE = {
    "insecure_design": "A04:2021 Insecure Design requires business-logic threat modeling; external scan evaluates user-supplied hypotheses only.",
    "security_logging": "A09:2021 Security Logging & Monitoring Failures cannot be confirmed externally without log-sink access.",
}
