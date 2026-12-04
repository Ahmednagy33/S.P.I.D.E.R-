from ..tools import ToolDef, register
from . import scanners as S

register(ToolDef("treesitter", "1", ("sast",), (), network=False, timeout_s=60), S.treesitter_scan)
register(ToolDef("semgrep", "1", ("sast",), (), network=False, timeout_s=180), S.semgrep_scan)
register(ToolDef("bandit", "1", ("sast",), (), network=False, timeout_s=120), S.bandit_scan)
register(ToolDef("gitleaks", "1", ("sast",), (), network=False, timeout_s=120), S.gitleaks_scan)
register(ToolDef("trivy", "1", ("sast",), (), network=False, timeout_s=180), S.trivy_scan)

SAST_SCANNERS = ["treesitter", "semgrep", "bandit", "gitleaks", "trivy"]

SAST_VECTORS = {
    "sql_injection": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    "code_injection": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "command_injection": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "insecure_deserialization": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
    "hardcoded_secret": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
    "vulnerable_dependency": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
}
DEFAULT_SAST_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"
