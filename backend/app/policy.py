"""Deterministic policy: status assignment, CVSS, confidence. The AI may only *propose*."""
from cvss import CVSS4

STATUSES = ("Potential", "Confirmed", "Static Finding", "False Positive", "Inconclusive", "Not Tested")
CVSS_VERSION = "4.0"


def score(vector: str) -> tuple[float, str]:
    """Parse + calculate. Raises on an invalid vector; never trusts a supplied score."""
    if not vector.startswith("CVSS:4.0/"):
        raise ValueError("only CVSS 4.0 is pinned")
    c = CVSS4(vector)
    return float(c.base_score), c.severity


def assign_status(source: str, verifier_outcome: str | None, has_evidence: bool,
                  rejection_reason: str = "") -> str:
    if source == "sast":
        return "Static Finding"  # never dynamically confirmed from static evidence
    if verifier_outcome == "confirmed" and has_evidence:
        return "Confirmed"
    if verifier_outcome == "rejected" and rejection_reason:
        return "False Positive"
    return "Inconclusive"  # a failed verifier is NOT a false positive


def confidence(verifier_outcome: str | None, repeated: bool, evidence_count: int, controls: bool) -> int:
    """Signal-based band 0-100. Not a calibrated probability."""
    pts = 20
    if verifier_outcome == "confirmed":
        pts += 40
    if repeated:
        pts += 15
    if evidence_count:
        pts += 10
    if controls:
        pts += 10
    return min(pts, 95)  # never claim certainty


def rank(status: str) -> int:
    return {"Confirmed": 5, "Static Finding": 4, "Potential": 3, "Inconclusive": 2, "False Positive": 1}.get(status, 0)
