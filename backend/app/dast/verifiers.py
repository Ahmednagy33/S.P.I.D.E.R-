"""Deterministic verifiers (design.md §9). Required evidence: two independent captures of the same
check (repeatability). False-positive control: a baseline request without the probe."""
import json
from dataclasses import dataclass

VERSION = "2"


@dataclass
class Verdict:
    key: tuple
    location: dict
    detail: str
    outcome: str  # confirmed | rejected | insufficient_evidence | error
    reason: str = ""
    controls: bool = False


def _index(doc: dict) -> dict:
    return {(i["key"], i["location"]["url"], i["location"].get("param")): i for i in doc.get("items", [])}


def verify(run_a: dict, run_b: dict) -> list[Verdict]:
    a, b = _index(run_a), _index(run_b)
    out = []
    for k in a.keys() | b.keys():
        item = a.get(k) or b.get(k)
        v = Verdict(k, item["location"], item["detail"], "insufficient_evidence",
                    "observed in only one of two captures")
        if k in a and k in b:
            if a[k]["control_hit"] or b[k]["control_hit"]:
                v.outcome, v.reason = "rejected", "signature also present in control request (not caused by probe)"
            elif a[k].get("sql_execution_proven") is False or b[k].get("sql_execution_proven") is False:
                v.outcome, v.reason = "insufficient_evidence", "SQL parser error without boolean differential execution proof"
            elif a[k].get("execution_confirmed") is False or b[k].get("execution_confirmed") is False:
                v.outcome, v.reason = "insufficient_evidence", "XSS reflection observed without isolated browser execution proof"
            elif a[k].get("version_proven") is False or b[k].get("version_proven") is False:
                v.outcome, v.reason = "insufficient_evidence", "component fingerprinted without proven version"
            else:
                v.outcome, v.reason, v.controls = "confirmed", "reproduced in two independent captures", True
        out.append(v)
    return out


def load(path: str) -> dict:
    with open(path) as f:
        return json.load(f)
