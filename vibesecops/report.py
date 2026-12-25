"""Deterministic, redacted findings and JSON/SARIF reporting."""
from dataclasses import asdict, dataclass
from urllib.parse import quote

LEVELS = {"info": 0, "low": 1, "medium": 2, "high": 3}
SARIF_LEVEL = {"info": "note", "low": "note", "medium": "warning", "high": "error"}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    location: str
    line: int
    message: str
    recommendation: str


def ordered(findings):
    return sorted(set(findings), key=lambda f: (-LEVELS[f.severity], f.location, f.line, f.rule, f.message))


def json_report(kind, findings, coverage):
    findings = ordered(findings)
    return {"kind": kind, "coverage": coverage,
            "summary": {s: sum(f.severity == s for f in findings) for s in LEVELS},
            "findings": [asdict(f) for f in findings]}


def sarif_report(findings):
    findings = ordered(findings)
    rules = {}
    for f in findings:
        rules.setdefault(f.rule, {"id": f.rule, "shortDescription": {"text": f.message},
                                  "help": {"text": f.recommendation},
                                  "defaultConfiguration": {"level": SARIF_LEVEL[f.severity]}})
    results = []
    for f in findings:
        uri = quote(f.location, safe="/:@[]") if not f.location.startswith("http") else f.location
        location = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        if f.line:
            location["physicalLocation"]["region"] = {"startLine": f.line}
        results.append({"ruleId": f.rule, "level": SARIF_LEVEL[f.severity],
                        "message": {"text": f.message + " " + f.recommendation},
                        "locations": [location]})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "VibeSecOps", "version": "0.2.1",
                                         "rules": [rules[k] for k in sorted(rules)]}},
                      "results": results}]}
