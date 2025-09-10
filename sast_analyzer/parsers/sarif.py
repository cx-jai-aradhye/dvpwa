from __future__ import annotations

from typing import Dict, List, Optional

import orjson

from ..models import AnalysisResult, Finding, Location, Severity
from ..utils import compute_fingerprint, normalize_severity


def _load_json(path: str) -> dict:
    with open(path, "rb") as f:
        return orjson.loads(f.read())


def _extract_cwe_from_rule(rule: dict) -> List[str]:
    cwes: List[str] = []
    props = rule.get("properties") or {}
    tags = props.get("tags") or []
    for tag in tags:
        if isinstance(tag, str) and tag.upper().startswith("CWE-"):
            cwes.append(tag)
    # Some producers embed CWE in properties directly
    for key in ("cwe", "cwes"):
        value = props.get(key)
        if isinstance(value, str) and value.upper().startswith("CWE-"):
            cwes.append(value)
        elif isinstance(value, list):
            cwes.extend([v for v in value if isinstance(v, str) and v.upper().startswith("CWE-")])
    return list(dict.fromkeys(cwes))


def parse_sarif(path: str) -> AnalysisResult:
    data = _load_json(path)
    runs = data.get("runs") or []
    findings: List[Finding] = []
    tool_name: Optional[str] = None

    for run in runs:
        tool = run.get("tool", {})
        driver = tool.get("driver", {})
        if tool_name is None:
            tool_name = driver.get("name") or "SARIF"

        # Build rules index by id
        rules_index: Dict[str, dict] = {}
        rules = driver.get("rules") or []
        for rule in rules:
            rule_id = rule.get("id") or rule.get("name")
            if isinstance(rule_id, str):
                rules_index[rule_id] = rule

        results = run.get("results") or []
        for result in results:
            rule_id = result.get("ruleId") or "unknown-rule"
            message_dict = result.get("message") or {}
            message = message_dict.get("text") or message_dict.get("markdown") or rule_id
            level = result.get("level")  # error, warning, note, none
            severity = normalize_severity(level, default=Severity.MEDIUM)

            locations = result.get("locations") or []
            if not locations:
                continue
            physical = (locations[0] or {}).get("physicalLocation") or {}
            artifact = physical.get("artifactLocation") or {}
            uri = artifact.get("uri") or artifact.get("indexLocation") or "unknown"
            region = physical.get("region") or {}
            start_line = int(region.get("startLine") or 1)
            start_col = region.get("startColumn")
            end_line = region.get("endLine")
            end_col = region.get("endColumn")

            cwes: List[str] = []
            # Prefer rule-level metadata
            rule = rules_index.get(rule_id)
            if rule:
                cwes = _extract_cwe_from_rule(rule)
            # Some producers attach tags directly on result
            if not cwes:
                props = result.get("properties") or {}
                tags = props.get("tags") or []
                cwes = [t for t in tags if isinstance(t, str) and t.upper().startswith("CWE-")]

            # Fingerprint
            fingerprints = result.get("fingerprints") or {}
            fp = None
            if isinstance(fingerprints, dict):
                # common keys include primaryLocationLineHash, etc.
                fp = next(iter(fingerprints.values()), None)
            if not fp:
                fp = compute_fingerprint([uri, str(start_line), rule_id, message])

            finding = Finding(
                id=fp,
                rule_id=rule_id,
                message=message,
                severity=severity,
                location=Location(
                    file=uri,
                    start_line=start_line,
                    start_col=start_col,
                    end_line=end_line,
                    end_col=end_col,
                ),
                cwe=cwes or None,
                tool=tool_name or "SARIF",
                fingerprint=fp,
            )
            findings.append(finding)

    return AnalysisResult(findings=findings, tool=tool_name or "SARIF")

