from __future__ import annotations

from typing import List, Optional

import orjson

from ..models import AnalysisResult, Finding, Location, Severity
from ..utils import compute_fingerprint, normalize_severity


def _load_json(path: str) -> dict:
    with open(path, "rb") as f:
        return orjson.loads(f.read())


def parse_semgrep(path: str) -> AnalysisResult:
    data = _load_json(path)
    results = data.get("results") or []
    findings: List[Finding] = []

    for item in results:
        rule_id = item.get("check_id") or item.get("rule_id") or "unknown-rule"
        path = item.get("path") or (item.get("location") or {}).get("path") or "unknown"
        start = item.get("start") or {}
        message = (item.get("extra") or {}).get("message") or rule_id
        severity_raw: Optional[str] = (item.get("extra") or {}).get("severity")
        severity = normalize_severity(severity_raw, default=Severity.MEDIUM)

        metadata = (item.get("extra") or {}).get("metadata") or {}
        cwe_raw = metadata.get("cwe")
        if isinstance(cwe_raw, str):
            cwes = [cwe_raw]
        elif isinstance(cwe_raw, list):
            cwes = [c for c in cwe_raw if isinstance(c, str)]
        else:
            cwes = []

        start_line = int((start.get("line") or 1))
        start_col = start.get("col")
        end = item.get("end") or {}
        end_line = end.get("line")
        end_col = end.get("col")

        fp = compute_fingerprint([path, str(start_line), rule_id, message])

        finding = Finding(
            id=fp,
            rule_id=rule_id,
            message=message,
            severity=severity,
            location=Location(
                file=path,
                start_line=start_line,
                start_col=start_col,
                end_line=end_line,
                end_col=end_col,
            ),
            cwe=cwes or None,
            tool="Semgrep",
            fingerprint=fp,
        )
        findings.append(finding)

    return AnalysisResult(findings=findings, tool="Semgrep")

