from __future__ import annotations

from typing import List

from ..models import AnalysisResult, Finding


def render_markdown(result: AnalysisResult) -> str:
    lines: List[str] = []
    lines.append(f"# Findings ({len(result.findings)}) - {result.tool or 'SAST'}")
    lines.append("")
    for f in result.findings:
        location = f.location
        cwe_str = ", ".join(f.cwe) if f.cwe else "-"
        lines.append(f"- [{f.severity.upper()}] {f.rule_id}: {f.message}")
        lines.append(f"  - File: `{location.file}`:{location.start_line}")
        lines.append(f"  - CWE: {cwe_str}")
        lines.append(f"  - Fingerprint: `{f.fingerprint}`")
    return "\n".join(lines)

