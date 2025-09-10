from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.table import Table

from .models import AnalysisResult, Finding, Severity
from .parsers import parse_sarif, parse_semgrep
from .reporters import render_json, render_markdown
from .utils import is_severity_at_least


app = typer.Typer(add_completion=False, help="Unified SAST log analyzer")
console = Console()


def _detect_format(path: str) -> str:
    name = Path(path).name.lower()
    if name.endswith(".sarif") or name.endswith(".sarif.json"):
        return "sarif"
    if "semgrep" in name or name.endswith(".json"):
        # naive heuristic; we also try parsing
        return "semgrep"
    return "sarif"


def _parse_input(path: str, format_hint: Optional[str]) -> AnalysisResult:
    fmt = (format_hint or _detect_format(path)).lower()
    if fmt == "sarif":
        try:
            return parse_sarif(path)
        except Exception:
            # fall back to semgrep if sarif failed
            return parse_semgrep(path)
    if fmt == "semgrep":
        try:
            return parse_semgrep(path)
        except Exception:
            return parse_sarif(path)
    # default
    return parse_sarif(path)


def _filter_findings(findings: List[Finding], min_severity: Optional[Severity], rule_ids: Optional[List[str]]) -> List[Finding]:
    items = findings
    if min_severity is not None:
        items = [f for f in items if is_severity_at_least(f.severity, min_severity)]
    if rule_ids:
        rule_set = set(rule_ids)
        items = [f for f in items if f.rule_id in rule_set]
    return items


def _diff_baseline(current: List[Finding], baseline: List[Finding]) -> List[Finding]:
    baseline_fps = {f.fingerprint or f.id for f in baseline}
    return [f for f in current if (f.fingerprint or f.id) not in baseline_fps]


@app.command()
def analyze(
    input: str = typer.Argument(..., help="Path to SARIF or Semgrep JSON file"),
    format: Optional[str] = typer.Option(None, "--format", "-f", help="Force input format: sarif|semgrep"),
    min_severity: Optional[Severity] = typer.Option(None, "--min-severity", case_sensitive=False),
    rule: List[str] = typer.Option(None, "--rule", help="Filter by rule id (repeatable)"),
    baseline: Optional[str] = typer.Option(None, help="Path to previous report to diff against (same format)"),
    output: Optional[str] = typer.Option(None, "-o", help="Write output to a file"),
    reporter: str = typer.Option("table", help="Output format: table|json|md"),
    fail_on: Optional[Severity] = typer.Option(None, help="Exit non-zero if any finding >= this severity"),
):
    """Analyze a SAST log and produce a report."""
    result = _parse_input(input, format)
    findings = result.findings

    if baseline:
        base_result = _parse_input(baseline, format)
        findings = _diff_baseline(findings, base_result.findings)

    findings = _filter_findings(findings, min_severity, rule)

    if reporter == "json":
        content = render_json(AnalysisResult(findings=findings, tool=result.tool))
    elif reporter in ("md", "markdown"):
        content = render_markdown(AnalysisResult(findings=findings, tool=result.tool))
    else:
        # rich table to console
        table = Table(show_header=True, header_style="bold")
        table.add_column("Severity")
        table.add_column("Rule")
        table.add_column("Message")
        table.add_column("File:Line")
        for f in findings:
            loc = f.location
            table.add_row(f.severity.upper(), f.rule_id, f.message, f"{loc.file}:{loc.start_line}")
        console.print(table)
        content = None

    if content is not None:
        if output:
            Path(output).write_text(content)
        else:
            print(content)

    if fail_on is not None:
        for f in findings:
            if is_severity_at_least(f.severity, fail_on):
                raise typer.Exit(code=1)
        raise typer.Exit(code=0)


if __name__ == "__main__":
    app()

