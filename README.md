# SAST Analyzer

Analyze SAST logs (SARIF, Semgrep) and generate reports.

## Quick start

```bash
# Install deps (user site)
python3 -m pip install --user rich typer pydantic orjson

# Run on examples
python3 -m sast_analyzer.cli /workspace/examples/semgrep.json --reporter json
python3 -m sast_analyzer.cli /workspace/examples/sample.sarif --reporter md
```


## Features
- Parse SARIF and Semgrep
- Reporters: JSON, Markdown
- Filters: severity, rule ids
- Baseline comparison
- Fail-on thresholds
