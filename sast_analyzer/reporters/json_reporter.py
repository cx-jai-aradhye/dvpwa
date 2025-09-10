from __future__ import annotations

from typing import Any, Dict

import orjson

from ..models import AnalysisResult


def render_json(result: AnalysisResult) -> str:
    def default(obj: Any):
        if hasattr(obj, "model_dump"):
            return obj.model_dump()
        raise TypeError

    return orjson.dumps(
        {
            "tool": result.tool,
            "findings": [f.model_dump() for f in result.findings],
        }
    ).decode("utf-8")

