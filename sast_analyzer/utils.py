import hashlib
from typing import Iterable, Optional

from .models import Severity


def compute_fingerprint(parts: Iterable[Optional[str]]) -> str:
    joined = "|".join([(p or "").strip() for p in parts])
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def normalize_severity(value: Optional[str], default: Severity = Severity.MEDIUM) -> Severity:
    if value is None:
        return default
    v = value.strip().lower()
    mapping = {
        "critical": Severity.CRITICAL,
        "blocker": Severity.CRITICAL,
        "high": Severity.HIGH,
        "error": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "warning": Severity.MEDIUM,
        "low": Severity.LOW,
        "note": Severity.LOW,
        "minor": Severity.LOW,
        "info": Severity.INFO,
        "information": Severity.INFO,
        "none": Severity.INFO,
    }
    return mapping.get(v, default)


SEVERITY_ORDER = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


def is_severity_at_least(severity: Severity, minimum: Severity) -> bool:
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[minimum]

