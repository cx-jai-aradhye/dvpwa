from enum import Enum
from typing import Optional, List
from pydantic import BaseModel, Field

class Severity(str, Enum):
    CRITICAL = 'critical'
    HIGH = 'high'
    MEDIUM = 'medium'
    LOW = 'low'
    INFO = 'info'

class Location(BaseModel):
    file: str
    start_line: int = Field(ge=1)
    start_col: Optional[int] = Field(default=None, ge=1)
    end_line: Optional[int] = Field(default=None, ge=1)
    end_col: Optional[int] = Field(default=None, ge=1)

class Finding(BaseModel):
    id: str
    rule_id: str
    message: str
    severity: Severity
    location: Location
    cwe: Optional[List[str]] = None
    tool: str
    fingerprint: Optional[str] = None

class AnalysisResult(BaseModel):
    findings: List[Finding] = Field(default_factory=list)
    tool: Optional[str] = None
