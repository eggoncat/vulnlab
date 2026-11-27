from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Optional

MAX_EVIDENCE = 400


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.index(self)


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


@dataclass
class Finding:
    id: str
    title: str
    severity: Severity
    owasp: str
    cwe: str
    description: str
    evidence: str
    remediation: str
    url: str = ""

    def __post_init__(self):
        if len(self.evidence) > MAX_EVIDENCE:
            self.evidence = self.evidence[:MAX_EVIDENCE] + "..."

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class ScanContext:
    """Everything a check needs. Checks append skip/failure messages to `notes`."""
    base_url: str
    anon: Any                              # unauthenticated ScopedSession
    timeout: int = 5
    allow_write: bool = True
    auth: Optional[Any] = None             # logged-in ScopedSession (None if login failed)
    login_set_cookies: list = field(default_factory=list)
    notes: list = field(default_factory=list)


@dataclass
class ScanResult:
    target: str
    started_at: str
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    def counts(self) -> dict:
        counts = {s.value: 0 for s in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "tool": "sentinel_scan",
            "version": "1.0",
            "target": self.target,
            "scanned_at": self.started_at,
            "summary": self.counts(),
            "findings": [f.to_dict() for f in self.findings],
            "notes": self.notes,
        }