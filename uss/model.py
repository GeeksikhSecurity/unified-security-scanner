"""Shared data types."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITIES = ("low", "medium", "high", "critical")

# Engine states. Only OK and NOT_APPLICABLE count as covered.
OK = "ok"
NOT_APPLICABLE = "not-applicable"
NOT_INSTALLED = "not-installed"
SELFTEST_FAILED = "selftest-failed"
ERROR = "error"
COVERED = (OK, NOT_APPLICABLE)

# Rules that report a file the engine could not read in full.
UNREAD = ("file-unread", "code-unread", "trust-unread", "pipeline-unread")


class ToolMissing(Exception):
    """An external scanner is not on PATH."""


class SelfTestFailed(Exception):
    """An engine did not detect its planted sample."""


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str
    engine: str = ""
    context: str = ""  # stable, non-secret text that tells similar findings apart
    controls: list[str] = field(default_factory=list)
    accepted: dict | None = None
    columns: tuple[int, int] = (0, 0)  # where a secret sits on its line, to spot duplicates

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r} for {self.rule}")
        self.line = max(1, int(self.line or 1))

    @property
    def fingerprint(self) -> str:
        raw = "\0".join((self.rule, self.path, self.context or str(self.line)))
        return hashlib.sha256(raw.encode(errors="surrogateescape")).hexdigest()[:24]

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("context")
        data.pop("columns")
        data["fingerprint"] = self.fingerprint
        return data


@dataclass
class EngineResult:
    name: str
    status: str
    detail: str = ""
    version: str = ""
    seconds: float = 0.0
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "version": self.version,
            "seconds": round(self.seconds, 2),
            "findings": len(self.findings),
        }


def at_least(severity: str, threshold: str) -> bool:
    return SEVERITIES.index(severity) >= SEVERITIES.index(threshold)
