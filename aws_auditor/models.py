"""Shared data models for audit findings."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    ERROR = "ERROR"
    INFO = "INFO"


@dataclass
class Finding:
    control_id: str
    title: str
    description: str
    status: Status
    severity: Severity
    resource: str
    region: str
    details: str = ""
    remediation: str = ""
    cis_section: str = ""

    def to_dict(self) -> dict:
        return {
            "control_id": self.control_id,
            "title": self.title,
            "description": self.description,
            "status": self.status.value,
            "severity": self.severity.value,
            "resource": self.resource,
            "region": self.region,
            "details": self.details,
            "remediation": self.remediation,
            "cis_section": self.cis_section,
        }


@dataclass
class AuditResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def passed(self) -> list[Finding]:
        return [f for f in self.findings if f.status == Status.PASS]

    @property
    def failed(self) -> list[Finding]:
        return [f for f in self.findings if f.status == Status.FAIL]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.status == Status.WARNING]

    @property
    def critical_findings(self) -> list[Finding]:
        return [f for f in self.failed if f.severity == Severity.CRITICAL]

    @property
    def high_findings(self) -> list[Finding]:
        return [f for f in self.failed if f.severity == Severity.HIGH]

    def summary(self) -> dict:
        return {
            "total": len(self.findings),
            "passed": len(self.passed),
            "failed": len(self.failed),
            "warnings": len(self.warnings),
            "critical": len(self.critical_findings),
            "high": len(self.high_findings),
            "score": round(len(self.passed) / len(self.findings) * 100, 1) if self.findings else 0,
        }
