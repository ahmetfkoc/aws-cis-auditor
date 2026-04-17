"""Tests for data models."""

import pytest

from aws_auditor.models import AuditResult, Finding, Severity, Status


def make_finding(status: Status, severity: Severity = Severity.MEDIUM) -> Finding:
    return Finding(
        control_id="1.1",
        cis_section="1 - IAM",
        title="Test finding",
        description="Test",
        status=status,
        severity=severity,
        resource="test::resource",
        region="us-east-1",
    )


def test_audit_result_summary_empty():
    result = AuditResult()
    summary = result.summary()
    assert summary["total"] == 0
    assert summary["score"] == 0


def test_audit_result_summary_all_pass():
    result = AuditResult(findings=[
        make_finding(Status.PASS),
        make_finding(Status.PASS),
    ])
    summary = result.summary()
    assert summary["passed"] == 2
    assert summary["failed"] == 0
    assert summary["score"] == 100.0


def test_audit_result_summary_mixed():
    result = AuditResult(findings=[
        make_finding(Status.PASS),
        make_finding(Status.FAIL, Severity.CRITICAL),
        make_finding(Status.FAIL, Severity.HIGH),
        make_finding(Status.WARNING),
    ])
    summary = result.summary()
    assert summary["total"] == 4
    assert summary["passed"] == 1
    assert summary["failed"] == 2
    assert summary["warnings"] == 1
    assert summary["critical"] == 1
    assert summary["high"] == 1
    assert summary["score"] == 25.0


def test_finding_to_dict():
    f = make_finding(Status.FAIL, Severity.HIGH)
    d = f.to_dict()
    assert d["status"] == "FAIL"
    assert d["severity"] == "HIGH"
    assert d["control_id"] == "1.1"
    assert d["region"] == "us-east-1"


def test_critical_findings_filter():
    result = AuditResult(findings=[
        make_finding(Status.FAIL, Severity.CRITICAL),
        make_finding(Status.FAIL, Severity.HIGH),
        make_finding(Status.PASS, Severity.CRITICAL),
    ])
    assert len(result.critical_findings) == 1
    assert result.critical_findings[0].severity == Severity.CRITICAL
    assert result.critical_findings[0].status == Status.FAIL
