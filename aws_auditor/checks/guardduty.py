"""CIS AWS Benchmark v1.5 — Section 4: Monitoring (GuardDuty)."""

import boto3
from botocore.exceptions import ClientError

from aws_auditor.models import AuditResult, Finding, Severity, Status


def run(session: boto3.Session, region: str) -> AuditResult:
    result = AuditResult()
    gd = session.client("guardduty", region_name=region)

    _check_guardduty_enabled(gd, region, result)

    return result


def _check_guardduty_enabled(gd, region: str, result: AuditResult) -> None:
    """CIS 4.1 — Ensure GuardDuty is enabled."""
    try:
        detectors = gd.list_detectors().get("DetectorIds", [])

        if not detectors:
            result.findings.append(Finding(
                control_id="4.1",
                cis_section="4 - Monitoring",
                title="GuardDuty enabled",
                description="GuardDuty provides intelligent threat detection for AWS workloads.",
                status=Status.FAIL,
                severity=Severity.HIGH,
                resource=f"guardduty::{region}",
                region=region,
                details="GuardDuty is not enabled in this region.",
                remediation=f"Enable GuardDuty: aws guardduty create-detector --enable --region {region}",
            ))
            return

        active_detectors = []
        for detector_id in detectors:
            try:
                det = gd.get_detector(DetectorId=detector_id)
                if det.get("Status") == "ENABLED":
                    active_detectors.append(detector_id)
            except ClientError:
                pass

        status = Status.PASS if active_detectors else Status.FAIL
        result.findings.append(Finding(
            control_id="4.1",
            cis_section="4 - Monitoring",
            title="GuardDuty enabled",
            description="GuardDuty provides intelligent threat detection for AWS workloads.",
            status=status,
            severity=Severity.HIGH,
            resource=f"guardduty::{region}",
            region=region,
            details=(
                f"GuardDuty is active. Detector ID(s): {', '.join(active_detectors)}"
                if active_detectors
                else "GuardDuty detector(s) exist but none are ENABLED."
            ),
            remediation=f"Enable your GuardDuty detector: aws guardduty update-detector --detector-id <id> "
                        f"--enable --region {region}",
        ))
    except ClientError as e:
        result.errors.append(f"[4.1] GuardDuty check failed: {e}")
