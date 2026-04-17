"""CIS AWS Benchmark v1.5 — Section 3: Logging (CloudTrail)."""

import boto3
from botocore.exceptions import ClientError

from aws_auditor.models import AuditResult, Finding, Severity, Status


def run(session: boto3.Session, region: str) -> AuditResult:
    result = AuditResult()
    ct = session.client("cloudtrail", region_name=region)

    _check_cloudtrail_enabled(ct, region, result)
    _check_cloudtrail_log_validation(ct, region, result)
    _check_cloudtrail_encryption(ct, region, result)
    _check_cloudtrail_s3_public(ct, session, region, result)
    _check_cloudwatch_alarms(session, region, result)

    return result


def _get_trails(ct) -> list[dict]:
    try:
        resp = ct.describe_trails(includeShadowTrails=False)
        return resp.get("trailList", [])
    except ClientError:
        return []


def _check_cloudtrail_enabled(ct, region: str, result: AuditResult) -> None:
    """CIS 3.1 — Ensure CloudTrail is enabled in all regions."""
    try:
        trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
        multi_region = [t for t in trails if t.get("IsMultiRegionTrail", False)]

        active_multi_region = []
        for trail in multi_region:
            try:
                status = ct.get_trail_status(Name=trail["TrailARN"])
                if status.get("IsLogging", False):
                    active_multi_region.append(trail["Name"])
            except ClientError:
                pass

        status = Status.PASS if active_multi_region else Status.FAIL
        result.findings.append(Finding(
            control_id="3.1",
            cis_section="3 - Logging",
            title="CloudTrail enabled in all regions",
            description="At least one multi-region CloudTrail must be active.",
            status=status,
            severity=Severity.CRITICAL,
            resource=f"cloudtrail::{region}",
            region=region,
            details=(
                f"Active multi-region trails: {', '.join(active_multi_region)}"
                if active_multi_region
                else "No active multi-region CloudTrail found."
            ),
            remediation="Create a multi-region CloudTrail in AWS Console → CloudTrail → Create trail.",
        ))
    except ClientError as e:
        result.errors.append(f"[3.1] describe_trails failed: {e}")


def _check_cloudtrail_log_validation(ct, region: str, result: AuditResult) -> None:
    """CIS 3.2 — Ensure CloudTrail log file validation is enabled."""
    try:
        trails = _get_trails(ct)
        if not trails:
            result.findings.append(Finding(
                control_id="3.2",
                cis_section="3 - Logging",
                title="CloudTrail log file validation enabled",
                description="Log file validation ensures logs have not been tampered with.",
                status=Status.FAIL,
                severity=Severity.HIGH,
                resource=f"cloudtrail::{region}",
                region=region,
                details="No trails found in this region.",
                remediation="Enable CloudTrail with log file validation.",
            ))
            return

        failing = [t["Name"] for t in trails if not t.get("LogFileValidationEnabled", False)]
        status = Status.PASS if not failing else Status.FAIL
        result.findings.append(Finding(
            control_id="3.2",
            cis_section="3 - Logging",
            title="CloudTrail log file validation enabled",
            description="Log file validation ensures logs have not been tampered with.",
            status=status,
            severity=Severity.HIGH,
            resource=f"cloudtrail::{region}",
            region=region,
            details=(
                "All trails have log file validation enabled."
                if not failing
                else f"Trails without validation: {', '.join(failing)}"
            ),
            remediation="Enable LogFileValidation on each trail via Console or: "
                        "aws cloudtrail update-trail --name <trail> --enable-log-file-validation",
        ))
    except ClientError as e:
        result.errors.append(f"[3.2] describe_trails failed: {e}")


def _check_cloudtrail_encryption(ct, region: str, result: AuditResult) -> None:
    """CIS 3.7 — Ensure CloudTrail logs are encrypted at rest using KMS."""
    try:
        trails = _get_trails(ct)
        if not trails:
            return

        unencrypted = [t["Name"] for t in trails if not t.get("KMSKeyId")]
        status = Status.PASS if not unencrypted else Status.FAIL
        result.findings.append(Finding(
            control_id="3.7",
            cis_section="3 - Logging",
            title="CloudTrail logs encrypted with KMS",
            description="CloudTrail log files should be encrypted using SSE-KMS.",
            status=status,
            severity=Severity.MEDIUM,
            resource=f"cloudtrail::{region}",
            region=region,
            details=(
                "All trails use KMS encryption."
                if not unencrypted
                else f"Trails without KMS encryption: {', '.join(unencrypted)}"
            ),
            remediation="Update each trail to use a KMS CMK via Console or: "
                        "aws cloudtrail update-trail --name <trail> --kms-key-id <key-arn>",
        ))
    except ClientError as e:
        result.errors.append(f"[3.7] CloudTrail encryption check failed: {e}")


def _check_cloudtrail_s3_public(ct, session: boto3.Session, region: str, result: AuditResult) -> None:
    """CIS 3.3 — Ensure the S3 bucket used by CloudTrail is not publicly accessible."""
    try:
        trails = _get_trails(ct)
        if not trails:
            return

        s3 = session.client("s3")
        public_buckets = []

        for trail in trails:
            bucket = trail.get("S3BucketName")
            if not bucket:
                continue
            try:
                pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
                all_blocked = all([
                    pab.get("BlockPublicAcls", False),
                    pab.get("IgnorePublicAcls", False),
                    pab.get("BlockPublicPolicy", False),
                    pab.get("RestrictPublicBuckets", False),
                ])
                if not all_blocked:
                    public_buckets.append(bucket)
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                    public_buckets.append(bucket)

        status = Status.PASS if not public_buckets else Status.FAIL
        result.findings.append(Finding(
            control_id="3.3",
            cis_section="3 - Logging",
            title="CloudTrail S3 bucket not publicly accessible",
            description="The S3 bucket storing CloudTrail logs must not be publicly accessible.",
            status=status,
            severity=Severity.CRITICAL,
            resource=f"cloudtrail::s3::{region}",
            region=region,
            details=(
                "CloudTrail S3 buckets are properly restricted."
                if not public_buckets
                else f"Public CloudTrail buckets: {', '.join(public_buckets)}"
            ),
            remediation="Enable Block Public Access on the CloudTrail S3 bucket(s).",
        ))
    except ClientError as e:
        result.errors.append(f"[3.3] CloudTrail S3 public check failed: {e}")


def _check_cloudwatch_alarms(session: boto3.Session, region: str, result: AuditResult) -> None:
    """CIS 3.1 (partial) — Ensure CloudTrail integrates with CloudWatch Logs."""
    try:
        ct = session.client("cloudtrail", region_name=region)
        trails = _get_trails(ct)

        trails_with_cw = [t["Name"] for t in trails if t.get("CloudWatchLogsLogGroupArn")]
        status = Status.PASS if trails_with_cw else Status.FAIL

        result.findings.append(Finding(
            control_id="3.4",
            cis_section="3 - Logging",
            title="CloudTrail integrated with CloudWatch Logs",
            description="CloudTrail should stream events to CloudWatch Logs for real-time alerting.",
            status=status,
            severity=Severity.MEDIUM,
            resource=f"cloudtrail::cloudwatch::{region}",
            region=region,
            details=(
                f"Trails streaming to CloudWatch: {', '.join(trails_with_cw)}"
                if trails_with_cw
                else "No trails are configured to send logs to CloudWatch."
            ),
            remediation="Configure CloudTrail → CloudWatch Logs integration and create metric filters for CIS alarms.",
        ))
    except ClientError as e:
        result.errors.append(f"[3.4] CloudWatch Logs check failed: {e}")
