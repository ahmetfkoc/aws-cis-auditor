"""CIS AWS Benchmark v1.5 — Section 2: Storage (S3)."""

import boto3
from botocore.exceptions import ClientError

from aws_auditor.models import AuditResult, Finding, Severity, Status


def run(session: boto3.Session, region: str) -> AuditResult:
    result = AuditResult()
    s3 = session.client("s3", region_name=region)

    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError as e:
        result.errors.append(f"[S3] list_buckets failed: {e}")
        return result

    if not buckets:
        result.findings.append(Finding(
            control_id="2.1",
            cis_section="2 - S3",
            title="S3 bucket public access blocked",
            description="All S3 buckets should block public access.",
            status=Status.INFO,
            severity=Severity.INFO,
            resource="s3::*",
            region=region,
            details="No S3 buckets found in this account.",
        ))
        return result

    for bucket in buckets:
        name = bucket["Name"]
        _check_bucket_public_access(s3, name, region, result)
        _check_bucket_versioning(s3, name, region, result)
        _check_bucket_encryption(s3, name, region, result)
        _check_bucket_logging(s3, name, region, result)

    return result


def _check_bucket_public_access(s3, bucket: str, region: str, result: AuditResult) -> None:
    """CIS 2.1.5 — Ensure S3 buckets use 'Block Public Access' settings."""
    try:
        pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        all_blocked = all([
            pab.get("BlockPublicAcls", False),
            pab.get("IgnorePublicAcls", False),
            pab.get("BlockPublicPolicy", False),
            pab.get("RestrictPublicBuckets", False),
        ])
        status = Status.PASS if all_blocked else Status.FAIL
        details = (
            "All four Block Public Access settings are enabled."
            if all_blocked
            else f"Partial block: BlockPublicAcls={pab.get('BlockPublicAcls')}, "
                 f"IgnorePublicAcls={pab.get('IgnorePublicAcls')}, "
                 f"BlockPublicPolicy={pab.get('BlockPublicPolicy')}, "
                 f"RestrictPublicBuckets={pab.get('RestrictPublicBuckets')}"
        )
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            status = Status.FAIL
            details = "Block Public Access is not configured (no configuration found)."
        else:
            result.errors.append(f"[2.1.5] get_public_access_block for {bucket}: {e}")
            return

    result.findings.append(Finding(
        control_id="2.1.5",
        cis_section="2 - S3",
        title=f"S3 block public access: {bucket}",
        description="S3 buckets should block all forms of public access.",
        status=status,
        severity=Severity.CRITICAL,
        resource=f"s3::{bucket}",
        region=region,
        details=details,
        remediation=f"Run: aws s3api put-public-access-block --bucket {bucket} "
                    "--public-access-block-configuration 'BlockPublicAcls=true,IgnorePublicAcls=true,"
                    "BlockPublicPolicy=true,RestrictPublicBuckets=true'",
    ))


def _check_bucket_versioning(s3, bucket: str, region: str, result: AuditResult) -> None:
    """CIS 2.1.3 — Ensure S3 bucket versioning is enabled."""
    try:
        resp = s3.get_bucket_versioning(Bucket=bucket)
        enabled = resp.get("Status") == "Enabled"
        result.findings.append(Finding(
            control_id="2.1.3",
            cis_section="2 - S3",
            title=f"S3 versioning enabled: {bucket}",
            description="Versioning protects against accidental deletion and overwrites.",
            status=Status.PASS if enabled else Status.FAIL,
            severity=Severity.MEDIUM,
            resource=f"s3::{bucket}",
            region=region,
            details=f"Versioning status: {resp.get('Status', 'Disabled')}",
            remediation=f"Run: aws s3api put-bucket-versioning --bucket {bucket} "
                        "--versioning-configuration Status=Enabled",
        ))
    except ClientError as e:
        result.errors.append(f"[2.1.3] get_bucket_versioning for {bucket}: {e}")


def _check_bucket_encryption(s3, bucket: str, region: str, result: AuditResult) -> None:
    """CIS 2.1.1 — Ensure S3 bucket server-side encryption is enabled."""
    try:
        s3.get_bucket_encryption(Bucket=bucket)
        status = Status.PASS
        details = "Server-side encryption is enabled."
    except ClientError as e:
        if e.response["Error"]["Code"] in ("ServerSideEncryptionConfigurationNotFoundError",
                                            "NoSuchBucket"):
            status = Status.FAIL
            details = "Server-side encryption is NOT configured."
        else:
            result.errors.append(f"[2.1.1] get_bucket_encryption for {bucket}: {e}")
            return

    result.findings.append(Finding(
        control_id="2.1.1",
        cis_section="2 - S3",
        title=f"S3 server-side encryption: {bucket}",
        description="All S3 buckets must have default server-side encryption enabled.",
        status=status,
        severity=Severity.HIGH,
        resource=f"s3::{bucket}",
        region=region,
        details=details,
        remediation=f"Enable SSE-S3 or SSE-KMS on bucket {bucket} via Console or CLI.",
    ))


def _check_bucket_logging(s3, bucket: str, region: str, result: AuditResult) -> None:
    """CIS 2.1.2 — Ensure S3 bucket access logging is enabled."""
    try:
        resp = s3.get_bucket_logging(Bucket=bucket)
        has_logging = "LoggingEnabled" in resp
        result.findings.append(Finding(
            control_id="2.1.2",
            cis_section="2 - S3",
            title=f"S3 access logging enabled: {bucket}",
            description="Server access logging provides detailed records of requests made to a bucket.",
            status=Status.PASS if has_logging else Status.FAIL,
            severity=Severity.LOW,
            resource=f"s3::{bucket}",
            region=region,
            details=(
                f"Logging to: {resp['LoggingEnabled'].get('TargetBucket')}"
                if has_logging
                else "Access logging is not enabled."
            ),
            remediation=f"Enable access logging on bucket {bucket} and direct logs to a dedicated audit bucket.",
        ))
    except ClientError as e:
        result.errors.append(f"[2.1.2] get_bucket_logging for {bucket}: {e}")
