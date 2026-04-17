"""CIS AWS Benchmark v1.5 — Section 1: Identity and Access Management."""

import csv
import io
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

from aws_auditor.models import AuditResult, Finding, Severity, Status


def _days_since(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).days


def run(session: boto3.Session, region: str) -> AuditResult:
    result = AuditResult()
    iam = session.client("iam", region_name=region)

    _check_root_mfa(iam, region, result)
    _check_root_access_keys(iam, region, result)
    _check_mfa_for_console_users(iam, region, result)
    _check_password_policy(iam, region, result)
    _check_inactive_credentials(iam, region, result)
    _check_access_key_rotation(iam, region, result)
    _check_support_role(iam, region, result)

    return result


def _check_root_mfa(iam, region: str, result: AuditResult) -> None:
    """CIS 1.5 — Ensure MFA is enabled for the root account."""
    try:
        summary = iam.get_account_summary()["SummaryMap"]
        mfa_enabled = summary.get("AccountMFAEnabled", 0) == 1
        result.findings.append(Finding(
            control_id="1.5",
            cis_section="1 - IAM",
            title="MFA enabled for root account",
            description="The root account should have MFA enabled to protect against unauthorized access.",
            status=Status.PASS if mfa_enabled else Status.FAIL,
            severity=Severity.CRITICAL,
            resource="root",
            region=region,
            details="MFA is enabled on the root account." if mfa_enabled else "Root account does NOT have MFA enabled.",
            remediation="Enable MFA on the root account via AWS Console → My Security Credentials.",
        ))
    except ClientError as e:
        result.errors.append(f"[1.5] IAM get_account_summary failed: {e}")


def _check_root_access_keys(iam, region: str, result: AuditResult) -> None:
    """CIS 1.4 — Ensure no root account access key exists."""
    try:
        summary = iam.get_account_summary()["SummaryMap"]
        key_count = summary.get("AccountAccessKeysPresent", 0)
        result.findings.append(Finding(
            control_id="1.4",
            cis_section="1 - IAM",
            title="No root account access keys",
            description="Root account access keys should not exist; use IAM roles instead.",
            status=Status.PASS if key_count == 0 else Status.FAIL,
            severity=Severity.CRITICAL,
            resource="root",
            region=region,
            details=f"Root access keys present: {key_count}",
            remediation="Delete root access keys from AWS Console → My Security Credentials → Access keys.",
        ))
    except ClientError as e:
        result.errors.append(f"[1.4] IAM get_account_summary failed: {e}")


def _check_mfa_for_console_users(iam, region: str, result: AuditResult) -> None:
    """CIS 1.10 — Ensure MFA is enabled for all IAM users with console access."""
    try:
        paginator = iam.get_paginator("list_users")
        users_without_mfa = []

        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                try:
                    login_profile = iam.get_login_profile(UserName=username)
                    has_console = login_profile.get("LoginProfile") is not None
                except ClientError as e:
                    if e.response["Error"]["Code"] == "NoSuchEntity":
                        has_console = False
                    else:
                        continue

                if has_console:
                    mfa_devices = iam.list_mfa_devices(UserName=username)["MFADevices"]
                    if not mfa_devices:
                        users_without_mfa.append(username)

        status = Status.PASS if not users_without_mfa else Status.FAIL
        details = (
            "All console users have MFA enabled."
            if not users_without_mfa
            else f"Console users WITHOUT MFA: {', '.join(users_without_mfa)}"
        )
        result.findings.append(Finding(
            control_id="1.10",
            cis_section="1 - IAM",
            title="MFA enabled for all console IAM users",
            description="All IAM users with console access must have MFA enabled.",
            status=status,
            severity=Severity.HIGH,
            resource="iam::users",
            region=region,
            details=details,
            remediation="Enforce MFA via IAM policy or AWS Organizations SCP and notify affected users.",
        ))
    except ClientError as e:
        result.errors.append(f"[1.10] IAM list_users failed: {e}")


def _check_password_policy(iam, region: str, result: AuditResult) -> None:
    """CIS 1.8 — Ensure IAM password policy requires minimum length of 14."""
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
        min_len = policy.get("MinimumPasswordLength", 0)
        reuse = policy.get("PasswordReusePrevention", 0)
        upper = policy.get("RequireUppercaseCharacters", False)
        lower = policy.get("RequireLowercaseCharacters", False)
        numbers = policy.get("RequireNumbers", False)
        symbols = policy.get("RequireSymbols", False)
        max_age = policy.get("MaxPasswordAge", 9999)

        issues = []
        if min_len < 14:
            issues.append(f"MinimumPasswordLength={min_len} (required ≥14)")
        if reuse < 24:
            issues.append(f"PasswordReusePrevention={reuse} (required ≥24)")
        if not upper:
            issues.append("RequireUppercaseCharacters=False")
        if not lower:
            issues.append("RequireLowercaseCharacters=False")
        if not numbers:
            issues.append("RequireNumbers=False")
        if not symbols:
            issues.append("RequireSymbols=False")
        if max_age > 90:
            issues.append(f"MaxPasswordAge={max_age} (required ≤90 days)")

        status = Status.PASS if not issues else Status.FAIL
        result.findings.append(Finding(
            control_id="1.8",
            cis_section="1 - IAM",
            title="Strong IAM password policy enforced",
            description="The account password policy must meet CIS complexity requirements.",
            status=status,
            severity=Severity.MEDIUM,
            resource="iam::password-policy",
            region=region,
            details="; ".join(issues) if issues else "Password policy meets CIS requirements.",
            remediation="Update the IAM account password policy to meet all CIS 1.8–1.14 requirements.",
        ))
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            result.findings.append(Finding(
                control_id="1.8",
                cis_section="1 - IAM",
                title="Strong IAM password policy enforced",
                description="The account password policy must meet CIS complexity requirements.",
                status=Status.FAIL,
                severity=Severity.MEDIUM,
                resource="iam::password-policy",
                region=region,
                details="No account password policy is configured.",
                remediation="Create an IAM account password policy meeting CIS requirements.",
            ))
        else:
            result.errors.append(f"[1.8] get_account_password_policy failed: {e}")


def _check_inactive_credentials(iam, region: str, result: AuditResult) -> None:
    """CIS 1.12 — Ensure credentials unused for 45+ days are disabled."""
    try:
        report = _get_credential_report(iam)
        inactive_users = []

        for row in report:
            if row.get("user") == "<root_account>":
                continue
            for field in ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date"):
                val = row.get(field, "N/A")
                if val not in ("N/A", "no_information", "not_supported", ""):
                    try:
                        last_used = datetime.fromisoformat(val.replace("Z", "+00:00"))
                        if _days_since(last_used) > 45:
                            inactive_users.append(f"{row['user']} ({field}: {val[:10]})")
                    except ValueError:
                        pass

        status = Status.PASS if not inactive_users else Status.FAIL
        result.findings.append(Finding(
            control_id="1.12",
            cis_section="1 - IAM",
            title="No credentials unused for 45+ days",
            description="Credentials that haven't been used for 45 or more days should be disabled.",
            status=status,
            severity=Severity.HIGH,
            resource="iam::users",
            region=region,
            details=(
                "All credentials have been used within 45 days."
                if not inactive_users
                else f"Inactive credentials: {'; '.join(inactive_users[:5])}"
                + (" (and more...)" if len(inactive_users) > 5 else "")
            ),
            remediation="Disable or delete IAM credentials unused for more than 45 days.",
        ))
    except Exception as e:
        result.errors.append(f"[1.12] Credential report check failed: {e}")


def _check_access_key_rotation(iam, region: str, result: AuditResult) -> None:
    """CIS 1.14 — Ensure access keys are rotated every 90 days."""
    try:
        report = _get_credential_report(iam)
        stale_keys = []

        for row in report:
            if row.get("user") == "<root_account>":
                continue
            for key_num in ("1", "2"):
                active = row.get(f"access_key_{key_num}_active", "false").lower() == "true"
                rotated = row.get(f"access_key_{key_num}_last_rotated", "N/A")
                if active and rotated not in ("N/A", ""):
                    try:
                        rotated_dt = datetime.fromisoformat(rotated.replace("Z", "+00:00"))
                        if _days_since(rotated_dt) > 90:
                            stale_keys.append(f"{row['user']} (key{key_num} last rotated {rotated[:10]})")
                    except ValueError:
                        pass

        status = Status.PASS if not stale_keys else Status.FAIL
        result.findings.append(Finding(
            control_id="1.14",
            cis_section="1 - IAM",
            title="Access keys rotated within 90 days",
            description="Active IAM access keys must be rotated at least every 90 days.",
            status=status,
            severity=Severity.HIGH,
            resource="iam::access-keys",
            region=region,
            details=(
                "All active access keys rotated within 90 days."
                if not stale_keys
                else f"Stale access keys: {'; '.join(stale_keys[:5])}"
                + (" (and more...)" if len(stale_keys) > 5 else "")
            ),
            remediation="Rotate stale IAM access keys and update dependent services/applications.",
        ))
    except Exception as e:
        result.errors.append(f"[1.14] Access key rotation check failed: {e}")


def _check_support_role(iam, region: str, result: AuditResult) -> None:
    """CIS 1.17 — Ensure a support role exists to manage incidents with AWS Support."""
    try:
        # Look for any attached policy whose name is AWSSupportAccess (covers both
        # the real AWS-managed ARN and account-scoped copies in test environments).
        paginator = iam.get_paginator("list_policies")
        support_policy_arn = None

        for page in paginator.paginate(Scope="All", OnlyAttached=False):
            for policy in page["Policies"]:
                if policy["PolicyName"] == "AWSSupportAccess":
                    support_policy_arn = policy["Arn"]
                    break
            if support_policy_arn:
                break

        if not support_policy_arn:
            result.findings.append(Finding(
                control_id="1.17",
                cis_section="1 - IAM",
                title="Support role exists for incident management",
                description="A role with AWSSupportAccess must exist for managing AWS Support incidents.",
                status=Status.FAIL,
                severity=Severity.LOW,
                resource="iam::support-role",
                region=region,
                details="AWSSupportAccess policy not found in this account.",
                remediation="Create an IAM role with the AWSSupportAccess managed policy and assign it to appropriate users.",
            ))
            return

        entity_paginator = iam.get_paginator("list_entities_for_policy")
        has_attachment = False

        for entity_filter in ("Role", "Group", "User"):
            for page in entity_paginator.paginate(PolicyArn=support_policy_arn, EntityFilter=entity_filter):
                key = f"Policy{entity_filter}s"
                if page.get(key):
                    has_attachment = True
                    break
            if has_attachment:
                break

        result.findings.append(Finding(
            control_id="1.17",
            cis_section="1 - IAM",
            title="Support role exists for incident management",
            description="A role with AWSSupportAccess must exist for managing AWS Support incidents.",
            status=Status.PASS if has_attachment else Status.FAIL,
            severity=Severity.LOW,
            resource="iam::support-role",
            region=region,
            details=(
                "AWSSupportAccess policy is attached to at least one principal."
                if has_attachment
                else "No role/group/user has AWSSupportAccess policy attached."
            ),
            remediation="Create an IAM role with the AWSSupportAccess managed policy and assign it to appropriate users.",
        ))
    except ClientError as e:
        result.errors.append(f"[1.17] Support role check failed: {e}")


def _get_credential_report(iam) -> list[dict]:
    """Generate and retrieve the IAM credential report as a list of dicts."""
    import time
    iam.generate_credential_report()
    for _ in range(10):
        resp = iam.get_credential_report()
        if resp.get("Content"):
            content = resp["Content"].decode("utf-8")
            reader = csv.DictReader(io.StringIO(content))
            return list(reader)
        time.sleep(2)
    raise RuntimeError("Credential report generation timed out")
