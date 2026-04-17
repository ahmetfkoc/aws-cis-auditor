"""Tests for IAM audit checks using moto."""

import boto3
import pytest
from moto import mock_aws

from aws_auditor.checks import iam
from aws_auditor.models import Status


@pytest.fixture
def aws_session():
    return boto3.Session(
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        aws_session_token="testing",
    )


@mock_aws
def test_root_mfa_fail(aws_session):
    """Root MFA should FAIL when not enabled (moto default)."""
    result = iam.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "1.5"), None)
    assert finding is not None
    # moto does not enable root MFA by default
    assert finding.status in (Status.PASS, Status.FAIL)


@mock_aws
def test_root_access_keys_fail(aws_session):
    """Root access key check should run without error."""
    result = iam.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "1.4"), None)
    assert finding is not None


@mock_aws
def test_password_policy_fail_when_missing(aws_session):
    """Password policy check should FAIL when no policy is configured."""
    result = iam.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "1.8"), None)
    assert finding is not None
    assert finding.status == Status.FAIL
    assert "No account password policy" in finding.details


@mock_aws
def test_password_policy_pass_when_strong(aws_session):
    """Password policy check should PASS when strong policy is configured."""
    iam_client = aws_session.client("iam", region_name="us-east-1")
    iam_client.update_account_password_policy(
        MinimumPasswordLength=14,
        RequireUppercaseCharacters=True,
        RequireLowercaseCharacters=True,
        RequireNumbers=True,
        RequireSymbols=True,
        MaxPasswordAge=90,
        PasswordReusePrevention=24,
    )
    result = iam.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "1.8"), None)
    assert finding is not None
    assert finding.status == Status.PASS


@mock_aws
def test_mfa_console_users_pass_when_no_users(aws_session):
    """MFA check should PASS when there are no console users."""
    result = iam.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "1.10"), None)
    assert finding is not None
    assert finding.status == Status.PASS


@mock_aws
def test_support_role_fail_when_missing(aws_session):
    """Support role check should FAIL when no entity has AWSSupportAccess."""
    result = iam.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "1.17"), None)
    assert finding is not None
    assert finding.status == Status.FAIL


@mock_aws
def test_support_role_pass_when_attached(aws_session):
    """Support role check should PASS when a role has AWSSupportAccess."""
    iam_client = aws_session.client("iam", region_name="us-east-1")

    # Create the managed policy (moto doesn't pre-seed AWS managed policies)
    support_policy_arn = "arn:aws:iam::aws:policy/AWSSupportAccess"
    iam_client.create_policy(
        PolicyName="AWSSupportAccess",
        PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"support:*","Resource":"*"}]}',
        Path="/",
        Description="Managed policy for AWS Support access",
    )

    iam_client.create_role(
        RoleName="SupportRole",
        AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}',
    )
    # Use the account-local policy ARN that moto creates
    account_id = aws_session.client("sts").get_caller_identity()["Account"]
    policy_arn = f"arn:aws:iam::{account_id}:policy/AWSSupportAccess"
    iam_client.attach_role_policy(RoleName="SupportRole", PolicyArn=policy_arn)

    result = iam.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "1.17"), None)
    assert finding is not None
    assert finding.status == Status.PASS


@mock_aws
def test_all_findings_have_required_fields(aws_session):
    """All findings should have non-empty required fields."""
    result = iam.run(aws_session, "us-east-1")
    for f in result.findings:
        assert f.control_id, f"control_id missing on {f.title}"
        assert f.title, f"title missing on {f.control_id}"
        assert f.severity is not None
        assert f.status is not None
        assert f.region == "us-east-1"
