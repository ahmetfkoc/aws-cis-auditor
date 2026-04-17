"""Tests for EC2/security group audit checks using moto."""

import boto3
import pytest
from moto import mock_aws

from aws_auditor.checks import ec2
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
def test_no_open_ssh(aws_session):
    """SSH check should PASS when no SGs allow 0.0.0.0/0 on port 22."""
    result = ec2.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "5.2"), None)
    assert finding is not None
    assert finding.status == Status.PASS


@mock_aws
def test_open_ssh_fails(aws_session):
    """SSH check should FAIL when a security group allows 0.0.0.0/0 on port 22."""
    client = aws_session.client("ec2", region_name="us-east-1")
    sg = client.create_security_group(GroupName="open-ssh", Description="Open SSH")
    client.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }],
    )
    result = ec2.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "5.2"), None)
    assert finding is not None
    assert finding.status == Status.FAIL
    assert sg["GroupId"] in finding.details


@mock_aws
def test_open_rdp_fails(aws_session):
    """RDP check should FAIL when a security group allows 0.0.0.0/0 on port 3389."""
    client = aws_session.client("ec2", region_name="us-east-1")
    sg = client.create_security_group(GroupName="open-rdp", Description="Open RDP")
    client.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 3389,
            "ToPort": 3389,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }],
    )
    result = ec2.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "5.3"), None)
    assert finding is not None
    assert finding.status == Status.FAIL


@mock_aws
def test_ebs_encryption_disabled(aws_session):
    """EBS encryption check should FAIL when disabled by default (moto default)."""
    result = ec2.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "2.2.1"), None)
    assert finding is not None
    assert finding.status == Status.FAIL


@mock_aws
def test_ebs_encryption_enabled(aws_session):
    """EBS encryption check should PASS when enabled by default."""
    client = aws_session.client("ec2", region_name="us-east-1")
    client.enable_ebs_encryption_by_default()
    result = ec2.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "2.2.1"), None)
    assert finding is not None
    assert finding.status == Status.PASS


@mock_aws
def test_imdsv2_no_instances(aws_session):
    """IMDSv2 check should PASS when no instances exist."""
    result = ec2.run(aws_session, "us-east-1")
    finding = next((f for f in result.findings if f.control_id == "5.6"), None)
    assert finding is not None
    assert finding.status == Status.PASS
