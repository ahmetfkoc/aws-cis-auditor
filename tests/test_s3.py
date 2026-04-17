"""Tests for S3 audit checks using moto."""

import boto3
import pytest
from moto import mock_aws

from aws_auditor.checks import s3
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
def test_no_buckets_returns_info(aws_session):
    """Should return an INFO finding when no buckets exist."""
    result = s3.run(aws_session, "us-east-1")
    assert len(result.findings) == 1
    assert result.findings[0].control_id == "2.1"


@mock_aws
def test_public_access_block_fail(aws_session):
    """Public access check should FAIL for bucket without Block Public Access."""
    client = aws_session.client("s3", region_name="us-east-1")
    client.create_bucket(Bucket="test-bucket-no-pab")

    result = s3.run(aws_session, "us-east-1")
    pab_findings = [f for f in result.findings if f.control_id == "2.1.5"]
    assert any(f.status == Status.FAIL for f in pab_findings)


@mock_aws
def test_public_access_block_pass(aws_session):
    """Public access check should PASS when all four settings are enabled."""
    client = aws_session.client("s3", region_name="us-east-1")
    bucket = "test-bucket-with-pab"
    client.create_bucket(Bucket=bucket)
    client.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    result = s3.run(aws_session, "us-east-1")
    pab_findings = [f for f in result.findings if f.control_id == "2.1.5" and bucket in f.resource]
    assert all(f.status == Status.PASS for f in pab_findings)


@mock_aws
def test_versioning_fail(aws_session):
    """Versioning check should FAIL for bucket without versioning."""
    client = aws_session.client("s3", region_name="us-east-1")
    client.create_bucket(Bucket="test-no-versioning")

    result = s3.run(aws_session, "us-east-1")
    ver_findings = [f for f in result.findings if f.control_id == "2.1.3"]
    assert any(f.status == Status.FAIL for f in ver_findings)


@mock_aws
def test_versioning_pass(aws_session):
    """Versioning check should PASS when versioning is enabled."""
    client = aws_session.client("s3", region_name="us-east-1")
    bucket = "test-with-versioning"
    client.create_bucket(Bucket=bucket)
    client.put_bucket_versioning(
        Bucket=bucket,
        VersioningConfiguration={"Status": "Enabled"},
    )

    result = s3.run(aws_session, "us-east-1")
    ver_findings = [f for f in result.findings if f.control_id == "2.1.3" and bucket in f.resource]
    assert all(f.status == Status.PASS for f in ver_findings)


@mock_aws
def test_encryption_fail(aws_session):
    """Encryption check should FAIL for bucket without SSE configured."""
    client = aws_session.client("s3", region_name="us-east-1")
    client.create_bucket(Bucket="test-no-encryption")

    result = s3.run(aws_session, "us-east-1")
    enc_findings = [f for f in result.findings if f.control_id == "2.1.1"]
    assert any(f.status == Status.FAIL for f in enc_findings)


@mock_aws
def test_encryption_pass(aws_session):
    """Encryption check should PASS when SSE-S3 is configured."""
    client = aws_session.client("s3", region_name="us-east-1")
    bucket = "test-encrypted"
    client.create_bucket(Bucket=bucket)
    client.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )

    result = s3.run(aws_session, "us-east-1")
    enc_findings = [f for f in result.findings if f.control_id == "2.1.1" and bucket in f.resource]
    assert all(f.status == Status.PASS for f in enc_findings)
