"""CIS AWS Benchmark v1.5 — Section 5: Networking / EC2 Security Groups."""

import boto3
from botocore.exceptions import ClientError

from aws_auditor.models import AuditResult, Finding, Severity, Status


def run(session: boto3.Session, region: str) -> AuditResult:
    result = AuditResult()
    ec2 = session.client("ec2", region_name=region)

    _check_unrestricted_ssh(ec2, region, result)
    _check_unrestricted_rdp(ec2, region, result)
    _check_default_sg_open(ec2, region, result)
    _check_ebs_encryption(ec2, region, result)
    _check_imdsv2(ec2, region, result)

    return result


def _get_all_security_groups(ec2) -> list[dict]:
    paginator = ec2.get_paginator("describe_security_groups")
    groups = []
    for page in paginator.paginate():
        groups.extend(page["SecurityGroups"])
    return groups


def _has_open_cidr(rules: list[dict], port: int) -> list[str]:
    """Return list of group IDs that allow unrestricted access to the given port."""
    offenders = []
    for rule in rules:
        from_port = rule.get("FromPort", 0)
        to_port = rule.get("ToPort", 65535)
        ip_protocol = rule.get("IpProtocol", "-1")

        if ip_protocol not in ("tcp", "-1") and ip_protocol != "-1":
            if ip_protocol != "tcp":
                continue

        port_in_range = (ip_protocol == "-1") or (from_port <= port <= to_port)
        if not port_in_range:
            continue

        for cidr in rule.get("IpRanges", []):
            if cidr.get("CidrIp") in ("0.0.0.0/0",):
                offenders.append("0.0.0.0/0")
        for cidr6 in rule.get("Ipv6Ranges", []):
            if cidr6.get("CidrIpv6") == "::/0":
                offenders.append("::/0")

    return offenders


def _check_unrestricted_ssh(ec2, region: str, result: AuditResult) -> None:
    """CIS 5.2 — Ensure no security groups allow unrestricted ingress on port 22 (SSH)."""
    try:
        groups = _get_all_security_groups(ec2)
        open_groups = []

        for sg in groups:
            cidrs = _has_open_cidr(sg.get("IpPermissions", []), 22)
            if cidrs:
                open_groups.append(f"{sg['GroupId']} ({sg.get('GroupName', '')})")

        status = Status.PASS if not open_groups else Status.FAIL
        result.findings.append(Finding(
            control_id="5.2",
            cis_section="5 - Networking",
            title="No security groups allow unrestricted SSH (port 22)",
            description="Security groups should not allow unrestricted inbound access on port 22.",
            status=status,
            severity=Severity.CRITICAL,
            resource=f"ec2::security-groups::{region}",
            region=region,
            details=(
                "No security groups allow 0.0.0.0/0 on port 22."
                if not open_groups
                else f"Open SSH access: {', '.join(open_groups)}"
            ),
            remediation="Restrict SSH to known IP ranges or use AWS Systems Manager Session Manager instead.",
        ))
    except ClientError as e:
        result.errors.append(f"[5.2] describe_security_groups failed: {e}")


def _check_unrestricted_rdp(ec2, region: str, result: AuditResult) -> None:
    """CIS 5.3 — Ensure no security groups allow unrestricted ingress on port 3389 (RDP)."""
    try:
        groups = _get_all_security_groups(ec2)
        open_groups = []

        for sg in groups:
            cidrs = _has_open_cidr(sg.get("IpPermissions", []), 3389)
            if cidrs:
                open_groups.append(f"{sg['GroupId']} ({sg.get('GroupName', '')})")

        status = Status.PASS if not open_groups else Status.FAIL
        result.findings.append(Finding(
            control_id="5.3",
            cis_section="5 - Networking",
            title="No security groups allow unrestricted RDP (port 3389)",
            description="Security groups should not allow unrestricted inbound access on port 3389.",
            status=status,
            severity=Severity.CRITICAL,
            resource=f"ec2::security-groups::{region}",
            region=region,
            details=(
                "No security groups allow 0.0.0.0/0 on port 3389."
                if not open_groups
                else f"Open RDP access: {', '.join(open_groups)}"
            ),
            remediation="Restrict RDP to known IP ranges or use AWS Systems Manager Fleet Manager.",
        ))
    except ClientError as e:
        result.errors.append(f"[5.3] describe_security_groups failed: {e}")


def _check_default_sg_open(ec2, region: str, result: AuditResult) -> None:
    """CIS 5.4 — Ensure the default security group restricts all traffic."""
    try:
        groups = _get_all_security_groups(ec2)
        open_defaults = []

        for sg in groups:
            if sg.get("GroupName") != "default":
                continue
            has_ingress = bool(sg.get("IpPermissions"))
            has_egress = any(
                r.get("IpProtocol") == "-1" and
                any(c.get("CidrIp") == "0.0.0.0/0" for c in r.get("IpRanges", []))
                for r in sg.get("IpPermissionsEgress", [])
            )
            if has_ingress or has_egress:
                open_defaults.append(f"{sg['GroupId']} (VPC: {sg.get('VpcId', 'classic')})")

        status = Status.PASS if not open_defaults else Status.FAIL
        result.findings.append(Finding(
            control_id="5.4",
            cis_section="5 - Networking",
            title="Default security groups restrict all traffic",
            description="Default VPC security groups should not allow any ingress or egress traffic.",
            status=status,
            severity=Severity.HIGH,
            resource=f"ec2::security-groups::{region}",
            region=region,
            details=(
                "All default security groups are properly restricted."
                if not open_defaults
                else f"Open default SGs: {', '.join(open_defaults)}"
            ),
            remediation="Remove all inbound and outbound rules from default security groups.",
        ))
    except ClientError as e:
        result.errors.append(f"[5.4] describe_security_groups failed: {e}")


def _check_ebs_encryption(ec2, region: str, result: AuditResult) -> None:
    """CIS 2.2.1 — Ensure EBS volume encryption is enabled by default."""
    try:
        resp = ec2.get_ebs_encryption_by_default()
        enabled = resp.get("EbsEncryptionByDefault", False)
        result.findings.append(Finding(
            control_id="2.2.1",
            cis_section="2 - Storage",
            title="EBS encryption by default enabled",
            description="New EBS volumes should be encrypted by default.",
            status=Status.PASS if enabled else Status.FAIL,
            severity=Severity.HIGH,
            resource=f"ec2::ebs-encryption::{region}",
            region=region,
            details=f"EBS encryption by default: {'Enabled' if enabled else 'Disabled'}",
            remediation="Run: aws ec2 enable-ebs-encryption-by-default --region " + region,
        ))
    except ClientError as e:
        result.errors.append(f"[2.2.1] get_ebs_encryption_by_default failed: {e}")


def _check_imdsv2(ec2, region: str, result: AuditResult) -> None:
    """CIS 5.6 — Ensure EC2 instances use IMDSv2 (metadata service v2)."""
    try:
        paginator = ec2.get_paginator("describe_instances")
        imdsv1_instances = []

        for page in paginator.paginate():
            for reservation in page["Reservations"]:
                for instance in reservation["Instances"]:
                    if instance["State"]["Name"] not in ("running", "stopped"):
                        continue
                    metadata_options = instance.get("MetadataOptions", {})
                    http_tokens = metadata_options.get("HttpTokens", "optional")
                    if http_tokens != "required":
                        iid = instance["InstanceId"]
                        name_tags = [t["Value"] for t in instance.get("Tags", []) if t["Key"] == "Name"]
                        label = f"{iid} ({name_tags[0]})" if name_tags else iid
                        imdsv1_instances.append(label)

        status = Status.PASS if not imdsv1_instances else Status.FAIL
        result.findings.append(Finding(
            control_id="5.6",
            cis_section="5 - Networking",
            title="EC2 instances require IMDSv2",
            description="IMDSv2 prevents SSRF-based metadata credential theft attacks.",
            status=status,
            severity=Severity.HIGH,
            resource=f"ec2::instances::{region}",
            region=region,
            details=(
                "All running/stopped instances require IMDSv2."
                if not imdsv1_instances
                else f"IMDSv1-allowed instances: {', '.join(imdsv1_instances[:5])}"
                + (" (and more...)" if len(imdsv1_instances) > 5 else "")
            ),
            remediation="Run: aws ec2 modify-instance-metadata-options --instance-id <id> "
                        "--http-tokens required --region " + region,
        ))
    except ClientError as e:
        result.errors.append(f"[5.6] describe_instances failed: {e}")
