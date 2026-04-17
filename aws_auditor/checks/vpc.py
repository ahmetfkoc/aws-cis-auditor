"""CIS AWS Benchmark v1.5 — Section 5: VPC Networking Controls."""

import boto3
from botocore.exceptions import ClientError

from aws_auditor.models import AuditResult, Finding, Severity, Status


def run(session: boto3.Session, region: str) -> AuditResult:
    result = AuditResult()
    ec2 = session.client("ec2", region_name=region)

    _check_vpc_flow_logs(ec2, region, result)
    _check_default_vpc_usage(ec2, region, result)
    _check_nacl_unrestricted(ec2, region, result)

    return result


def _check_vpc_flow_logs(ec2, region: str, result: AuditResult) -> None:
    """CIS 3.9 — Ensure VPC flow logging is enabled in all VPCs."""
    try:
        vpcs = ec2.describe_vpcs()["Vpcs"]
        if not vpcs:
            result.findings.append(Finding(
                control_id="3.9",
                cis_section="3 - Logging",
                title="VPC flow logging enabled",
                description="Flow logs capture IP traffic information for VPC network interfaces.",
                status=Status.INFO,
                severity=Severity.INFO,
                resource=f"vpc::{region}",
                region=region,
                details="No VPCs found in this region.",
            ))
            return

        flow_logs = ec2.describe_flow_logs()["FlowLogs"]
        logged_vpcs = {fl["ResourceId"] for fl in flow_logs if fl.get("FlowLogStatus") == "ACTIVE"}

        missing = [v["VpcId"] for v in vpcs if v["VpcId"] not in logged_vpcs]
        status = Status.PASS if not missing else Status.FAIL

        result.findings.append(Finding(
            control_id="3.9",
            cis_section="3 - Logging",
            title="VPC flow logging enabled for all VPCs",
            description="Flow logs capture IP traffic information for VPC network interfaces.",
            status=status,
            severity=Severity.MEDIUM,
            resource=f"vpc::{region}",
            region=region,
            details=(
                "All VPCs have flow logging enabled."
                if not missing
                else f"VPCs without flow logs: {', '.join(missing)}"
            ),
            remediation="Enable VPC Flow Logs for each VPC via: "
                        "aws ec2 create-flow-logs --resource-type VPC --resource-ids <vpc-id> "
                        "--traffic-type ALL --log-destination-type cloud-watch-logs",
        ))
    except ClientError as e:
        result.errors.append(f"[3.9] VPC flow logs check failed: {e}")


def _check_default_vpc_usage(ec2, region: str, result: AuditResult) -> None:
    """CIS 5.1 — Ensure the default VPC does not have resources deployed (or is deleted)."""
    try:
        vpcs = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]

        if not vpcs:
            result.findings.append(Finding(
                control_id="5.1",
                cis_section="5 - Networking",
                title="Default VPC not in use",
                description="The default VPC should be deleted or have no resources.",
                status=Status.PASS,
                severity=Severity.LOW,
                resource=f"vpc::default::{region}",
                region=region,
                details="No default VPC exists in this region.",
            ))
            return

        default_vpc_id = vpcs[0]["VpcId"]

        subnets = ec2.describe_subnets(
            Filters=[{"Name": "vpc-id", "Values": [default_vpc_id]}]
        )["Subnets"]

        instances = []
        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate(Filters=[{"Name": "vpc-id", "Values": [default_vpc_id]}]):
            for r in page["Reservations"]:
                instances.extend(r["Instances"])

        running = [i for i in instances if i["State"]["Name"] not in ("terminated", "shutting-down")]

        status = Status.FAIL if running else Status.WARNING
        result.findings.append(Finding(
            control_id="5.1",
            cis_section="5 - Networking",
            title="Default VPC not in use",
            description="The default VPC should be deleted or have no resources deployed.",
            status=status,
            severity=Severity.LOW,
            resource=f"vpc::default::{default_vpc_id}",
            region=region,
            details=(
                f"Default VPC {default_vpc_id} has {len(running)} running instance(s) — avoid using the default VPC."
                if running
                else f"Default VPC {default_vpc_id} exists but has no running instances."
            ),
            remediation="Delete the default VPC or ensure no production resources are deployed in it.",
        ))
    except ClientError as e:
        result.errors.append(f"[5.1] Default VPC check failed: {e}")


def _check_nacl_unrestricted(ec2, region: str, result: AuditResult) -> None:
    """CIS 5.1 (NACLs) — Ensure no NACLs allow unrestricted inbound access to ports 22 or 3389."""
    try:
        nacls = ec2.describe_network_acls()["NetworkAcls"]
        open_nacls = []

        for nacl in nacls:
            for entry in nacl.get("Entries", []):
                if entry.get("Egress", True):
                    continue
                if entry.get("RuleAction") != "allow":
                    continue

                cidr = entry.get("CidrBlock", "") or entry.get("Ipv6CidrBlock", "")
                if cidr not in ("0.0.0.0/0", "::/0"):
                    continue

                port_range = entry.get("PortRange", {})
                from_port = port_range.get("From", 0)
                to_port = port_range.get("To", 65535)

                if entry.get("Protocol") in ("-1", "all") or (from_port <= 22 <= to_port) or (from_port <= 3389 <= to_port):
                    nacl_id = nacl["NetworkAclId"]
                    if nacl_id not in open_nacls:
                        open_nacls.append(nacl_id)

        status = Status.PASS if not open_nacls else Status.FAIL
        result.findings.append(Finding(
            control_id="5.1.1",
            cis_section="5 - Networking",
            title="No NACLs allow unrestricted access to SSH/RDP",
            description="Network ACLs should not permit unrestricted inbound traffic on sensitive ports.",
            status=status,
            severity=Severity.HIGH,
            resource=f"vpc::nacls::{region}",
            region=region,
            details=(
                "No NACLs allow unrestricted inbound access to SSH/RDP."
                if not open_nacls
                else f"NACLs with open SSH/RDP rules: {', '.join(open_nacls)}"
            ),
            remediation="Add DENY rules in the relevant NACLs for ports 22 and 3389 from 0.0.0.0/0.",
        ))
    except ClientError as e:
        result.errors.append(f"[5.1.1] NACL check failed: {e}")
