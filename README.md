# AWS CIS Benchmark Security Posture Audit Tool

> **Built open-source Python CLI tool auditing AWS environments against CIS Benchmark v1.5 controls; automated detection of 20+ misconfigurations with exportable HTML/JSON reports.**

A Python CLI tool that connects to AWS via `boto3` and audits your account against **CIS AWS Foundations Benchmark v1.5** controls. It produces a color-coded Rich terminal table and exports full HTML and JSON reports.

---

## Features

- **20+ CIS v1.5 controls** across IAM, S3, EC2, CloudTrail, VPC, and GuardDuty
- **Color-coded terminal output** using the `rich` library — Critical/High/Medium/Low/Info
- **Exportable HTML report** with expandable finding rows and one-click remediation guidance
- **JSON report** for ingestion into SIEMs or CI/CD pipelines
- **GitHub Actions** workflow for weekly automated audits (OIDC-based auth)
- **pytest test suite** using `moto` for AWS API mocking — no real AWS account needed for tests

---

## Controls Covered

| CIS ID | Section | Control |
|--------|---------|---------|
| 1.4 | IAM | No root account access keys |
| 1.5 | IAM | MFA enabled for root account |
| 1.8 | IAM | Strong password policy enforced |
| 1.10 | IAM | MFA enabled for all console users |
| 1.12 | IAM | Credentials unused 45+ days disabled |
| 1.14 | IAM | Access keys rotated within 90 days |
| 1.17 | IAM | Support role exists |
| 2.1.1 | S3 | Server-side encryption on all buckets |
| 2.1.2 | S3 | Access logging enabled |
| 2.1.3 | S3 | Versioning enabled |
| 2.1.5 | S3 | Block Public Access on all buckets |
| 2.2.1 | EC2 | EBS encryption by default |
| 3.1 | Logging | CloudTrail enabled in all regions |
| 3.2 | Logging | CloudTrail log file validation |
| 3.3 | Logging | CloudTrail S3 bucket not public |
| 3.4 | Logging | CloudTrail integrated with CloudWatch |
| 3.7 | Logging | CloudTrail logs encrypted (KMS) |
| 3.9 | Logging | VPC flow logging enabled |
| 4.1 | Monitoring | GuardDuty enabled |
| 5.1 | Networking | Default VPC not in use |
| 5.1.1 | Networking | No NACLs allow unrestricted SSH/RDP |
| 5.2 | Networking | No SGs allow unrestricted SSH (port 22) |
| 5.3 | Networking | No SGs allow unrestricted RDP (port 3389) |
| 5.4 | Networking | Default security groups restrict all traffic |
| 5.6 | Networking | EC2 instances use IMDSv2 |

---

## Quick Start

### Prerequisites

- Python 3.10+
- AWS credentials configured (`~/.aws/credentials`, environment variables, or IAM role)

### Installation

```bash
git clone https://github.com/your-org/aws-cis-auditor
cd aws-cis-auditor
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

### Run an Audit

```bash
# Audit your default region with all checks, output HTML + JSON
aws-cis-audit --region us-east-1

# Audit a specific region using a named AWS profile
aws-cis-audit --region eu-west-1 --profile prod-readonly

# Run only IAM and S3 checks
aws-cis-audit --checks iam,s3

# Only show HIGH and CRITICAL findings
aws-cis-audit --min-severity HIGH

# Exit with code 1 if any CRITICAL findings are found (useful in CI)
aws-cis-audit --fail-on-critical

# Write reports to a specific directory
aws-cis-audit --output-dir ./reports --format all
```

### CLI Options

```
Usage: aws-cis-audit [OPTIONS]

Options:
  -r, --region TEXT                  AWS region to audit  [default: us-east-1]
  -p, --profile TEXT                 AWS CLI profile name
  -c, --checks TEXT                  Comma-separated checks: iam,s3,ec2,cloudtrail,vpc,guardduty
  -o, --output-dir PATH              Directory for report output files
  -f, --format [html|json|all|none]  Output report format
  -s, --min-severity TEXT            Minimum severity to display: CRITICAL|HIGH|MEDIUM|LOW|INFO
  --fail-on-critical                 Exit with code 1 on any CRITICAL finding
  -V, --version                      Show version and exit
  --help                             Show this message and exit
```

---

## Sample Terminal Output

```
╭──────────────────────────────────────────────────────────────────────────────╮
│ aws-cis-auditor v1.0.0 — CIS AWS Foundations Benchmark v1.5                 │
╰──────────────────────────────────────────────────────────────────────────────╯

╭─ Audit Target ───────────────────────────────────────────────────────────────╮
│ Account ID: 123456789012                                                      │
│ Caller ARN: arn:aws:iam::123456789012:user/auditor                           │
│ Region:     us-east-1                                                         │
│ Checks:     iam, s3, ec2, cloudtrail, vpc, guardduty                         │
╰──────────────────────────────────────────────────────────────────────────────╯

╭─────────────────────────────────── Audit Findings ──────────────────────────╮
│ CIS ID  │ Section         │ Title                              │ Status │ Sev      │
│ 1.5     │ 1 - IAM         │ MFA enabled for root account       │ ✗ FAIL │ CRITICAL │
│ 2.1.5   │ 2 - S3          │ S3 block public access: my-bucket  │ ✗ FAIL │ CRITICAL │
│ 5.2     │ 5 - Networking  │ No SGs allow unrestricted SSH      │ ✓ PASS │ CRITICAL │
│ ...                                                                              │
╰──────────────────────────────────────────────────────────────────────────────╯

HTML report saved: ./reports/aws_cis_audit_20240325_080000.html
JSON report saved: ./reports/aws_cis_audit_20240325_080000.json
```

---

## HTML Report

The HTML report provides:
- **Compliance score** (% of passing controls)
- **Summary stat cards** (total / passed / failed / critical / high)
- **Filterable findings table** — filter by status or severity
- **Expandable rows** with full description, details, and copy-paste remediation commands
- **Dark-mode UI** — ready to embed as a live demo on a personal site

---

## Running Tests

Tests use `moto` to mock the AWS APIs — no real AWS account or credentials required.

```bash
# Activate virtualenv
source .venv/bin/activate

# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ -v --cov=aws_auditor --cov-report=term-missing
```

---

## GitHub Actions

### Weekly Automated Audit (`audit.yml`)

Runs every Monday at 08:00 UTC. **The audit job skips gracefully if no AWS credentials are configured** — you will not receive failure emails until you intentionally connect an AWS account.

#### Status
| Job | When it runs | AWS account needed? |
|---|---|---|
| `preflight` | Always | No |
| `audit` | Only when credentials are configured | Yes |
| `test` | Always | No (uses `moto` mocks) |

#### Connecting your AWS account (when ready)

**Option A — OIDC (recommended, no long-lived keys):**
1. In your AWS console, create an IAM OIDC identity provider for `token.actions.githubusercontent.com`
2. Create an IAM role with the trust policy allowing your repo to assume it
3. Attach the `SecurityAudit` managed policy (read-only) to the role
4. In GitHub repo → **Settings → Secrets and variables → Actions**, add secret:
   - `AWS_AUDIT_ROLE_ARN` = `arn:aws:iam::<account-id>:role/<role-name>`

**Option B — Static credentials (simpler to start):**
1. Create an IAM user with the read-only permissions in the section below
2. Generate access keys for that user
3. In GitHub repo → **Settings → Secrets and variables → Actions**, add two secrets:
   - `AWS_ACCESS_KEY_ID`
   - `AWS_SECRET_ACCESS_KEY`

Until one of these secrets is added, the weekly schedule triggers but immediately skips the audit step and shows an informational summary instead of failing.

### CI Tests (`ci.yml`)

Runs on every push and PR against Python 3.10, 3.11, and 3.12. Uses `moto` mocks — **no AWS credentials needed, always passes independently**.

---

## IAM Permissions Required

The auditor only needs **read-only** access. Attach the AWS managed `SecurityAudit` policy, or use this minimal custom policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:Get*", "iam:List*", "iam:GenerateCredentialReport",
        "s3:GetBucketPublicAccessBlock", "s3:GetBucketVersioning",
        "s3:GetBucketEncryption", "s3:GetBucketLogging", "s3:ListAllMyBuckets",
        "ec2:DescribeSecurityGroups", "ec2:DescribeInstances",
        "ec2:GetEbsEncryptionByDefault", "ec2:DescribeVpcs",
        "ec2:DescribeFlowLogs", "ec2:DescribeNetworkAcls", "ec2:DescribeSubnets",
        "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus",
        "guardduty:ListDetectors", "guardduty:GetDetector",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## Project Structure

```
aws-cis-auditor/
├── aws_auditor/
│   ├── __init__.py
│   ├── cli.py              # Click CLI entry point
│   ├── models.py           # Finding, AuditResult, Severity, Status
│   ├── checks/
│   │   ├── iam.py          # CIS Section 1: IAM (7 controls)
│   │   ├── s3.py           # CIS Section 2: S3 (4 controls × N buckets)
│   │   ├── ec2.py          # CIS Section 2/5: EC2 (5 controls)
│   │   ├── cloudtrail.py   # CIS Section 3: Logging (5 controls)
│   │   ├── vpc.py          # CIS Section 3/5: VPC (3 controls)
│   │   └── guardduty.py    # CIS Section 4: Monitoring (1 control)
│   └── reports/
│       └── html_report.py  # Jinja2 HTML + JSON report generators
├── tests/
│   ├── test_iam.py
│   ├── test_s3.py
│   ├── test_ec2.py
│   └── test_models.py
├── .github/
│   └── workflows/
│       ├── audit.yml       # Weekly AWS audit workflow
│       └── ci.yml          # CI: lint + test on push/PR
├── requirements.txt
├── setup.py
└── README.md
```

---

## Stack

- **Python 3.10+** — core runtime
- **boto3** — AWS SDK for all API calls
- **rich** — color-coded terminal tables and progress indicators
- **click** — CLI argument parsing
- **jinja2** — HTML report templating
- **pytest + moto** — unit testing with full AWS API mocking
- **GitHub Actions** — CI and scheduled weekly audits
