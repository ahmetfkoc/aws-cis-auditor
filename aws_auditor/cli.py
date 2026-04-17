"""Main CLI entry point for aws-cis-auditor."""

import sys
from datetime import datetime, timezone
from pathlib import Path

import boto3
import click
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from rich import box
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from aws_auditor import __version__
from aws_auditor.checks import cloudtrail, ec2, guardduty, iam, s3, vpc
from aws_auditor.models import AuditResult, Finding, Severity, Status
from aws_auditor.reports.html_report import generate_html, generate_json

console = Console()

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "dark_orange",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "green",
    Severity.INFO: "cyan",
}

STATUS_COLORS = {
    Status.PASS: "bold green",
    Status.FAIL: "bold red",
    Status.WARNING: "bold yellow",
    Status.ERROR: "bold magenta",
}

STATUS_ICONS = {
    Status.PASS: "✓",
    Status.FAIL: "✗",
    Status.WARNING: "⚠",
    Status.ERROR: "!",
}

CHECKS = {
    "iam": ("IAM & Identity", iam.run),
    "s3": ("S3 Storage", s3.run),
    "ec2": ("EC2 & Security Groups", ec2.run),
    "cloudtrail": ("CloudTrail & Logging", cloudtrail.run),
    "vpc": ("VPC & Networking", vpc.run),
    "guardduty": ("GuardDuty", guardduty.run),
}


@click.command(name="aws-cis-audit")
@click.option("--region", "-r", default="us-east-1", show_default=True,
              help="AWS region to audit.")
@click.option("--profile", "-p", default=None,
              help="AWS CLI profile name (from ~/.aws/credentials).")
@click.option("--checks", "-c", default="all",
              help=f"Comma-separated checks to run. Available: {', '.join(CHECKS)}. Default: all.")
@click.option("--output-dir", "-o", default=".", type=click.Path(),
              help="Directory for report output files.")
@click.option("--format", "-f", "output_format", default="all",
              type=click.Choice(["html", "json", "all", "none"]),
              help="Output report format.")
@click.option("--min-severity", "-s", default="LOW",
              type=click.Choice([s.value for s in Severity]),
              help="Only display findings at or above this severity.")
@click.option("--fail-on-critical", is_flag=True, default=False,
              help="Exit with code 1 if any CRITICAL findings are found.")
@click.version_option(__version__, "--version", "-V")
def main(region, profile, checks, output_dir, output_format, min_severity, fail_on_critical):
    """
    \b
    ╔═══════════════════════════════════════════╗
    ║   AWS CIS Benchmark Posture Audit Tool    ║
    ║   CIS AWS Foundations Benchmark v1.5      ║
    ╚═══════════════════════════════════════════╝

    Audits your AWS environment against CIS Benchmark controls and outputs
    a color-coded terminal report plus optional HTML/JSON exports.
    """
    _print_banner()

    # Resolve which checks to run
    if checks == "all":
        selected_checks = list(CHECKS.keys())
    else:
        selected_checks = [c.strip().lower() for c in checks.split(",")]
        invalid = [c for c in selected_checks if c not in CHECKS]
        if invalid:
            console.print(f"[red]Unknown checks: {', '.join(invalid)}[/red]")
            console.print(f"Available: {', '.join(CHECKS)}")
            sys.exit(1)

    # Build boto3 session
    try:
        session = boto3.Session(profile_name=profile, region_name=region)
        sts = session.client("sts")
        identity = sts.get_caller_identity()
        account_id = identity["Account"]
        caller_arn = identity["Arn"]
    except NoCredentialsError:
        console.print("[bold red]No AWS credentials found.[/bold red]")
        console.print("Configure credentials via environment variables, ~/.aws/credentials, or --profile.")
        sys.exit(1)
    except (ClientError, BotoCoreError) as e:
        console.print(f"[bold red]AWS authentication failed:[/bold red] {e}")
        sys.exit(1)

    console.print(Panel(
        f"[bold]Account ID:[/bold] {account_id}\n"
        f"[bold]Caller ARN:[/bold] {caller_arn}\n"
        f"[bold]Region:[/bold]     {region}\n"
        f"[bold]Checks:[/bold]     {', '.join(selected_checks)}",
        title="[bold cyan]Audit Target[/bold cyan]",
        border_style="cyan",
    ))

    # Run checks
    combined = AuditResult()
    severity_order = [s.value for s in Severity]

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
        console=console,
    ) as progress:
        for check_key in selected_checks:
            label, run_fn = CHECKS[check_key]
            task = progress.add_task(f"Running {label}...", total=None)
            try:
                result = run_fn(session, region)
                combined.findings.extend(result.findings)
                combined.errors.extend(result.errors)
            except Exception as e:
                combined.errors.append(f"[{check_key}] Unexpected error: {e}")
            finally:
                progress.remove_task(task)

    # Filter by minimum severity for display
    sev_index = severity_order.index(min_severity)
    display_findings = [
        f for f in combined.findings
        if severity_order.index(f.severity.value) <= sev_index
    ]

    _print_findings_table(display_findings)
    _print_summary(combined)

    if combined.errors:
        console.print("\n[bold yellow]Errors encountered during audit:[/bold yellow]")
        for err in combined.errors:
            console.print(f"  [red]•[/red] {err}")

    # Write reports
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if output_format in ("html", "all"):
        html_file = output_path / f"aws_cis_audit_{timestamp}.html"
        generate_html(combined, region, html_file)
        console.print(f"\n[green]HTML report saved:[/green] {html_file}")

    if output_format in ("json", "all"):
        json_file = output_path / f"aws_cis_audit_{timestamp}.json"
        generate_json(combined, region, json_file)
        console.print(f"[green]JSON report saved:[/green] {json_file}")

    summary = combined.summary()
    if fail_on_critical and summary["critical"] > 0:
        console.print(f"\n[bold red]Exiting with code 1: {summary['critical']} CRITICAL finding(s) detected.[/bold red]")
        sys.exit(1)


def _print_banner() -> None:
    banner = Text()
    banner.append("aws-cis-auditor", style="bold cyan")
    banner.append(f" v{__version__}", style="dim")
    banner.append(" — CIS AWS Foundations Benchmark v1.5", style="dim")
    console.print(Panel(banner, border_style="dim", padding=(0, 2)))


def _print_findings_table(findings: list[Finding]) -> None:
    table = Table(
        title="[bold]Audit Findings[/bold]",
        box=box.ROUNDED,
        border_style="dim",
        header_style="bold dim",
        show_lines=True,
        expand=True,
    )
    table.add_column("CIS ID", style="dim", width=8)
    table.add_column("Section", style="dim", min_width=14)
    table.add_column("Title", min_width=30)
    table.add_column("Status", justify="center", width=10)
    table.add_column("Sev", justify="center", width=10)
    table.add_column("Details", min_width=30)

    for f in sorted(findings, key=lambda x: (x.status != Status.FAIL, x.severity.value)):
        status_style = STATUS_COLORS.get(f.status, "white")
        sev_style = SEVERITY_COLORS.get(f.severity, "white")
        icon = STATUS_ICONS.get(f.status, "?")

        details_text = Text(f.details[:120] + ("…" if len(f.details) > 120 else ""))

        table.add_row(
            f.control_id,
            f.cis_section,
            f.title,
            Text(f"{icon} {f.status.value}", style=status_style),
            Text(f.severity.value, style=sev_style),
            details_text,
        )

    console.print()
    console.print(table)


def _print_summary(result: AuditResult) -> None:
    summary = result.summary()

    score_color = "bold green" if summary["score"] >= 80 else ("bold yellow" if summary["score"] >= 60 else "bold red")

    panels = [
        Panel(f"[{score_color}]{summary['score']}%[/{score_color}]", title="Score", border_style="blue", padding=(0, 3)),
        Panel(f"[cyan]{summary['total']}[/cyan]", title="Total", border_style="dim", padding=(0, 3)),
        Panel(f"[bold green]{summary['passed']}[/bold green]", title="Passed", border_style="green", padding=(0, 3)),
        Panel(f"[bold red]{summary['failed']}[/bold red]", title="Failed", border_style="red", padding=(0, 3)),
        Panel(f"[bold yellow]{summary['warnings']}[/bold yellow]", title="Warnings", border_style="yellow", padding=(0, 3)),
        Panel(f"[bold red]{summary['critical']}[/bold red]", title="Critical", border_style="red", padding=(0, 3)),
        Panel(f"[dark_orange]{summary['high']}[/dark_orange]", title="High", border_style="orange3", padding=(0, 3)),
    ]

    console.print()
    console.print(Columns(panels, equal=True))


if __name__ == "__main__":
    main()
