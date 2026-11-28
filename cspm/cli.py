"""
CSPM Command Line Interface

Main CLI entry point using Typer.
"""

import json
import csv
import sys
import warnings
from pathlib import Path
from typing import Optional
from datetime import datetime

import typer
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import print as rprint

from cspm.engine import create_scanner, Service, Severity
from cspm.engine.models import ScanResult
from cspm.scoring import calculate_scores
from cspm.reports.exporter import export_json, export_csv, export_html
from cspm.simulation import run_seeder

app = typer.Typer(
    name="cspm",
    help="Cloud Security Posture Management (CSPM) Scanner for AWS",
    add_completion=False,
    no_args_is_help=True,
)
console = Console()


@app.callback()
def callback(
    ctx: typer.Context,
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose output"),
):
    """CSPM Scanner - AWS Security Posture Assessment"""
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose


@app.command()
def scan(
    ctx: typer.Context,
    env: str = typer.Option("simulated", "--env", "-e", help="Environment: simulated or live"),
    regions: str = typer.Option("us-east-1", "--regions", "-r", help="Comma-separated AWS regions"),
    services: str = typer.Option("", "--services", "-s", help="Comma-separated services to scan"),
    format: str = typer.Option("table", "--format", "-f", help="Output format: table, json, csv, html"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path"),
    profile: Optional[str] = typer.Option(None, "--profile", "-p", help="AWS profile name"),
    endpoint: Optional[str] = typer.Option(None, "--endpoint", help="Custom endpoint (LocalStack/moto)"),
    live: bool = typer.Option(False, "--live", help="Scan real AWS account (requires explicit flag)"),
    severity_threshold: str = typer.Option("LOW", "--severity", help="Minimum severity to report"),
):
    """
    Run a security scan against AWS environment.

    By default, runs in SIMULATED mode against moto.
    Use --live flag to scan a real AWS account (requires credentials).
    """
    verbose = ctx.obj.get("verbose", False)

    # Parse regions
    region_list = [r.strip() for r in regions.split(",")]

    # Parse services
    service_list = None
    if services:
        service_list = [Service(s.strip()) for s in services.split(",")]

    # Parse severity threshold
    try:
        min_severity = Severity(severity_threshold.upper())
    except ValueError:
        rprint(f"[red]Invalid severity: {severity_threshold}[/red]")
        raise typer.Exit(1)

    # Determine endpoint
    if env == "simulated" and not endpoint:
        # Use moto in-memory (no endpoint needed)
        endpoint = None
        if verbose:
            rprint("[yellow]Running in SIMULATED mode (moto in-memory)[/yellow]")
    elif endpoint:
        if verbose:
            rprint(f"[yellow]Using custom endpoint: {endpoint}[/yellow]")

    # Live mode warning
    if live or env == "live":
        warnings.warn(
            "LIVE MODE: Scanning real AWS account. "
            "Ensure you have read-only permissions and understand costs.",
            UserWarning,
        )
        rprint("[bold red]⚠ LIVE MODE: Scanning real AWS account[/bold red]")

    # Create scanner
    scanner = create_scanner(
        regions=region_list,
        services=service_list,
        profile=profile,
        endpoint_url=endpoint,
        live=live or env == "live",
    )

    # Run scan with progress
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Scanning...", total=None)
        result = scanner.run()
        progress.update(task, completed=True)

    # Filter by severity
    severity_order = {s: i for i, s in enumerate(Severity)}
    min_level = severity_order[min_severity]
    filtered_findings = [
        f for f in result.findings if severity_order[f.severity] >= min_level
    ]
    result.findings = filtered_findings

    # Calculate scores
    scores = calculate_scores(result)

    # Display results
    if format == "table":
        _display_table(result, scores)
    elif format == "json":
        _output_json(result, scores, output)
    elif format == "csv":
        _output_csv(result, output)
    elif format == "html":
        _output_html(result, scores, output)
    else:
        rprint(f"[red]Unknown format: {format}[/red]")
        raise typer.Exit(1)


@app.command()
def demo(
    ctx: typer.Context,
    endpoint: Optional[str] = typer.Option(None, "--endpoint", help="LocalStack endpoint (e.g., http://localhost:4566)"),
    seed_only: bool = typer.Option(False, "--seed-only", help="Only seed data, don't scan"),
):
    """
    Run a full demo: seed simulated environment and scan it.

    Usage:
        cspm demo                          # Uses moto in-memory
        cspm demo --endpoint http://localhost:4566  # Uses LocalStack
    """
    verbose = ctx.obj.get("verbose", False)

    rprint("[bold blue]CSPM Demo Mode[/bold blue]")
    rprint("=" * 40)

    # Run everything in a single moto context
    from moto import mock_aws
    with mock_aws():
        import boto3

        # Seed the environment
        rprint("\n[cyan]Seeding simulated AWS environment...[/cyan]")
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True,
        ) as progress:
            task = progress.add_task("Creating test resources...", total=None)
            session = boto3.Session(region_name="us-east-1")
            seed_results = run_seeder(session=session, endpoint_url=endpoint)
            progress.update(task, completed=True)

        _display_seed_results(seed_results)

        if seed_only:
            rprint("\n[green]Seeding complete. Use 'cspm scan --env simulated' to scan.[/green]")
            return

        # Run scan in the same context
        rprint("\n[cyan]Running security scan...[/cyan]")
        scanner = create_scanner(
            regions=["us-east-1"],
            endpoint_url=endpoint,
            live=False,
        )

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True,
        ) as progress:
            task = progress.add_task("Scanning...", total=None)
            result = scanner.run()
            progress.update(task, completed=True)

        scores = calculate_scores(result)
        _display_table(result, scores)

        # Offer to save report
        rprint("\n[dim]Save report: cspm scan --env simulated --format json --output report.json[/dim]")


@app.command()
def serve(
    ctx: typer.Context,
    host: str = typer.Option("0.0.0.0", "--host", help="Host to bind"),
    port: int = typer.Option(8000, "--port", help="Port to bind"),
    reload: bool = typer.Option(False, "--reload", help="Enable auto-reload"),
):
    """
    Start the FastAPI web server with dashboard and API.
    """
    import uvicorn

    rprint(f"[bold blue]Starting CSPM API Server on {host}:{port}[/bold blue]")
    uvicorn.run("cspm.web.app:app", host=host, port=port, reload=reload)


@app.command()
def report(
    ctx: typer.Context,
    input_file: Path = typer.Argument(..., help="Input JSON scan result file"),
    format: str = typer.Option("html", "--format", "-f", help="Output format: html, csv"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file path"),
):
    """
    Generate a report from a previous scan result (JSON file).
    """
    with open(input_file) as f:
        data = json.load(f)

    # Reconstruct ScanResult (simplified)
    from cspm.engine.models import ScanResult, Finding, Severity, Service

    findings = []
    for f_data in data.get("findings", []):
        findings.append(
            Finding(
                rule_id=f_data["rule_id"],
                title=f_data["title"],
                severity=Severity(f_data["severity"]),
                service=Service(f_data["service"]),
                resource_id=f_data["resource_id"],
                region=f_data["region"],
                evidence=f_data["evidence"],
                cis_control=f_data["cis_control"],
                remediation=f_data["remediation"],
                metadata=f_data.get("metadata", {}),
            )
        )

    result = ScanResult(
        findings=findings,
        scanned_regions=data.get("scanned_regions", []),
        scanned_services=[Service(s) for s in data.get("scanned_services", [])],
        errors=data.get("errors", []),
        scan_duration_seconds=data.get("scan_duration_seconds", 0),
    )

    scores = calculate_scores(result)

    if format == "html":
        export_html(result, scores, output or Path("report.html"))
        rprint(f"[green]HTML report saved to {output or 'report.html'}[/green]")
    elif format == "csv":
        export_csv(result, output or Path("report.csv"))
        rprint(f"[green]CSV report saved to {output or 'report.csv'}[/green]")
    else:
        rprint(f"[red]Unknown format: {format}[/red]")
        raise typer.Exit(1)


def _display_table(result: ScanResult, scores: dict):
    """Display scan results as a rich table."""
    summary = result.summary()

    # Summary panel
    rprint("\n[bold]Scan Summary[/bold]")
    summary_table = Table(show_header=False, box=None)
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", style="white")
    summary_table.add_row("Total Findings", str(summary["total"]))
    summary_table.add_row("Regions Scanned", str(summary["regions_scanned"]))
    summary_table.add_row("Services Scanned", str(summary["services_scanned"]))
    summary_table.add_row("Errors", str(summary["errors"]))
    summary_table.add_row("Scan Duration", f"{result.scan_duration_seconds:.2f}s")
    console.print(summary_table)

    # Severity breakdown
    rprint("\n[bold]Findings by Severity[/bold]")
    sev_table = Table()
    sev_table.add_column("Severity", style="bold")
    sev_table.add_column("Count", justify="right")
    for sev in Severity:
        count = summary["by_severity"].get(sev.value, 0)
        style = _severity_style(sev)
        sev_table.add_row(f"[{style}]{sev.value}[/{style}]", str(count))
    console.print(sev_table)

    # Scores
    rprint("\n[bold]Risk Scores[/bold]")
    score_table = Table()
    score_table.add_column("Metric", style="cyan")
    score_table.add_column("Value", justify="right")
    score_table.add_row("Total Risk Score", str(scores["total_risk_score"]))
    score_table.add_row("Posture Score", f"{scores['posture_score']}/100")
    console.print(score_table)

    # Service breakdown
    rprint("\n[bold]Per-Service Posture[/bold]")
    svc_table = Table()
    svc_table.add_column("Service", style="cyan")
    svc_table.add_column("Risk Score", justify="right")
    svc_table.add_column("Posture", justify="right")
    svc_table.add_column("Findings", justify="right")
    for svc, risk in scores["service_risk_scores"].items():
        posture = scores["service_posture_scores"].get(svc, 0)
        counts = scores["service_finding_counts"].get(svc, {})
        total = sum(counts.values())
        svc_table.add_row(svc.upper(), f"{risk:.1f}", f"{posture:.1f}/100", str(total))
    console.print(svc_table)

    # Findings details
    if result.findings:
        rprint("\n[bold]Findings[/bold]")
        find_table = Table()
        find_table.add_column("Severity", style="bold")
        find_table.add_column("Rule ID", style="cyan")
        find_table.add_column("Resource", style="yellow")
        find_table.add_column("Title", style="white")
        find_table.add_column("Region", style="dim")
        for f in result.findings:
            style = _severity_style(f.severity)
            # Handle both enum and string (due to use_enum_values=True)
            sev_display = f.severity.value if hasattr(f.severity, 'value') else f.severity
            find_table.add_row(
                f"[{style}]{sev_display}[/{style}]",
                f.rule_id,
                f.resource_id[:60],
                f.title[:50],
                f.region,
            )
        console.print(find_table)


def _display_seed_results(results: dict):
    """Display seeding results."""
    table = Table(title="Seeded Resources")
    table.add_column("Service", style="cyan")
    table.add_column("Type", style="yellow")
    table.add_column("Name/ID", style="white")
    table.add_column("Issue", style="red")

    for service, resources in results.items():
        for category in ["insecure", "secure"]:
            for r in resources.get(category, []):
                table.add_row(
                    service.upper(),
                    category.capitalize(),
                    r.get("name", r.get("id", "unknown")),
                    r.get("issue", "none"),
                )
    console.print(table)


def _output_json(result: ScanResult, scores: dict, output: Optional[Path]):
    """Output results as JSON."""
    data = {
        "scan_metadata": {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "scanned_regions": result.scanned_regions,
            "scanned_services": [s.value for s in result.scanned_services],
            "scan_duration_seconds": result.scan_duration_seconds,
            "errors": result.errors,
        },
        "scores": scores,
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "service": f.service.value,
                "resource_id": f.resource_id,
                "region": f.region,
                "evidence": f.evidence,
                "cis_control": f.cis_control,
                "remediation": f.remediation,
                "metadata": f.metadata,
            }
            for f in result.findings
        ],
    }

    json_str = json.dumps(data, indent=2)
    if output:
        output.write_text(json_str)
        rprint(f"[green]JSON report saved to {output}[/green]")
    else:
        rprint(json_str)


def _output_csv(result: ScanResult, output: Optional[Path]):
    """Output findings as CSV."""
    rows = []
    for f in result.findings:
        rows.append({
            "rule_id": f.rule_id,
            "title": f.title,
            "severity": f.severity.value,
            "service": f.service.value,
            "resource_id": f.resource_id,
            "region": f.region,
            "evidence": f.evidence,
            "cis_control": f.cis_control,
            "remediation": f.remediation,
        })

    if output:
        with open(output, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=rows[0].keys() if rows else [])
            writer.writeheader()
            writer.writerows(rows)
        rprint(f"[green]CSV report saved to {output}[/green]")
    else:
        writer = csv.DictWriter(sys.stdout, fieldnames=rows[0].keys() if rows else [])
        writer.writeheader()
        writer.writerows(rows)


def _output_html(result: ScanResult, scores: dict, output: Optional[Path]):
    """Output results as HTML report."""
    export_html(result, scores, output or Path("report.html"))
    rprint(f"[green]HTML report saved to {output or 'report.html'}[/green]")


def _severity_style(severity: Severity) -> str:
    """Get Rich style for severity."""
    styles = {
        Severity.CRITICAL: "bold red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "green",
        Severity.INFORMATIONAL: "blue",
    }
    return styles.get(severity, "white")


if __name__ == "__main__":
    app()