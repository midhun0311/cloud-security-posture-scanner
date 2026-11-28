"""
CSPM FastAPI Web Application

Provides REST API and serves the HTML dashboard.
"""

import json
import csv
from datetime import datetime
from typing import Optional
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from cspm.engine import create_scanner, Service, Severity
from cspm.engine.models import ScanResult, Finding
from cspm.scoring import calculate_scores
from cspm.reports import export_json, export_csv, export_html
from cspm.simulation import run_seeder

app = FastAPI(
    title="CSPM Scanner API",
    description="Cloud Security Posture Management Scanner for AWS",
    version="0.1.0",
)

# Mount static files
static_dir = Path(__file__).parent / "static"
static_dir.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=static_dir), name="static")

# In-memory storage for scan results (in production, use a database)
scan_cache: dict[str, tuple[ScanResult, dict]] = {}


class ScanRequest(BaseModel):
    """Request model for scan endpoint."""
    regions: Optional[list[str]] = ["us-east-1"]
    services: Optional[list[str]] = None
    profile: Optional[str] = None
    endpoint_url: Optional[str] = None
    live: bool = False
    severity_threshold: str = "LOW"


class ScanResponse(BaseModel):
    """Response model for scan endpoint."""
    scan_id: str
    summary: dict
    scores: dict
    findings_count: int


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    """Serve the main dashboard HTML page."""
    static_dir = Path(__file__).parent / "static"
    html_file = static_dir / "index.html"
    if html_file.exists():
        return HTMLResponse(content=html_file.read_text())
    return HTMLResponse(content="<h1>Dashboard not found</h1>")


@app.post("/scan", response_model=ScanResponse)
async def run_scan(scan_request: ScanRequest):
    """
    Execute a security scan.

    Returns scan ID, summary, scores, and finding count.
    Use GET /findings to retrieve detailed findings.
    """
    # Parse services
    service_list = None
    if scan_request.services:
        service_list = [Service(s) for s in scan_request.services]

    # Parse severity
    try:
        min_severity = Severity(scan_request.severity_threshold.upper())
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid severity: {scan_request.severity_threshold}")

    # Create scanner
    scanner = create_scanner(
        regions=scan_request.regions,
        services=service_list,
        profile=scan_request.profile,
        endpoint_url=scan_request.endpoint_url,
        live=scan_request.live,
    )

    # Run scan
    result = scanner.run()

    # Filter by severity (higher severity = lower enum value, so we reverse)
    severity_order = {s: i for i, s in enumerate(reversed(list(Severity)))}
    min_level = severity_order[min_severity]
    filtered_findings = [
        f for f in result.findings if severity_order[f.severity] >= min_level
    ]
    result.findings = filtered_findings

    # Calculate scores
    scores = calculate_scores(result)

    # Generate scan ID and cache
    scan_id = datetime.utcnow().strftime("%Y%m%d-%H%M%S-%f")
    scan_cache[scan_id] = (result, scores)

    # Limit cache size
    if len(scan_cache) > 100:
        oldest = min(scan_cache.keys())
        del scan_cache[oldest]

    return ScanResponse(
        scan_id=scan_id,
        summary=result.summary(),
        scores=scores,
        findings_count=len(result.findings),
    )


@app.get("/findings")
async def get_findings(
    scan_id: str = Query(..., description="Scan ID from POST /scan"),
    service: Optional[str] = Query(None, description="Filter by service"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    cis_control: Optional[str] = Query(None, description="Filter by CIS control"),
    limit: int = Query(100, description="Maximum findings to return"),
    offset: int = Query(0, description="Offset for pagination"),
):
    """Get findings for a scan with optional filters."""
    if scan_id not in scan_cache:
        raise HTTPException(status_code=404, detail="Scan not found")

    result, _ = scan_cache[scan_id]
    findings = result.findings

    # Apply filters
    if service:
        try:
            svc = Service(service)
            findings = [f for f in findings if f.service == svc]
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid service: {service}")

    if severity:
        try:
            sev = Severity(severity.upper())
            findings = [f for f in findings if f.severity == sev]
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid severity: {severity}")

    if cis_control:
        findings = [f for f in findings if cis_control in f.cis_control]

    # Paginate
    total = len(findings)
    findings = findings[offset : offset + limit]

    def _serialize_finding(f: Finding) -> dict:
        """Serialize a Finding, handling both enum and string values."""
        sev = f.severity.value if hasattr(f.severity, 'value') else f.severity
        svc = f.service.value if hasattr(f.service, 'value') else f.service
        return {
            "rule_id": f.rule_id,
            "title": f.title,
            "severity": sev,
            "service": svc,
            "resource_id": f.resource_id,
            "region": f.region,
            "evidence": f.evidence,
            "cis_control": f.cis_control,
            "remediation": f.remediation,
            "metadata": f.metadata,
        }

    return {
        "scan_id": scan_id,
        "total": total,
        "limit": limit,
        "offset": offset,
        "findings": [_serialize_finding(f) for f in findings],
    }


@app.get("/score")
async def get_score(scan_id: str = Query(..., description="Scan ID from POST /scan")):
    """Get risk scores for a scan."""
    if scan_id not in scan_cache:
        raise HTTPException(status_code=404, detail="Scan not found")

    _, scores = scan_cache[scan_id]
    return scores


@app.get("/report")
async def get_report(
    scan_id: str = Query(..., description="Scan ID from POST /scan"),
    format: str = Query("json", description="Export format: json, csv, html"),
):
    """Export scan report in specified format."""
    if scan_id not in scan_cache:
        raise HTTPException(status_code=404, detail="Scan not found")

    result, scores = scan_cache[scan_id]

    def _serialize_finding_for_report(f: Finding) -> dict:
        """Serialize a Finding for report export."""
        sev = f.severity.value if hasattr(f.severity, 'value') else f.severity
        svc = f.service.value if hasattr(f.service, 'value') else f.service
        return {
            "rule_id": f.rule_id,
            "title": f.title,
            "severity": sev,
            "service": svc,
            "resource_id": f.resource_id,
            "region": f.region,
            "evidence": f.evidence,
            "cis_control": f.cis_control,
            "remediation": f.remediation,
            "metadata": f.metadata,
        }

    if format == "json":
        from fastapi.responses import JSONResponse
        data = {
            "scan_metadata": {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "scanned_regions": result.scanned_regions,
                "scanned_services": [s.value if hasattr(s, 'value') else s for s in result.scanned_services],
                "scan_duration_seconds": result.scan_duration_seconds,
                "errors": result.errors,
            },
            "scores": scores,
            "findings": [_serialize_finding_for_report(f) for f in result.findings],
        }
        return JSONResponse(content=data)

    elif format == "csv":
        import io
        from fastapi.responses import StreamingResponse

        output = io.StringIO()
        fieldnames = [
            "rule_id", "title", "severity", "service", "resource_id",
            "region", "evidence", "cis_control", "remediation"
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for f in result.findings:
            ser = _serialize_finding_for_report(f)
            writer.writerow({
                "rule_id": ser["rule_id"],
                "title": ser["title"],
                "severity": ser["severity"],
                "service": ser["service"],
                "resource_id": ser["resource_id"],
                "region": ser["region"],
                "evidence": ser["evidence"],
                "cis_control": f.cis_control,
                "remediation": f.remediation,
            })
        output.seek(0)
        return StreamingResponse(
            io.BytesIO(output.getvalue().encode()),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=cspm-report-{scan_id}.csv"}
        )

    elif format == "html":
        import tempfile
        from fastapi.responses import FileResponse

        with tempfile.NamedTemporaryFile(mode="w", suffix=".html", delete=False) as f:
            export_html(result, scores, Path(f.name))
            return FileResponse(
                f.name,
                media_type="text/html",
                filename=f"cspm-report-{scan_id}.html"
            )

    else:
        raise HTTPException(status_code=400, detail=f"Invalid format: {format}")


@app.post("/seed")
async def seed_environment(endpoint_url: Optional[str] = None):
    """Seed the simulated environment with test resources."""
    results = run_seeder(endpoint_url=endpoint_url)
    return {"status": "seeded", "resources": results}


@app.get("/rules")
async def list_rules():
    """List all available security rules with metadata."""
    from cspm.rules.registry import registry

    rules = []
    for metadata in registry.list_all_metadata():
        rules.append({
            "rule_id": metadata.rule_id,
            "title": metadata.title,
            "severity": metadata.severity.value,
            "service": metadata.service.value,
            "cis_control": metadata.cis_control,
            "description": metadata.description,
            "remediation": metadata.remediation,
        })
    return {"rules": rules, "count": len(rules)}


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "cspm-api", "version": "0.1.0"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)