"""
Core data models for the CSPM scanner.

Defines the Finding model and supporting types used throughout the scanner.
"""

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, ConfigDict


class Severity(str, Enum):
    """Finding severity levels matching CIS benchmark conventions."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class Service(str, Enum):
    """AWS services supported by the scanner."""

    S3 = "s3"
    IAM = "iam"
    EC2 = "ec2"
    # VPC operations are done via EC2 client
    CLOUDTRAIL = "cloudtrail"
    CONFIG = "config"


class Finding(BaseModel):
    """
    Represents a single security finding from a rule check.

    Attributes:
        rule_id: Unique identifier for the rule that triggered this finding.
        title: Human-readable title describing the issue.
        severity: Severity level of the finding.
        service: AWS service the finding relates to.
        resource_id: AWS resource identifier (ARN, ID, or name).
        region: AWS region where the resource exists.
        evidence: Technical details showing why the finding was triggered.
        cis_control: CIS AWS Foundations Benchmark control ID(s).
        remediation: Recommended remediation steps.
        metadata: Additional context (tags, account ID, etc.).
    """

    model_config = ConfigDict(use_enum_values=True)

    rule_id: str = Field(..., description="Unique rule identifier")
    title: str = Field(..., description="Human-readable finding title")
    severity: Severity = Field(..., description="Finding severity")
    service: Service = Field(..., description="AWS service")
    resource_id: str = Field(..., description="AWS resource identifier")
    region: str = Field(..., description="AWS region")
    evidence: str = Field(..., description="Technical evidence for the finding")
    cis_control: str = Field(..., description="CIS control ID(s)")
    remediation: str = Field(..., description="Remediation guidance")
    metadata: dict = Field(default_factory=dict, description="Additional context")


class ScanResult(BaseModel):
    """Result of a complete scan across all rules and regions."""

    findings: list[Finding] = Field(default_factory=list)
    scanned_regions: list[str] = Field(default_factory=list)
    scanned_services: list[Service] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    scan_duration_seconds: float = 0.0

    def get_findings_by_severity(self, severity: Severity) -> list[Finding]:
        """Filter findings by severity level."""
        return [f for f in self.findings if f.severity == severity]

    def get_findings_by_service(self, service: Service) -> list[Finding]:
        """Filter findings by AWS service."""
        return [f for f in self.findings if f.service == service]

    def get_findings_by_cis_control(self, cis_control: str) -> list[Finding]:
        """Filter findings by CIS control ID."""
        return [f for f in self.findings if cis_control in f.cis_control]

    def summary(self) -> dict:
        """Generate a summary of findings by severity."""
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            # Handle both enum and string (due to use_enum_values=True)
            sev_value = finding.severity.value if hasattr(finding.severity, 'value') else finding.severity
            counts[sev_value] += 1
        return {
            "total": len(self.findings),
            "by_severity": counts,
            "regions_scanned": len(self.scanned_regions),
            "services_scanned": len(self.scanned_services),
            "errors": len(self.errors),
        }