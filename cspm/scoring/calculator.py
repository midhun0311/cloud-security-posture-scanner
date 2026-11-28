"""
Risk Scoring Calculator

Calculates risk scores based on severity, exposure, and resource sensitivity.
Produces overall posture score and per-service scores.
"""

from dataclasses import dataclass
from typing import Optional
from collections import defaultdict

from cspm.engine.models import Finding, Severity, Service, ScanResult


@dataclass
class ScoringConfig:
    """Configuration for scoring weights and multipliers."""

    # Base severity weights
    severity_weights: dict[Severity, float] = None

    # Exposure multiplier: internet-facing resources get higher risk
    exposure_multiplier: dict[bool, float] = None

    # Resource sensitivity modifier
    sensitivity_modifier: dict[str, float] = None

    # Maximum possible score for normalization
    max_score: float = 1000.0

    def __post_init__(self):
        if self.severity_weights is None:
            self.severity_weights = {
                Severity.CRITICAL: 10.0,
                Severity.HIGH: 7.0,
                Severity.MEDIUM: 4.0,
                Severity.LOW: 1.0,
                Severity.INFORMATIONAL: 0.5,
            }

        if self.exposure_multiplier is None:
            self.exposure_multiplier = {
                True: 2.0,   # Internet-facing / public
                False: 1.0,  # Internal / private
            }

        if self.sensitivity_modifier is None:
            self.sensitivity_modifier = {
                "production": 1.5,
                "standard": 1.5,
                "nonprod": 1.0,
                "development": 1.0,
                "test": 1.0,
            }


class RiskScorer:
    """
    Calculates risk scores for findings and overall posture.

    Formula:
        Risk Score = Sum( SeverityWeight * ExposureMultiplier * SensitivityModifier )

    Posture Score = 100 - (Risk Score / MaxRiskScore * 100)
    """

    def __init__(self, config: Optional[ScoringConfig] = None):
        self.config = config or ScoringConfig()

    def _is_internet_facing(self, finding: Finding) -> bool:
        """
        Determine if a finding represents an internet-facing resource.

        Heuristics based on evidence and service type.
        """
        evidence = finding.evidence.lower()
        resource_id = finding.resource_id.lower()

        # Handle both enum and string service
        service = finding.service
        if isinstance(service, Service):
            service = service.value

        # S3 public buckets
        if service == "s3":
            if "public" in evidence or "0.0.0.0/0" in evidence or "allusers" in evidence:
                return True

        # Security groups open to world
        if service == "ec2":
            if "0.0.0.0/0" in evidence:
                return True

        # IAM wildcard policies (can be used from anywhere)
        if service == "iam":
            if "wildcard" in evidence or "*" in evidence:
                return True

        # CloudTrail (global service)
        if service == "cloudtrail":
            return True

        return False

    def _get_resource_sensitivity(self, finding: Finding) -> str:
        """
        Determine resource sensitivity from metadata/tags.

        In a real implementation, this would check resource tags.
        For simulation, we infer from resource names/patterns.
        """
        resource_id = finding.resource_id.lower()
        metadata = finding.metadata or {}

        # Check explicit tags in metadata
        if "environment" in metadata:
            env = metadata["environment"].lower()
            if env in ("prod", "production"):
                return "production"
            if env in ("dev", "development"):
                return "development"
            if env in ("test", "testing", "staging"):
                return "test"

        # Infer from resource naming patterns
        if any(x in resource_id for x in ["prod", "production", "live"]):
            return "production"
        if any(x in resource_id for x in ["dev", "development"]):
            return "development"
        if any(x in resource_id for x in ["test", "staging", "qa"]):
            return "test"

        # Default to standard
        return "standard"

    def score_finding(self, finding: Finding) -> float:
        """
        Calculate risk score for a single finding.

        Returns:
            Risk score for this finding
        """
        # Handle both enum and string (due to use_enum_values=True)
        severity_key = finding.severity if isinstance(finding.severity, Severity) else Severity(finding.severity)
        severity_weight = self.config.severity_weights.get(severity_key, 1.0)
        is_exposed = self._is_internet_facing(finding)
        exposure_mult = self.config.exposure_multiplier[is_exposed]
        sensitivity = self._get_resource_sensitivity(finding)
        sensitivity_mult = self.config.sensitivity_modifier.get(sensitivity, 1.0)

        return severity_weight * exposure_mult * sensitivity_mult

    def score_scan(self, scan_result: ScanResult) -> dict:
        """
        Calculate comprehensive scores for a scan result.

        Returns:
            Dictionary with overall risk score, posture score, and per-service breakdown
        """
        total_risk = 0.0
        service_risk = defaultdict(float)
        service_counts = defaultdict(lambda: defaultdict(int))
        severity_counts = defaultdict(int)

        for finding in scan_result.findings:
            finding_score = self.score_finding(finding)
            total_risk += finding_score
            # Handle both enum and string service values
            service_key = finding.service.value if hasattr(finding.service, 'value') else finding.service
            service_risk[service_key] += finding_score
            service_counts[service_key][finding.severity.value if hasattr(finding.severity, 'value') else finding.severity] += 1
            severity_counts[finding.severity.value if hasattr(finding.severity, 'value') else finding.severity] += 1

        # Normalize to 0-100 posture score (100 = secure, 0 = max risk)
        # Max theoretical score if all resources had critical findings
        max_possible = self.config.max_score
        posture_score = max(0.0, 100.0 - (total_risk / max_possible * 100.0))

        # Per-service posture scores
        service_posture = {}
        for service, risk in service_risk.items():
            service_posture[service] = max(0.0, 100.0 - (risk / (max_possible / len(Service)) * 100.0))

        return {
            "total_risk_score": round(total_risk, 2),
            "posture_score": round(posture_score, 1),
            "max_possible_risk": max_possible,
            "service_risk_scores": {k: round(v, 2) for k, v in service_risk.items()},
            "service_posture_scores": {k: round(v, 1) for k, v in service_posture.items()},
            "severity_counts": dict(severity_counts),
            "service_finding_counts": {k: dict(v) for k, v in service_counts.items()},
            "total_findings": len(scan_result.findings),
        }


def calculate_scores(scan_result: ScanResult) -> dict:
    """Convenience function to calculate scores using default config."""
    scorer = RiskScorer()
    return scorer.score_scan(scan_result)