"""
Tests for the CSPM risk scoring calculator.
"""

import pytest
from cspm.engine.models import Finding, ScanResult, Severity, Service
from cspm.scoring import RiskScorer, ScoringConfig, calculate_scores


class TestScoringConfig:
    """Tests for ScoringConfig defaults."""

    def test_default_severity_weights(self):
        """Test default severity weights."""
        config = ScoringConfig()
        assert config.severity_weights[Severity.CRITICAL] == 10.0
        assert config.severity_weights[Severity.HIGH] == 7.0
        assert config.severity_weights[Severity.MEDIUM] == 4.0
        assert config.severity_weights[Severity.LOW] == 1.0
        assert config.severity_weights[Severity.INFORMATIONAL] == 0.5

    def test_default_exposure_multiplier(self):
        """Test default exposure multipliers."""
        config = ScoringConfig()
        assert config.exposure_multiplier[True] == 2.0  # internet-facing
        assert config.exposure_multiplier[False] == 1.0  # internal

    def test_default_sensitivity_modifier(self):
        """Test default sensitivity modifiers."""
        config = ScoringConfig()
        assert config.sensitivity_modifier["production"] == 1.5
        assert config.sensitivity_modifier["standard"] == 1.5
        assert config.sensitivity_modifier["nonprod"] == 1.0
        assert config.sensitivity_modifier["development"] == 1.0


class TestRiskScorer:
    """Tests for RiskScorer."""

    def create_finding(self, severity, service, resource_id, evidence, metadata=None):
        """Helper to create a finding."""
        return Finding(
            rule_id="TEST_001",
            title="Test Finding",
            severity=severity,
            service=service,
            resource_id=resource_id,
            region="us-east-1",
            evidence=evidence,
            cis_control="1.1",
            remediation="Test remediation",
            metadata=metadata or {},
        )

    def test_score_critical_finding(self):
        """Test scoring a CRITICAL finding."""
        scorer = RiskScorer()
        finding = self.create_finding(
            Severity.CRITICAL, Service.IAM, "arn:aws:iam::123:policy/prod-policy",
            "Policy with wildcard Action (*)", {}
        )
        score = scorer.score_finding(finding)
        # CRITICAL (10) * internet-facing (2.0) * standard (1.5) = 30
        assert score == 30.0

    def test_score_high_finding_internal(self):
        """Test scoring a HIGH finding that's internal."""
        scorer = RiskScorer()
        finding = self.create_finding(
            Severity.HIGH, Service.S3, "arn:aws:s3:::internal-bucket",
            "Bucket versioning disabled", {"environment": "development"}
        )
        score = scorer.score_finding(finding)
        # HIGH (7) * internal (1.0) * development (1.0) = 7
        assert score == 7.0

    def test_score_medium_finding_production(self):
        """Test scoring a MEDIUM finding in production."""
        scorer = RiskScorer()
        finding = self.create_finding(
            Severity.MEDIUM, Service.EC2, "vol-12345",
            "EBS volume not encrypted", {"environment": "production"}
        )
        score = scorer.score_finding(finding)
        # MEDIUM (4) * internal (1.0) * production (1.5) = 6
        assert score == 6.0

    def test_score_internet_facing_s3(self):
        """Test that public S3 bucket gets exposure multiplier."""
        scorer = RiskScorer()
        finding = self.create_finding(
            Severity.HIGH, Service.S3, "arn:aws:s3:::public-bucket",
            "Bucket policy allows public access (Principal: *)", {}
        )
        score = scorer.score_finding(finding)
        # HIGH (7) * internet-facing (2.0) * standard (1.5) = 21
        assert score == 21.0

    def test_score_internet_facing_sg(self):
        """Test that open security group gets exposure multiplier."""
        scorer = RiskScorer()
        finding = self.create_finding(
            Severity.HIGH, Service.EC2, "sg-12345",
            "Security group allows SSH from 0.0.0.0/0", {}
        )
        score = scorer.score_finding(finding)
        # HIGH (7) * internet-facing (2.0) * standard (1.5) = 21
        assert score == 21.0


class TestCalculateScores:
    """Tests for calculate_scores function."""

    def create_test_result(self, findings):
        """Helper to create a ScanResult."""
        return ScanResult(
            findings=findings,
            scanned_regions=["us-east-1"],
            scanned_services=[Service.S3, Service.IAM, Service.EC2],
            errors=[],
            scan_duration_seconds=1.0,
        )

    def test_empty_scan(self):
        """Test scoring an empty scan."""
        result = self.create_test_result([])
        scores = calculate_scores(result)

        assert scores["total_risk_score"] == 0.0
        assert scores["posture_score"] == 100.0
        assert scores["total_findings"] == 0

    def test_single_critical_finding(self):
        """Test scoring with one critical finding."""
        finding = Finding(
            rule_id="TEST_001", title="Critical", severity=Severity.CRITICAL,
            service=Service.IAM, resource_id="arn:aws:iam::123:policy/test",
            region="us-east-1", evidence="Wildcard action", cis_control="1.16",
            remediation="Fix policy"
        )
        result = self.create_test_result([finding])
        scores = calculate_scores(result)

        assert scores["total_risk_score"] > 0
        assert scores["posture_score"] < 100
        assert scores["severity_counts"]["CRITICAL"] == 1

    def test_multiple_findings_different_severities(self):
        """Test scoring with multiple findings of different severities."""
        findings = [
            Finding(rule_id="S3_001", title="S3 Public", severity=Severity.HIGH,
                    service=Service.S3, resource_id="arn:aws:s3:::public",
                    region="us-east-1", evidence="Public bucket", cis_control="2.1.1",
                    remediation="Fix"),
            Finding(rule_id="IAM_001", title="IAM Wildcard", severity=Severity.CRITICAL,
                    service=Service.IAM, resource_id="arn:aws:iam::123:policy/test",
                    region="us-east-1", evidence="Wildcard action", cis_control="1.16",
                    remediation="Fix"),
            Finding(rule_id="EC2_001", title="SG Open", severity=Severity.HIGH,
                    service=Service.EC2, resource_id="sg-123",
                    region="us-east-1", evidence="0.0.0.0/0 on 22", cis_control="5.2",
                    remediation="Fix"),
            Finding(rule_id="S3_005", title="No Versioning", severity=Severity.LOW,
                    service=Service.S3, resource_id="arn:aws:s3:::bucket",
                    region="us-east-1", evidence="No versioning", cis_control="2.3.1",
                    remediation="Fix"),
        ]
        result = self.create_test_result(findings)
        scores = calculate_scores(result)

        assert scores["total_findings"] == 4
        assert scores["severity_counts"]["CRITICAL"] == 1
        assert scores["severity_counts"]["HIGH"] == 2
        assert scores["severity_counts"]["LOW"] == 1
        assert scores["service_finding_counts"]["s3"]["HIGH"] == 1
        assert scores["service_finding_counts"]["s3"]["LOW"] == 1
        assert scores["service_finding_counts"]["iam"]["CRITICAL"] == 1
        assert scores["service_finding_counts"]["ec2"]["HIGH"] == 1

    def test_service_posture_scores(self):
        """Test per-service posture scores."""
        findings = [
            Finding(rule_id="S3_001", title="S3 Public", severity=Severity.HIGH,
                    service=Service.S3, resource_id="arn:aws:s3:::public",
                    region="us-east-1", evidence="Public bucket", cis_control="2.1.1",
                    remediation="Fix"),
            Finding(rule_id="IAM_001", title="IAM Wildcard", severity=Severity.CRITICAL,
                    service=Service.IAM, resource_id="arn:aws:iam::123:policy/test",
                    region="us-east-1", evidence="Wildcard action", cis_control="1.16",
                    remediation="Fix"),
        ]
        result = self.create_test_result(findings)
        scores = calculate_scores(result)

        assert "s3" in scores["service_posture_scores"]
        assert "iam" in scores["service_posture_scores"]
        assert 0 <= scores["service_posture_scores"]["s3"] <= 100
        assert 0 <= scores["service_posture_scores"]["iam"] <= 100


class TestScorerConfiguration:
    """Tests for custom scoring configuration."""

    def test_custom_severity_weights(self):
        """Test using custom severity weights."""
        config = ScoringConfig(
            severity_weights={
                Severity.CRITICAL: 20.0,
                Severity.HIGH: 10.0,
                Severity.MEDIUM: 5.0,
                Severity.LOW: 1.0,
                Severity.INFORMATIONAL: 0.5,
            }
        )
        scorer = RiskScorer(config)

        finding = Finding(
            rule_id="TEST_001", title="Critical", severity=Severity.CRITICAL,
            service=Service.IAM, resource_id="arn:aws:iam::123:policy/prod-policy",
            region="us-east-1", evidence="Wildcard action", cis_control="1.16",
            remediation="Fix"
        )
        score = scorer.score_finding(finding)
        # Custom CRITICAL (20) * internet-facing (2.0) * production (1.5) = 60
        assert score == 60.0

    def test_custom_exposure_multiplier(self):
        """Test using custom exposure multiplier."""
        config = ScoringConfig(
            exposure_multiplier={True: 3.0, False: 1.0}
        )
        scorer = RiskScorer(config)

        finding = Finding(
            rule_id="TEST_001", title="High", severity=Severity.HIGH,
            service=Service.S3, resource_id="arn:aws:s3:::public",
            region="us-east-1", evidence="Public bucket", cis_control="2.1.1",
            remediation="Fix"
        )
        score = scorer.score_finding(finding)
        # HIGH (7) * custom internet-facing (3.0) * standard (1.5) = 31.5
        assert score == 31.5


if __name__ == "__main__":
    pytest.main([__file__, "-v"])