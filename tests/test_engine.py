"""
Tests for the CSPM scanner engine.
"""

import pytest
from cspm.engine.models import Finding, ScanResult, Severity, Service
from cspm.engine.runner import ScannerRunner, create_scanner
from cspm.rules.registry import RuleRegistry


class TestFindingModel:
    """Tests for the Finding Pydantic model."""

    def test_finding_creation(self):
        """Test creating a Finding with all required fields."""
        finding = Finding(
            rule_id="TEST_001",
            title="Test Finding",
            severity=Severity.HIGH,
            service=Service.S3,
            resource_id="arn:aws:s3:::test-bucket",
            region="us-east-1",
            evidence="Test evidence",
            cis_control="2.1.1",
            remediation="Test remediation",
        )
        assert finding.rule_id == "TEST_001"
        assert finding.severity == Severity.HIGH
        assert finding.service == Service.S3

    def test_finding_with_metadata(self):
        """Test Finding with optional metadata."""
        finding = Finding(
            rule_id="TEST_001",
            title="Test Finding",
            severity=Severity.MEDIUM,
            service=Service.IAM,
            resource_id="arn:aws:iam::123456789012:user/test",
            region="us-east-1",
            evidence="Test evidence",
            cis_control="1.2",
            remediation="Test remediation",
            metadata={"user_name": "test", "tag": "value"},
        )
        assert finding.metadata["user_name"] == "test"


class TestScanResult:
    """Tests for the ScanResult model."""

    def test_scan_result_summary(self):
        """Test ScanResult summary method."""
        findings = [
            Finding(
                rule_id="TEST_001", title="Critical", severity=Severity.CRITICAL,
                service=Service.S3, resource_id="r1", region="us-east-1",
                evidence="e", cis_control="1.1", remediation="r"
            ),
            Finding(
                rule_id="TEST_002", title="High", severity=Severity.HIGH,
                service=Service.S3, resource_id="r2", region="us-east-1",
                evidence="e", cis_control="1.1", remediation="r"
            ),
            Finding(
                rule_id="TEST_003", title="Medium", severity=Severity.MEDIUM,
                service=Service.IAM, resource_id="r3", region="us-east-1",
                evidence="e", cis_control="1.2", remediation="r"
            ),
        ]
        result = ScanResult(
            findings=findings,
            scanned_regions=["us-east-1"],
            scanned_services=[Service.S3, Service.IAM],
            errors=[],
            scan_duration_seconds=1.5,
        )
        summary = result.summary()
        assert summary["total"] == 3
        assert summary["by_severity"]["CRITICAL"] == 1
        assert summary["by_severity"]["HIGH"] == 1
        assert summary["by_severity"]["MEDIUM"] == 1
        assert summary["regions_scanned"] == 1
        assert summary["services_scanned"] == 2

    def test_scan_result_filters(self):
        """Test ScanResult filter methods."""
        findings = [
            Finding(rule_id="S3_001", title="S3 Finding", severity=Severity.HIGH,
                    service=Service.S3, resource_id="r1", region="us-east-1",
                    evidence="e", cis_control="2.1.1", remediation="r"),
            Finding(rule_id="IAM_001", title="IAM Finding", severity=Severity.MEDIUM,
                    service=Service.IAM, resource_id="r2", region="us-east-1",
                    evidence="e", cis_control="1.2", remediation="r"),
        ]
        result = ScanResult(findings=findings)

        s3_findings = result.get_findings_by_service(Service.S3)
        assert len(s3_findings) == 1
        assert s3_findings[0].service == Service.S3

        high_findings = result.get_findings_by_severity(Severity.HIGH)
        assert len(high_findings) == 1

        cis_findings = result.get_findings_by_cis_control("2.1.1")
        assert len(cis_findings) == 1


class TestScannerRunner:
    """Tests for the ScannerRunner."""

    def test_create_scanner_default(self):
        """Test creating scanner with defaults."""
        scanner = create_scanner()
        assert scanner.regions == ["us-east-1"]
        assert scanner.max_workers == 4

    def test_create_scanner_custom(self):
        """Test creating scanner with custom config."""
        scanner = create_scanner(
            regions=["us-east-1", "us-west-2"],
            services=[Service.S3, Service.IAM],
            profile="test-profile",
            endpoint_url="http://localhost:4566",
            live=False,
        )
        assert scanner.regions == ["us-east-1", "us-west-2"]
        assert Service.S3 in scanner.services
        assert Service.IAM in scanner.services
        assert scanner.profile == "test-profile"
        assert scanner.endpoint_url == "http://localhost:4566"

    def test_create_scanner_live_warning(self):
        """Test that live mode issues a warning."""
        import warnings
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            create_scanner(live=True)
            assert len(w) == 1
            assert "LIVE MODE" in str(w[0].message)


class TestRuleRegistry:
    """Tests for the RuleRegistry."""

    def test_registry_loads_metadata(self):
        """Test that registry loads metadata from YAML."""
        registry = RuleRegistry()
        metadata_list = registry.list_all_metadata()
        assert len(metadata_list) > 0
        # Check we have rules for each service
        services = {m.service for m in metadata_list}
        assert Service.S3 in services
        assert Service.IAM in services
        assert Service.EC2 in services
        assert Service.CLOUDTRAIL in services

    def test_get_rules_for_service(self):
        """Test getting rules for a specific service."""
        registry = RuleRegistry()
        # Register a dummy rule
        from cspm.rules.registry import Rule, RuleMetadata

        class DummyRule(Rule):
            def check(self, client, region):
                return []

        metadata = RuleMetadata(
            rule_id="TEST_001", title="Test", severity=Severity.LOW,
            service=Service.S3, cis_control="1.1", description="Test", remediation="Test"
        )
        registry._rules["TEST_001"] = DummyRule(metadata)

        s3_rules = registry.get_rules_for_service(Service.S3)
        assert len(s3_rules) >= 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])