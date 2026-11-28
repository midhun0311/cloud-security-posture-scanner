"""
Tests for the CSPM FastAPI web application.
"""

import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch, MagicMock

from cspm.web.app import app
from cspm.engine.models import Finding, ScanResult, Severity, Service
from cspm.scoring import calculate_scores


client = TestClient(app)


class TestHealthEndpoint:
    """Tests for the health check endpoint."""

    def test_health_check(self):
        """Test health endpoint returns OK."""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert data["service"] == "cspm-api"


class TestRulesEndpoint:
    """Tests for the rules listing endpoint."""

    def test_list_rules(self):
        """Test listing all rules."""
        response = client.get("/rules")
        assert response.status_code == 200
        data = response.json()
        assert "rules" in data
        assert "count" in data
        assert data["count"] > 0
        # Check rule structure
        rule = data["rules"][0]
        assert "rule_id" in rule
        assert "title" in rule
        assert "severity" in rule
        assert "service" in rule
        assert "cis_control" in rule


class TestScanEndpoint:
    """Tests for the scan endpoint."""

    @patch("cspm.web.app.create_scanner")
    def test_scan_simulated(self, mock_create_scanner):
        """Test scan endpoint with simulated environment."""
        # Mock scanner result
        mock_scanner = MagicMock()
        findings = [
            Finding(
                rule_id="S3_001", title="Public Bucket", severity=Severity.HIGH,
                service=Service.S3, resource_id="arn:aws:s3:::test",
                region="us-east-1", evidence="Public ACL", cis_control="2.1.1",
                remediation="Enable block public access"
            ),
        ]
        mock_result = ScanResult(
            findings=findings,
            scanned_regions=["us-east-1"],
            scanned_services=[Service.S3],
            errors=[],
            scan_duration_seconds=0.5,
        )
        mock_scanner.run.return_value = mock_result
        mock_create_scanner.return_value = mock_scanner

        response = client.post("/scan", json={
            "regions": ["us-east-1"],
            "severity_threshold": "LOW",
            "live": False
        })
        assert response.status_code == 200
        data = response.json()
        assert "scan_id" in data
        assert data["findings_count"] == 1
        assert "scores" in data
        assert "summary" in data

    def test_scan_invalid_severity(self):
        """Test scan with invalid severity threshold."""
        response = client.post("/scan", json={
            "regions": ["us-east-1"],
            "severity_threshold": "INVALID",
            "live": False
        })
        assert response.status_code == 400


class TestFindingsEndpoint:
    """Tests for the findings endpoint."""

    def test_get_findings_not_found(self):
        """Test getting findings for non-existent scan."""
        response = client.get("/findings?scan_id=nonexistent")
        assert response.status_code == 404

    @patch("cspm.web.app.scan_cache", {})
    def test_get_findings_with_filters(self):
        """Test getting findings with service and severity filters."""
        # Add a scan to cache
        findings = [
            Finding(
                rule_id="S3_001", title="Public Bucket", severity=Severity.HIGH,
                service=Service.S3, resource_id="arn:aws:s3:::test1",
                region="us-east-1", evidence="Public", cis_control="2.1.1",
                remediation="Fix"
            ),
            Finding(
                rule_id="IAM_001", title="Wildcard Policy", severity=Severity.CRITICAL,
                service=Service.IAM, resource_id="arn:aws:iam::123:policy/test",
                region="us-east-1", evidence="Wildcard", cis_control="1.16",
                remediation="Fix"
            ),
        ]
        result = ScanResult(
            findings=findings,
            scanned_regions=["us-east-1"],
            scanned_services=[Service.S3, Service.IAM],
            errors=[],
            scan_duration_seconds=0.5,
        )
        scores = calculate_scores(result)
        import cspm.web.app as web_app
        web_app.scan_cache["test-scan"] = (result, scores)

        # Test filter by service
        response = client.get("/findings?scan_id=test-scan&service=s3")
        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 1
        assert data["findings"][0]["service"] == "s3"

        # Test filter by severity
        response = client.get("/findings?scan_id=test-scan&severity=CRITICAL")
        assert response.status_code == 200
        data = response.json()
        assert data["total"] == 1
        assert data["findings"][0]["severity"] == "CRITICAL"


class TestScoreEndpoint:
    """Tests for the score endpoint."""

    def test_get_score_not_found(self):
        """Test getting score for non-existent scan."""
        response = client.get("/score?scan_id=nonexistent")
        assert response.status_code == 404

    @patch("cspm.web.app.scan_cache", {})
    def test_get_score(self):
        """Test getting scores for a scan."""
        findings = [
            Finding(
                rule_id="S3_001", title="Public Bucket", severity=Severity.HIGH,
                service=Service.S3, resource_id="arn:aws:s3:::test",
                region="us-east-1", evidence="Public", cis_control="2.1.1",
                remediation="Fix"
            ),
        ]
        result = ScanResult(
            findings=findings,
            scanned_regions=["us-east-1"],
            scanned_services=[Service.S3],
            errors=[],
            scan_duration_seconds=0.5,
        )
        scores = calculate_scores(result)
        import cspm.web.app as web_app
        web_app.scan_cache["test-scan"] = (result, scores)

        response = client.get("/score?scan_id=test-scan")
        assert response.status_code == 200
        data = response.json()
        assert "posture_score" in data
        assert "total_risk_score" in data


class TestReportEndpoint:
    """Tests for the report export endpoint."""

    def test_get_report_not_found(self):
        """Test getting report for non-existent scan."""
        response = client.get("/report?scan_id=nonexistent&format=json")
        assert response.status_code == 404

    @patch("cspm.web.app.scan_cache", {})
    def test_get_report_json(self):
        """Test exporting report as JSON."""
        findings = [
            Finding(
                rule_id="S3_001", title="Public Bucket", severity=Severity.HIGH,
                service=Service.S3, resource_id="arn:aws:s3:::test",
                region="us-east-1", evidence="Public", cis_control="2.1.1",
                remediation="Fix"
            ),
        ]
        result = ScanResult(
            findings=findings,
            scanned_regions=["us-east-1"],
            scanned_services=[Service.S3],
            errors=[],
            scan_duration_seconds=0.5,
        )
        scores = calculate_scores(result)
        import cspm.web.app as web_app
        web_app.scan_cache["test-scan"] = (result, scores)

        response = client.get("/report?scan_id=test-scan&format=json")
        assert response.status_code == 200
        data = response.json()
        assert "findings" in data
        assert "scores" in data

    @patch("cspm.web.app.scan_cache", {})
    def test_get_report_invalid_format(self):
        """Test exporting report with invalid format."""
        findings = []
        result = ScanResult(findings=findings, scanned_regions=[], scanned_services=[], errors=[], scan_duration_seconds=0)
        scores = calculate_scores(result)
        import cspm.web.app as web_app
        web_app.scan_cache["test-scan"] = (result, scores)

        response = client.get("/report?scan_id=test-scan&format=invalid")
        assert response.status_code == 400


class TestDashboardEndpoint:
    """Tests for the dashboard HTML endpoint."""

    def test_dashboard_loads(self):
        """Test that dashboard HTML loads."""
        response = client.get("/")
        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        assert "CSPM Dashboard" in response.text


class TestSeedEndpoint:
    """Tests for the seed endpoint."""

    @patch("cspm.web.app.run_seeder")
    def test_seed_environment(self, mock_seeder):
        """Test seeding the environment."""
        mock_seeder.return_value = {"s3": {"insecure": [], "secure": []}}

        response = client.post("/seed", json={"endpoint_url": None})
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "seeded"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])