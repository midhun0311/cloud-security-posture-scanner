"""
Logging Security Rules

Checks for CloudTrail and Config misconfigurations mapped to CIS AWS Foundations Benchmark.
"""

import logging
from typing import Any
from botocore.exceptions import ClientError

from cspm.rules.registry import Rule, rule
from cspm.engine.models import Finding, Severity, Service

logger = logging.getLogger(__name__)


@rule("LOG_001")
class CloudTrailNotEnabledRule(Rule):
    """Check if CloudTrail is enabled in the account."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            trails = client.describe_trails()
            trail_list = trails.get("trailList", [])

            if not trail_list:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        service=Service.CLOUDTRAIL,
                        resource_id="cloudtrail",
                        region=region,
                        evidence="No CloudTrail trails found in account",
                        cis_control=self.cis_control,
                        remediation=self.remediation,
                        metadata={},
                    )
                )
            else:
                # Check if any trail is logging
                has_logging_trail = False
                for trail in trail_list:
                    try:
                        status = client.get_trail_status(Name=trail["TrailARN"])
                        if status.get("IsLogging", False):
                            has_logging_trail = True
                            break
                    except ClientError:
                        pass

                if not has_logging_trail:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title=self.title,
                            severity=self.severity,
                            service=Service.CLOUDTRAIL,
                            resource_id="cloudtrail",
                            region=region,
                            evidence="CloudTrail trails exist but none are actively logging",
                            cis_control=self.cis_control,
                            remediation=self.remediation,
                            metadata={},
                        )
                    )

        except ClientError as e:
            logger.warning(f"CloudTrail describe_trails failed in {region}: {e}")
        return findings


@rule("LOG_002")
class CloudTrailNotMultiRegionRule(Rule):
    """Check if CloudTrail is multi-region."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            trails = client.describe_trails()
            trail_list = trails.get("trailList", [])

            for trail in trail_list:
                if not trail.get("IsMultiRegionTrail", False):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title=self.title,
                            severity=self.severity,
                            service=Service.CLOUDTRAIL,
                            resource_id=trail["TrailARN"],
                            region=region,
                            evidence=f"Trail {trail['Name']} is not multi-region",
                            cis_control=self.cis_control,
                            remediation=self.remediation,
                            metadata={"trail_name": trail["Name"]},
                        )
                    )

        except ClientError as e:
            logger.warning(f"CloudTrail describe_trails failed in {region}: {e}")
        return findings


@rule("LOG_003")
class CloudTrailLogValidationDisabledRule(Rule):
    """Check if CloudTrail log file validation is enabled."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            trails = client.describe_trails()
            trail_list = trails.get("trailList", [])

            for trail in trail_list:
                if not trail.get("LogFileValidationEnabled", False):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title=self.title,
                            severity=self.severity,
                            service=Service.CLOUDTRAIL,
                            resource_id=trail["TrailARN"],
                            region=region,
                            evidence=f"Trail {trail['Name']} does not have log file validation enabled",
                            cis_control=self.cis_control,
                            remediation=self.remediation,
                            metadata={"trail_name": trail["Name"]},
                        )
                    )

        except ClientError as e:
            logger.warning(f"CloudTrail describe_trails failed in {region}: {e}")
        return findings