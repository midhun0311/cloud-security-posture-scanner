"""
S3 Security Rules

Checks for common S3 misconfigurations mapped to CIS AWS Foundations Benchmark.
"""

import logging
from typing import Any
from botocore.exceptions import ClientError

from cspm.rules.registry import Rule, rule
from cspm.engine.models import Finding, Severity, Service

logger = logging.getLogger(__name__)


@rule("S3_001")
class S3PublicBucketACLRule(Rule):
    """Check for S3 buckets with public ACL grants."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("list_buckets")
            for page in paginator.paginate():
                for bucket in page.get("Buckets", []):
                    bucket_name = bucket["Name"]
                    try:
                        acl = client.get_bucket_acl(Bucket=bucket_name)
                        for grant in acl.get("Grants", []):
                            grantee = grant.get("Grantee", {})
                            # Check for AllUsers or AuthenticatedUsers groups
                            if grantee.get("Type") == "Group":
                                uri = grantee.get("URI", "")
                                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                                    permission = grant.get("Permission", "")
                                    findings.append(
                                        Finding(
                                            rule_id=self.rule_id,
                                            title=self.title,
                                            severity=self.severity,
                                            service=Service.S3,
                                            resource_id=f"arn:aws:s3:::{bucket_name}",
                                            region=region,
                                            evidence=(
                                                f"Bucket ACL grants {permission} "
                                                f"to {grantee.get('URI', 'unknown')}"
                                            ),
                                            cis_control=self.cis_control,
                                            remediation=self.remediation,
                                            metadata={"bucket_name": bucket_name},
                                        )
                                    )
                    except ClientError as e:
                        logger.debug(f"Cannot check ACL for {bucket_name}: {e}")
        except ClientError as e:
            logger.warning(f"S3 list_buckets failed in {region}: {e}")
        return findings


@rule("S3_002")
class S3PublicBucketPolicyRule(Rule):
    """Check for S3 buckets with public bucket policies."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("list_buckets")
            for page in paginator.paginate():
                for bucket in page.get("Buckets", []):
                    bucket_name = bucket["Name"]
                    try:
                        policy = client.get_bucket_policy(Bucket=bucket_name)
                        import json

                        policy_doc = json.loads(policy["Policy"])
                        for statement in policy_doc.get("Statement", []):
                            if self._is_public_statement(statement):
                                findings.append(
                                    Finding(
                                        rule_id=self.rule_id,
                                        title=self.title,
                                        severity=self.severity,
                                        service=Service.S3,
                                        resource_id=f"arn:aws:s3:::{bucket_name}",
                                        region=region,
                                        evidence=f"Bucket policy allows public access: {json.dumps(statement)}",
                                        cis_control=self.cis_control,
                                        remediation=self.remediation,
                                        metadata={"bucket_name": bucket_name},
                                    )
                                )
                                break
                    except ClientError as e:
                        if e.response["Error"]["Code"] != "NoSuchBucketPolicy":
                            logger.debug(f"Cannot check policy for {bucket_name}: {e}")
        except ClientError as e:
            logger.warning(f"S3 list_buckets failed in {region}: {e}")
        return findings

    def _is_public_statement(self, statement: dict) -> bool:
        """Check if a policy statement allows public access."""
        if statement.get("Effect") != "Allow":
            return False

        principal = statement.get("Principal", {})
        # Wildcard principal means public
        if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
            return True
        # Check for public canonical user IDs
        if isinstance(principal, dict) and "CanonicalUser" in principal:
            # This is less common but possible
            pass

        # Check condition for public access
        condition = statement.get("Condition", {})
        if not condition:
            return True  # No conditions = public

        # If there are conditions, it might still be public depending on condition
        # For simplicity, flag statements with no restricting conditions
        return True


@rule("S3_003")
class S3BlockPublicAccessRule(Rule):
    """Check for S3 buckets without Block Public Access enabled."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("list_buckets")
            for page in paginator.paginate():
                for bucket in page.get("Buckets", []):
                    bucket_name = bucket["Name"]
                    try:
                        response = client.get_public_access_block(Bucket=bucket_name)
                        config = response.get("PublicAccessBlockConfiguration", {})
                        # Check all four settings
                        if not all(
                            [
                                config.get("BlockPublicAcls", False),
                                config.get("IgnorePublicAcls", False),
                                config.get("BlockPublicPolicy", False),
                                config.get("RestrictPublicBuckets", False),
                            ]
                        ):
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.S3,
                                    resource_id=f"arn:aws:s3:::{bucket_name}",
                                    region=region,
                                    evidence=(
                                        f"Block Public Access not fully enabled: "
                                        f"BlockPublicAcls={config.get('BlockPublicAcls')}, "
                                        f"IgnorePublicAcls={config.get('IgnorePublicAcls')}, "
                                        f"BlockPublicPolicy={config.get('BlockPublicPolicy')}, "
                                        f"RestrictPublicBuckets={config.get('RestrictPublicBuckets')}"
                                    ),
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"bucket_name": bucket_name},
                                )
                            )
                    except ClientError as e:
                        if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.S3,
                                    resource_id=f"arn:aws:s3:::{bucket_name}",
                                    region=region,
                                    evidence="No Public Access Block configuration found",
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"bucket_name": bucket_name},
                                )
                            )
        except ClientError as e:
            logger.warning(f"S3 list_buckets failed in {region}: {e}")
        return findings


@rule("S3_004")
class S3DefaultEncryptionRule(Rule):
    """Check for S3 buckets without default encryption."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("list_buckets")
            for page in paginator.paginate():
                for bucket in page.get("Buckets", []):
                    bucket_name = bucket["Name"]
                    try:
                        client.get_bucket_encryption(Bucket=bucket_name)
                    except ClientError as e:
                        if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.S3,
                                    resource_id=f"arn:aws:s3:::{bucket_name}",
                                    region=region,
                                    evidence="No default encryption configured on bucket",
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"bucket_name": bucket_name},
                                )
                            )
        except ClientError as e:
            logger.warning(f"S3 list_buckets failed in {region}: {e}")
        return findings


@rule("S3_005")
class S3VersioningRule(Rule):
    """Check for S3 buckets without versioning enabled."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("list_buckets")
            for page in paginator.paginate():
                for bucket in page.get("Buckets", []):
                    bucket_name = bucket["Name"]
                    try:
                        response = client.get_bucket_versioning(Bucket=bucket_name)
                        status = response.get("Status", "Disabled")
                        if status != "Enabled":
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.S3,
                                    resource_id=f"arn:aws:s3:::{bucket_name}",
                                    region=region,
                                    evidence=f"Bucket versioning status: {status}",
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"bucket_name": bucket_name},
                                )
                            )
                    except ClientError as e:
                        logger.debug(f"Cannot check versioning for {bucket_name}: {e}")
        except ClientError as e:
            logger.warning(f"S3 list_buckets failed in {region}: {e}")
        return findings


@rule("S3_006")
class S3AccessLoggingRule(Rule):
    """Check for S3 buckets without access logging."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("list_buckets")
            for page in paginator.paginate():
                for bucket in page.get("Buckets", []):
                    bucket_name = bucket["Name"]
                    try:
                        response = client.get_bucket_logging(Bucket=bucket_name)
                        logging_enabled = response.get("LoggingEnabled")
                        if not logging_enabled:
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.S3,
                                    resource_id=f"arn:aws:s3:::{bucket_name}",
                                    region=region,
                                    evidence="Server access logging not enabled",
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"bucket_name": bucket_name},
                                )
                            )
                    except ClientError as e:
                        logger.debug(f"Cannot check logging for {bucket_name}: {e}")
        except ClientError as e:
            logger.warning(f"S3 list_buckets failed in {region}: {e}")
        return findings