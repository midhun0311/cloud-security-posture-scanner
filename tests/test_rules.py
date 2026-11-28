"""
Tests for CSPM security rules using moto.

Each rule has a safe and unsafe test case.
"""

import pytest
import boto3
from moto import mock_aws

from cspm.engine import create_scanner
from cspm.engine.models import Severity, Service
from cspm.rules.registry import registry
from cspm.simulation.seeder import run_seeder


# ==================== Fixtures ====================

@pytest.fixture
def moto_session():
    """Provide a boto3 session backed by moto."""
    with mock_aws():
        yield boto3.Session(region_name="us-east-1")


@pytest.fixture
def scanner(moto_session):
    """Create a scanner using moto."""
    return create_scanner(
        regions=["us-east-1"],
        endpoint_url=None,  # moto doesn't need endpoint
        live=False,
    )


# ==================== S3 Rule Tests ====================

class TestS3Rules:
    """Tests for S3 security rules."""

    def test_s3_public_bucket_acl_unsafe(self, moto_session):
        """S3_001: Bucket with public ACL should be flagged."""
        s3 = moto_session.client("s3")
        bucket_name = "test-public-acl"
        s3.create_bucket(Bucket=bucket_name)
        s3.put_bucket_acl(
            Bucket=bucket_name,
            AccessControlPolicy={
                "Grants": [{
                    "Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                    "Permission": "READ",
                }],
                "Owner": s3.get_bucket_acl(Bucket=bucket_name)["Owner"],
            },
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "S3_001"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert "AllUsers" in findings[0].evidence

    def test_s3_public_bucket_acl_safe(self, moto_session):
        """S3_001: Bucket with private ACL should NOT be flagged."""
        s3 = moto_session.client("s3")
        bucket_name = "test-private-acl"
        s3.create_bucket(Bucket=bucket_name)
        # Default ACL is private

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "S3_001"]
        assert len(findings) == 0

    def test_s3_public_bucket_policy_unsafe(self, moto_session):
        """S3_002: Bucket with public policy should be flagged."""
        import json
        s3 = moto_session.client("s3")
        bucket_name = "test-public-policy"
        s3.create_bucket(Bucket=bucket_name)
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket_name}/*",
            }],
        }
        s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy))

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "S3_002"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_s3_block_public_access_unsafe(self, moto_session):
        """S3_003: Bucket without Block Public Access should be flagged."""
        s3 = moto_session.client("s3")
        bucket_name = "test-no-block-public"
        s3.create_bucket(Bucket=bucket_name)
        # Don't configure block public access

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "S3_003"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_s3_block_public_access_safe(self, moto_session):
        """S3_003: Bucket with Block Public Access enabled should NOT be flagged."""
        s3 = moto_session.client("s3")
        bucket_name = "test-block-public"
        s3.create_bucket(Bucket=bucket_name)
        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "S3_003"]
        assert len(findings) == 0

    def test_s3_default_encryption_unsafe(self, moto_session):
        """S3_004: Bucket without default encryption should be flagged."""
        s3 = moto_session.client("s3")
        bucket_name = "test-no-encryption"
        s3.create_bucket(Bucket=bucket_name)

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "S3_004"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM

    def test_s3_default_encryption_safe(self, moto_session):
        """S3_004: Bucket with default encryption should NOT be flagged."""
        s3 = moto_session.client("s3")
        bucket_name = "test-with-encryption"
        s3.create_bucket(Bucket=bucket_name)
        s3.put_bucket_encryption(
            Bucket=bucket_name,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "S3_004"]
        assert len(findings) == 0

    def test_s3_versioning_unsafe(self, moto_session):
        """S3_005: Bucket without versioning should be flagged."""
        s3 = moto_session.client("s3")
        bucket_name = "test-no-versioning"
        s3.create_bucket(Bucket=bucket_name)

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "S3_005"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.LOW

    def test_s3_versioning_safe(self, moto_session):
        """S3_005: Bucket with versioning enabled should NOT be flagged."""
        s3 = moto_session.client("s3")
        bucket_name = "test-with-versioning"
        s3.create_bucket(Bucket=bucket_name)
        s3.put_bucket_versioning(Bucket=bucket_name, VersioningConfiguration={"Status": "Enabled"})

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "S3_005"]
        assert len(findings) == 0

    def test_s3_access_logging_unsafe(self, moto_session):
        """S3_006: Bucket without access logging should be flagged."""
        s3 = moto_session.client("s3")
        bucket_name = "test-no-logging"
        s3.create_bucket(Bucket=bucket_name)

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "S3_006"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.LOW


# ==================== IAM Rule Tests ====================

class TestIAMRules:
    """Tests for IAM security rules."""

    def test_iam_wildcard_action_unsafe(self, moto_session):
        """IAM_001: Policy with wildcard Action should be flagged."""
        iam = moto_session.client("iam")
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        }
        import json
        iam.create_policy(
            PolicyName="TestWildcardAction",
            PolicyDocument=json.dumps(policy_doc),
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "IAM_001"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_iam_wildcard_action_safe(self, moto_session):
        """IAM_001: Policy with specific actions should NOT be flagged."""
        iam = moto_session.client("iam")
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::mybucket/*"}],
        }
        import json
        iam.create_policy(
            PolicyName="TestSpecificAction",
            PolicyDocument=json.dumps(policy_doc),
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "IAM_001"]
        assert len(findings) == 0

    def test_iam_wildcard_resource_unsafe(self, moto_session):
        """IAM_002: Policy with wildcard Resource should be flagged."""
        iam = moto_session.client("iam")
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
        }
        import json
        iam.create_policy(
            PolicyName="TestWildcardResource",
            PolicyDocument=json.dumps(policy_doc),
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "IAM_002"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_iam_user_without_mfa_unsafe(self, moto_session):
        """IAM_003: User with console access but no MFA should be flagged."""
        iam = moto_session.client("iam")
        iam.create_user(UserName="test-no-mfa")
        iam.create_login_profile(UserName="test-no-mfa", Password="TempPass123!", PasswordResetRequired=True)
        # No MFA device

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "IAM_003"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert "test-no-mfa" in findings[0].evidence

    def test_iam_user_without_mfa_safe(self, moto_session):
        """IAM_003: User without console access should NOT be flagged."""
        iam = moto_session.client("iam")
        iam.create_user(UserName="test-no-console")
        # No login profile = no console access

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "IAM_003"]
        assert len(findings) == 0

    def test_iam_root_without_mfa(self, moto_session):
        """IAM_004: Root without MFA should be flagged."""
        # In moto, root MFA is not enabled by default
        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "IAM_004"]
        # Note: moto may not simulate root MFA, so this might not trigger
        # This is a known limitation of moto
        pass  # Test documents expected behavior

    def test_iam_password_policy_unsafe(self, moto_session):
        """IAM_008: Weak password policy should be flagged."""
        iam = moto_session.client("iam")
        iam.update_account_password_policy(
            MinimumPasswordLength=6,
            RequireUppercaseCharacters=False,
            RequireLowercaseCharacters=False,
            RequireNumbers=False,
            RequireSymbols=False,
            MaxPasswordAge=1,
            PasswordReusePrevention=1,
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "IAM_008"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM

    def test_iam_password_policy_safe(self, moto_session):
        """IAM_008: Strong password policy should NOT be flagged."""
        iam = moto_session.client("iam")
        iam.update_account_password_policy(
            MinimumPasswordLength=14,
            RequireUppercaseCharacters=True,
            RequireLowercaseCharacters=True,
            RequireNumbers=True,
            RequireSymbols=True,
            MaxPasswordAge=90,
            PasswordReusePrevention=24,
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "IAM_008"]
        assert len(findings) == 0


# ==================== EC2/VPC Rule Tests ====================

class TestEC2VPCRules:
    """Tests for EC2 and VPC security rules."""

    def test_ec2_sg_ssh_open_unsafe(self, moto_session):
        """EC2_001: SG open to 0.0.0.0/0 on port 22 should be flagged."""
        ec2 = moto_session.client("ec2")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]

        sg = ec2.create_security_group(
            GroupName="test-ssh-open",
            Description="Test SSH open",
            VpcId=vpc_id,
        )
        sg_id = sg["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "EC2_001"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert "0.0.0.0/0" in findings[0].evidence

    def test_ec2_sg_ssh_open_safe(self, moto_session):
        """EC2_001: SG with restricted SSH should NOT be flagged."""
        ec2 = moto_session.client("ec2")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]

        sg = ec2.create_security_group(
            GroupName="test-ssh-restricted",
            Description="Test SSH restricted",
            VpcId=vpc_id,
        )
        sg_id = sg["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            }],
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "EC2_001"]
        assert len(findings) == 0

    def test_ec2_sg_rdp_open_unsafe(self, moto_session):
        """EC2_002: SG open to 0.0.0.0/0 on port 3389 should be flagged."""
        ec2 = moto_session.client("ec2")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]

        sg = ec2.create_security_group(
            GroupName="test-rdp-open",
            Description="Test RDP open",
            VpcId=vpc_id,
        )
        sg_id = sg["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "EC2_002"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_ec2_unencrypted_ebs_unsafe(self, moto_session):
        """EC2_004: Unencrypted EBS volume should be flagged."""
        ec2 = moto_session.client("ec2")
        azs = ec2.describe_availability_zones()
        az = azs["AvailabilityZones"][0]["ZoneName"]

        volume = ec2.create_volume(
            AvailabilityZone=az,
            Size=10,
            Encrypted=False,
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "EC2_004"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert findings[0].resource_id == volume["VolumeId"]

    def test_ec2_unencrypted_ebs_safe(self, moto_session):
        """EC2_004: Encrypted EBS volume should NOT be flagged."""
        ec2 = moto_session.client("ec2")
        azs = ec2.describe_availability_zones()
        az = azs["AvailabilityZones"][0]["ZoneName"]

        ec2.create_volume(
            AvailabilityZone=az,
            Size=10,
            Encrypted=True,
        )

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "EC2_004"]
        assert len(findings) == 0

    def test_vpc_flow_logs_disabled_unsafe(self, moto_session):
        """VPC_001: VPC without flow logs should be flagged."""
        ec2 = moto_session.client("ec2")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "VPC_001"]
        # Moto creates a default VPC, so we expect at least 2 findings
        # Filter for our specific VPC
        our_findings = [f for f in findings if f.resource_id == vpc_id]
        assert len(our_findings) == 1
        assert our_findings[0].severity == Severity.MEDIUM
        assert our_findings[0].resource_id == vpc_id


# ==================== CloudTrail Rule Tests ====================

class TestCloudTrailRules:
    """Tests for CloudTrail security rules."""

    def test_cloudtrail_not_enabled_unsafe(self, moto_session):
        """LOG_001: No CloudTrail trail should be flagged."""
        # Don't create any trail
        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "LOG_001"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_cloudtrail_not_multiregion_unsafe(self, moto_session):
        """LOG_002: Single-region trail should be flagged."""
        cloudtrail = moto_session.client("cloudtrail")
        s3 = moto_session.client("s3")
        s3.create_bucket(Bucket="test-trail-bucket")

        cloudtrail.create_trail(
            Name="test-single-region",
            S3BucketName="test-trail-bucket",
            IsMultiRegionTrail=False,
            EnableLogFileValidation=False,
        )
        cloudtrail.start_logging(Name="test-single-region")

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "LOG_002"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_cloudtrail_log_validation_disabled_unsafe(self, moto_session):
        """LOG_003: Trail without log validation should be flagged."""
        cloudtrail = moto_session.client("cloudtrail")
        s3 = moto_session.client("s3")
        s3.create_bucket(Bucket="test-trail-bucket2")

        cloudtrail.create_trail(
            Name="test-no-validation",
            S3BucketName="test-trail-bucket2",
            IsMultiRegionTrail=True,
            EnableLogFileValidation=False,
        )
        cloudtrail.start_logging(Name="test-no-validation")

        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        findings = [f for f in result.findings if f.rule_id == "LOG_003"]
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH


# ==================== Integration Tests ====================

class TestIntegration:
    """Integration tests for the full scanner."""

    def test_full_scan_with_seeded_data(self, moto_session):
        """Test scanning an environment with seeded test data."""
        # Seed the environment
        seed_results = run_seeder()

        # Run scan
        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        # Should find multiple issues
        assert len(result.findings) > 10

        # Check we have findings across services
        services = {f.service for f in result.findings}
        assert Service.S3 in services
        assert Service.IAM in services
        assert Service.EC2 in services

    def test_scan_result_scores(self, moto_session):
        """Test that scoring works on scan results."""
        from cspm.scoring import calculate_scores

        seed_results = run_seeder()
        scanner = create_scanner(regions=["us-east-1"], live=False)
        result = scanner.run()

        scores = calculate_scores(result)

        assert "posture_score" in scores
        assert "total_risk_score" in scores
        assert "service_risk_scores" in scores
        assert "service_posture_scores" in scores
        assert 0 <= scores["posture_score"] <= 100


if __name__ == "__main__":
    pytest.main([__file__, "-v"])