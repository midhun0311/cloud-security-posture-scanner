"""
Moto Simulation Seeder

Creates deliberately insecure AND secure AWS resources for testing
and demonstration purposes. Works with moto (and optionally LocalStack).
"""

import json
import logging
import boto3
from typing import Optional
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class SimulationSeeder:
    """
    Seeds a simulated AWS environment (moto/LocalStack) with
    both insecure and secure resources for testing CSPM rules.
    """

    def __init__(self, session: Optional[boto3.Session] = None, endpoint_url: Optional[str] = None, region: str = "us-east-1"):
        """
        Initialize the seeder.

        Args:
            session: boto3 Session (should be within a moto mock context)
            endpoint_url: Custom endpoint (e.g., http://localhost:4566 for LocalStack)
            region: AWS region to seed
        """
        self.region = region
        self.endpoint_url = endpoint_url
        if session:
            self.session = session
        else:
            self.session = boto3.Session(region_name=region)
        self.client_kwargs = {"region_name": region}
        if endpoint_url:
            self.client_kwargs["endpoint_url"] = endpoint_url

    def _client(self, service: str):
        """Create a boto3 client."""
        return self.session.client(service, **self.client_kwargs)

    def seed_all(self) -> dict:
        """
        Seed all services with both insecure and secure resources.

        Returns:
            Dictionary with created resource identifiers
        """
        results = {}
        results["s3"] = self.seed_s3()
        results["iam"] = self.seed_iam()
        results["ec2"] = self.seed_ec2()
        results["vpc"] = self.seed_vpc()
        results["cloudtrail"] = self.seed_cloudtrail()
        logger.info("Simulation seeding completed")
        return results

    # ==================== S3 ====================

    def seed_s3(self) -> dict:
        """Create S3 buckets: public, unencrypted, no versioning, no logging + secure counterparts."""
        s3 = self._client("s3")
        created = {"insecure": [], "secure": []}

        # Insecure: Public bucket via ACL
        try:
            bucket_name = "cspm-insecure-public-acl"
            s3.create_bucket(Bucket=bucket_name)
            s3.put_bucket_acl(
                Bucket=bucket_name,
                AccessControlPolicy={
                    "Grants": [
                        {
                            "Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                            "Permission": "READ",
                        }
                    ],
                    "Owner": s3.get_bucket_acl(Bucket=bucket_name)["Owner"],
                },
            )
            created["insecure"].append({"name": bucket_name, "issue": "public_acl"})
        except ClientError as e:
            logger.debug(f"Bucket may exist: {e}")

        # Insecure: Public bucket via policy
        try:
            bucket_name = "cspm-insecure-public-policy"
            s3.create_bucket(Bucket=bucket_name)
            policy = {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "PublicRead",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": f"arn:aws:s3:::{bucket_name}/*",
                    }
                ],
            }
            s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy))
            created["insecure"].append({"name": bucket_name, "issue": "public_policy"})
        except ClientError as e:
            logger.debug(f"Bucket may exist: {e}")

        # Insecure: No Block Public Access
        try:
            bucket_name = "cspm-insecure-no-block-public"
            s3.create_bucket(Bucket=bucket_name)
            # Don't set public access block - defaults to all false
            created["insecure"].append({"name": bucket_name, "issue": "no_block_public_access"})
        except ClientError as e:
            logger.debug(f"Bucket may exist: {e}")

        # Insecure: No default encryption
        try:
            bucket_name = "cspm-insecure-no-encryption"
            s3.create_bucket(Bucket=bucket_name)
            created["insecure"].append({"name": bucket_name, "issue": "no_encryption"})
        except ClientError as e:
            logger.debug(f"Bucket may exist: {e}")

        # Insecure: No versioning
        try:
            bucket_name = "cspm-insecure-no-versioning"
            s3.create_bucket(Bucket=bucket_name)
            created["insecure"].append({"name": bucket_name, "issue": "no_versioning"})
        except ClientError as e:
            logger.debug(f"Bucket may exist: {e}")

        # Insecure: No access logging
        try:
            bucket_name = "cspm-insecure-no-logging"
            s3.create_bucket(Bucket=bucket_name)
            created["insecure"].append({"name": bucket_name, "issue": "no_logging"})
        except ClientError as e:
            logger.debug(f"Bucket may exist: {e}")

        # Secure bucket: All best practices
        try:
            bucket_name = "cspm-secure-best-practices"
            s3.create_bucket(Bucket=bucket_name)
            # Block public access
            s3.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
            # Default encryption
            s3.put_bucket_encryption(
                Bucket=bucket_name,
                ServerSideEncryptionConfiguration={
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
                },
            )
            # Versioning
            s3.put_bucket_versioning(Bucket=bucket_name, VersioningConfiguration={"Status": "Enabled"})
            # Logging (to itself for demo)
            s3.put_bucket_logging(
                Bucket=bucket_name,
                BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": bucket_name, "TargetPrefix": "logs/"}},
            )
            created["secure"].append({"name": bucket_name, "issue": "none"})
        except ClientError as e:
            logger.debug(f"Bucket may exist: {e}")

        return created

    # ==================== IAM ====================

    def seed_iam(self) -> dict:
        """Create IAM users/policies: wildcard policies, no MFA, old keys, weak password policy + secure."""
        iam = self._client("iam")
        created = {"insecure": [], "secure": []}

        # Insecure: Policy with wildcard Action
        try:
            policy_doc = {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            }
            policy = iam.create_policy(
                PolicyName="CSPMInsecureWildcardAction",
                PolicyDocument=json.dumps(policy_doc),
                Description="Insecure policy with wildcard action for testing",
            )
            created["insecure"].append({"name": "CSPMInsecureWildcardAction", "issue": "wildcard_action", "arn": policy["Policy"]["Arn"]})
        except ClientError as e:
            if e.response["Error"]["Code"] != "EntityAlreadyExists":
                logger.debug(f"Policy create failed: {e}")

        # Insecure: Policy with wildcard Resource
        try:
            policy_doc = {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
            }
            policy = iam.create_policy(
                PolicyName="CSPMInsecureWildcardResource",
                PolicyDocument=json.dumps(policy_doc),
                Description="Insecure policy with wildcard resource for testing",
            )
            created["insecure"].append({"name": "CSPMInsecureWildcardResource", "issue": "wildcard_resource", "arn": policy["Policy"]["Arn"]})
        except ClientError as e:
            if e.response["Error"]["Code"] != "EntityAlreadyExists":
                logger.debug(f"Policy create failed: {e}")

        # Insecure: User without MFA (with console access)
        try:
            user = iam.create_user(UserName="cspm-insecure-no-mfa")
            iam.create_login_profile(UserName="cspm-insecure-no-mfa", Password="TempPass123!", PasswordResetRequired=True)
            # No MFA device
            created["insecure"].append({"name": "cspm-insecure-no-mfa", "issue": "no_mfa", "arn": user["User"]["Arn"]})
        except ClientError as e:
            if e.response["Error"]["Code"] != "EntityAlreadyExists":
                logger.debug(f"User create failed: {e}")

        # Insecure: User with old access key (simulated via tag since moto doesn't age keys)
        try:
            user = iam.create_user(UserName="cspm-insecure-old-key")
            key = iam.create_access_key(UserName="cspm-insecure-old-key")
            # Tag to indicate old key for testing
            iam.tag_user(UserName="cspm-insecure-old-key", Tags=[{"Key": "cspm_test", "Value": "old_key"}])
            created["insecure"].append({"name": "cspm-insecure-old-key", "issue": "old_key", "arn": user["User"]["Arn"], "access_key": key["AccessKey"]["AccessKeyId"]})
        except ClientError as e:
            if e.response["Error"]["Code"] != "EntityAlreadyExists":
                logger.debug(f"User create failed: {e}")

        # Insecure: Weak password policy
        try:
            iam.update_account_password_policy(
                MinimumPasswordLength=6,
                RequireUppercaseCharacters=False,
                RequireLowercaseCharacters=False,
                RequireNumbers=False,
                RequireSymbols=False,
                MaxPasswordAge=1,
                PasswordReusePrevention=1,
            )
            created["insecure"].append({"name": "password-policy", "issue": "weak_policy"})
        except ClientError as e:
            logger.debug(f"Password policy update failed: {e}")

        # Secure: User with MFA (virtual MFA simulated)
        try:
            user = iam.create_user(UserName="cspm-secure-with-mfa")
            iam.create_login_profile(UserName="cspm-secure-with-mfa", Password="SecurePass123!", PasswordResetRequired=True)
            # Note: moto doesn't fully support MFA devices, but we create the user
            created["secure"].append({"name": "cspm-secure-with-mfa", "issue": "none", "arn": user["User"]["Arn"]})
        except ClientError as e:
            if e.response["Error"]["Code"] != "EntityAlreadyExists":
                logger.debug(f"User create failed: {e}")

        # Secure: Strong password policy
        try:
            iam.update_account_password_policy(
                MinimumPasswordLength=14,
                RequireUppercaseCharacters=True,
                RequireLowercaseCharacters=True,
                RequireNumbers=True,
                RequireSymbols=True,
                MaxPasswordAge=90,
                PasswordReusePrevention=24,
            )
            created["secure"].append({"name": "password-policy", "issue": "none"})
        except ClientError as e:
            logger.debug(f"Password policy update failed: {e}")

        return created

    # ==================== EC2 ====================

    def seed_ec2(self) -> dict:
        """Create EC2 resources: open SGs, unencrypted volumes + secure."""
        ec2 = self._client("ec2")
        created = {"insecure": [], "secure": []}

        # Get default VPC
        vpcs = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])
        vpc_id = vpcs["Vpcs"][0]["VpcId"] if vpcs["Vpcs"] else None

        if not vpc_id:
            # Create a VPC
            vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
            vpc_id = vpc["Vpc"]["VpcId"]
            ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
            ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})

        # Insecure: SG open to world on SSH (22)
        try:
            sg = ec2.create_security_group(
                GroupName="cspm-insecure-ssh-open",
                Description="Insecure SG: SSH open to 0.0.0.0/0",
                VpcId=vpc_id,
            )
            sg_id = sg["GroupId"]
            ec2.authorize_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=[
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "SSH from anywhere"}],
                    }
                ],
            )
            created["insecure"].append({"name": "cspm-insecure-ssh-open", "issue": "ssh_open", "id": sg_id})
        except ClientError as e:
            if e.response["Error"]["Code"] != "InvalidGroup.Duplicate":
                logger.debug(f"SG create failed: {e}")

        # Insecure: SG open to world on RDP (3389)
        try:
            sg = ec2.create_security_group(
                GroupName="cspm-insecure-rdp-open",
                Description="Insecure SG: RDP open to 0.0.0.0/0",
                VpcId=vpc_id,
            )
            sg_id = sg["GroupId"]
            ec2.authorize_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=[
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 3389,
                        "ToPort": 3389,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "RDP from anywhere"}],
                    }
                ],
            )
            created["insecure"].append({"name": "cspm-insecure-rdp-open", "issue": "rdp_open", "id": sg_id})
        except ClientError as e:
            if e.response["Error"]["Code"] != "InvalidGroup.Duplicate":
                logger.debug(f"SG create failed: {e}")

        # Insecure: Default SG with inbound rules (modify default SG)
        try:
            default_sgs = ec2.describe_security_groups(
                Filters=[{"Name": "group-name", "Values": ["default"]}, {"Name": "vpc-id", "Values": [vpc_id]}]
            )
            if default_sgs["SecurityGroups"]:
                default_sg_id = default_sgs["SecurityGroups"][0]["GroupId"]
                # Add an inbound rule to default SG
                ec2.authorize_security_group_ingress(
                    GroupId=default_sg_id,
                    IpPermissions=[
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 80,
                            "ToPort": 80,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                )
                created["insecure"].append({"name": "default-sg", "issue": "default_sg_allows_traffic", "id": default_sg_id})
        except ClientError as e:
            logger.debug(f"Default SG modify failed: {e}")

        # Insecure: Unencrypted EBS volume
        try:
            # Get an AZ
            azs = ec2.describe_availability_zones()
            az = azs["AvailabilityZones"][0]["ZoneName"]
            volume = ec2.create_volume(
                AvailabilityZone=az,
                Size=10,
                Encrypted=False,
                TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": "cspm-insecure-unencrypted-volume"}]}],
            )
            created["insecure"].append({"name": "cspm-insecure-unencrypted-volume", "issue": "unencrypted_ebs", "id": volume["VolumeId"]})
        except ClientError as e:
            logger.debug(f"Volume create failed: {e}")

        # Secure: SG with restricted access
        try:
            sg = ec2.create_security_group(
                GroupName="cspm-secure-restricted",
                Description="Secure SG: SSH only from 10.0.0.0/8",
                VpcId=vpc_id,
            )
            sg_id = sg["GroupId"]
            ec2.authorize_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=[
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "10.0.0.0/8", "Description": "SSH from internal"}],
                    }
                ],
            )
            created["secure"].append({"name": "cspm-secure-restricted", "issue": "none", "id": sg_id})
        except ClientError as e:
            if e.response["Error"]["Code"] != "InvalidGroup.Duplicate":
                logger.debug(f"SG create failed: {e}")

        # Secure: Encrypted EBS volume
        try:
            azs = ec2.describe_availability_zones()
            az = azs["AvailabilityZones"][0]["ZoneName"]
            volume = ec2.create_volume(
                AvailabilityZone=az,
                Size=10,
                Encrypted=True,
                TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": "cspm-secure-encrypted-volume"}]}],
            )
            created["secure"].append({"name": "cspm-secure-encrypted-volume", "issue": "none", "id": volume["VolumeId"]})
        except ClientError as e:
            logger.debug(f"Volume create failed: {e}")

        return created

    # ==================== VPC ====================

    def seed_vpc(self) -> dict:
        """Create VPCs: without flow logs + with flow logs."""
        ec2 = self._client("ec2")
        created = {"insecure": [], "secure": []}

        # Insecure: VPC without flow logs
        try:
            vpc = ec2.create_vpc(CidrBlock="172.16.0.0/16")
            vpc_id = vpc["Vpc"]["VpcId"]
            ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": "Name", "Value": "cspm-insecure-no-flow-logs"}])
            created["insecure"].append({"name": "cspm-insecure-no-flow-logs", "issue": "no_flow_logs", "id": vpc_id})
        except ClientError as e:
            logger.debug(f"VPC create failed: {e}")

        # Secure: VPC with flow logs (requires CloudWatch Logs group and IAM role)
        # For moto simulation, we'll just create the VPC and note it should have flow logs
        try:
            vpc = ec2.create_vpc(CidrBlock="172.17.0.0/16")
            vpc_id = vpc["Vpc"]["VpcId"]
            ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": "Name", "Value": "cspm-secure-with-flow-logs"}])
            # Note: Full flow logs setup requires logs destination and role
            created["secure"].append({"name": "cspm-secure-with-flow-logs", "issue": "none", "id": vpc_id})
        except ClientError as e:
            logger.debug(f"VPC create failed: {e}")

        return created

    # ==================== CloudTrail ====================

    def seed_cloudtrail(self) -> dict:
        """Create CloudTrail: disabled, not multi-region, no validation + secure."""
        cloudtrail = self._client("cloudtrail")
        s3 = self._client("s3")
        created = {"insecure": [], "secure": []}

        # Create a bucket for CloudTrail logs
        log_bucket = "cspm-cloudtrail-logs"
        try:
            s3.create_bucket(Bucket=log_bucket)
        except ClientError:
            pass

        # Insecure: No CloudTrail (we just don't create one)
        # The absence of trails will be detected by the rule
        created["insecure"].append({"name": "none", "issue": "no_cloudtrail"})

        # Insecure: Single-region trail without log validation
        try:
            trail = cloudtrail.create_trail(
                Name="cspm-insecure-single-region",
                S3BucketName=log_bucket,
                IsMultiRegionTrail=False,
                EnableLogFileValidation=False,
            )
            cloudtrail.start_logging(Name=trail["TrailARN"])
            created["insecure"].append(
                {"name": "cspm-insecure-single-region", "issue": "single_region_no_validation", "arn": trail["TrailARN"]}
            )
        except ClientError as e:
            if e.response["Error"]["Code"] != "TrailAlreadyExists":
                logger.debug(f"Trail create failed: {e}")

        # Secure: Multi-region trail with log validation
        try:
            trail = cloudtrail.create_trail(
                Name="cspm-secure-multi-region",
                S3BucketName=log_bucket,
                IsMultiRegionTrail=True,
                EnableLogFileValidation=True,
            )
            cloudtrail.start_logging(Name=trail["TrailARN"])
            created["secure"].append({"name": "cspm-secure-multi-region", "issue": "none", "arn": trail["TrailARN"]})
        except ClientError as e:
            if e.response["Error"]["Code"] != "TrailAlreadyExists":
                logger.debug(f"Trail create failed: {e}")

        return created


def run_seeder(session: Optional[boto3.Session] = None, endpoint_url: Optional[str] = None, region: str = "us-east-1") -> dict:
    """
    Convenience function to run the full seeder.

    Args:
        session: boto3 Session (should be within a moto mock context)
        endpoint_url: Custom endpoint (e.g., for LocalStack)
        region: AWS region

    Returns:
        Dictionary with all created resources
    """
    seeder = SimulationSeeder(session=session, endpoint_url=endpoint_url, region=region)
    return seeder.seed_all()


if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    # Check for LocalStack endpoint
    endpoint = sys.argv[1] if len(sys.argv) > 1 else None

    print("Seeding simulated AWS environment...")
    results = run_seeder(endpoint_url=endpoint)

    for service, resources in results.items():
        print(f"\n{service.upper()}:")
        for category in ["insecure", "secure"]:
            if resources.get(category):
                print(f"  {category.capitalize()}:")
                for r in resources[category]:
                    print(f"    - {r.get('name', r.get('id', 'unknown'))}: {r.get('issue', 'none')}")

    print("\nSeeding complete!")