"""
EC2 and VPC Security Rules

Checks for common EC2/VPC misconfigurations mapped to CIS AWS Foundations Benchmark.
"""

import logging
from typing import Any
from botocore.exceptions import ClientError

from cspm.rules.registry import Rule, rule
from cspm.engine.models import Finding, Severity, Service

logger = logging.getLogger(__name__)


@rule("EC2_001")
class EC2SecurityGroupSSHOpenRule(Rule):
    """Check for security groups open to 0.0.0.0/0 on port 22 (SSH)."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for sg in page.get("SecurityGroups", []):
                    sg_id = sg["GroupId"]
                    sg_name = sg.get("GroupName", "")
                    for rule in sg.get("IpPermissions", []):
                        if self._is_ssh_open_to_world(rule):
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.EC2,
                                    resource_id=sg_id,
                                    region=region,
                                    evidence=(
                                        f"Security group {sg_name} ({sg_id}) allows SSH (port 22) "
                                        f"from 0.0.0.0/0"
                                    ),
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"sg_name": sg_name, "sg_id": sg_id},
                                )
                            )
        except ClientError as e:
            logger.warning(f"EC2 describe_security_groups failed in {region}: {e}")
        return findings

    def _is_ssh_open_to_world(self, rule: dict) -> bool:
        """Check if rule allows port 22 from 0.0.0.0/0."""
        from_port = rule.get("FromPort")
        to_port = rule.get("ToPort")
        if from_port is None or to_port is None:
            return False
        if from_port <= 22 <= to_port:
            for ip_range in rule.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    return True
        return False


@rule("EC2_002")
class EC2SecurityGroupRDPOpenRule(Rule):
    """Check for security groups open to 0.0.0.0/0 on port 3389 (RDP)."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for sg in page.get("SecurityGroups", []):
                    sg_id = sg["GroupId"]
                    sg_name = sg.get("GroupName", "")
                    for rule in sg.get("IpPermissions", []):
                        if self._is_rdp_open_to_world(rule):
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.EC2,
                                    resource_id=sg_id,
                                    region=region,
                                    evidence=(
                                        f"Security group {sg_name} ({sg_id}) allows RDP (port 3389) "
                                        f"from 0.0.0.0/0"
                                    ),
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"sg_name": sg_name, "sg_id": sg_id},
                                )
                            )
        except ClientError as e:
            logger.warning(f"EC2 describe_security_groups failed in {region}: {e}")
        return findings

    def _is_rdp_open_to_world(self, rule: dict) -> bool:
        """Check if rule allows port 3389 from 0.0.0.0/0."""
        from_port = rule.get("FromPort")
        to_port = rule.get("ToPort")
        if from_port is None or to_port is None:
            return False
        if from_port <= 3389 <= to_port:
            for ip_range in rule.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    return True
        return False


@rule("EC2_003")
class EC2DefaultSecurityGroupRule(Rule):
    """Check for default security groups with inbound/outbound rules."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for sg in page.get("SecurityGroups", []):
                    if sg.get("GroupName") == "default":
                        sg_id = sg["GroupId"]
                        has_inbound = bool(sg.get("IpPermissions"))
                        has_outbound = bool(sg.get("IpPermissionsEgress"))

                        # Default SG should have no inbound rules and restricted outbound
                        if has_inbound or (has_outbound and self._allows_all_outbound(sg)):
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.EC2,
                                    resource_id=sg_id,
                                    region=region,
                                    evidence=(
                                        f"Default security group {sg_id} has "
                                        f"{'inbound rules' if has_inbound else ''}"
                                        f"{' and ' if has_inbound and has_outbound else ''}"
                                        f"{'unrestricted outbound' if has_outbound and self._allows_all_outbound(sg) else ''}"
                                    ),
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"sg_id": sg_id, "vpc_id": sg.get("VpcId")},
                                )
                            )
        except ClientError as e:
            logger.warning(f"EC2 describe_security_groups failed in {region}: {e}")
        return findings

    def _allows_all_outbound(self, sg: dict) -> bool:
        """Check if default SG allows all outbound traffic."""
        for rule in sg.get("IpPermissionsEgress", []):
            for ip_range in rule.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    return True
        return False


@rule("EC2_004")
class EC2UnencryptedEBSVolumeRule(Rule):
    """Check for unencrypted EBS volumes."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("describe_volumes")
            for page in paginator.paginate():
                for volume in page.get("Volumes", []):
                    if not volume.get("Encrypted", False):
                        vol_id = volume["VolumeId"]
                        findings.append(
                            Finding(
                                rule_id=self.rule_id,
                                title=self.title,
                                severity=self.severity,
                                service=Service.EC2,
                                resource_id=vol_id,
                                region=region,
                                evidence=f"EBS volume {vol_id} is not encrypted",
                                cis_control=self.cis_control,
                                remediation=self.remediation,
                                metadata={
                                    "volume_id": vol_id,
                                    "size_gb": volume.get("Size"),
                                    "availability_zone": volume.get("AvailabilityZone"),
                                    "state": volume.get("State"),
                                },
                            )
                        )
        except ClientError as e:
            logger.warning(f"EC2 describe_volumes failed in {region}: {e}")
        return findings


@rule("VPC_001")
class VPCFlowLogsDisabledRule(Rule):
    """Check for VPCs without flow logs enabled."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            # Get all VPCs
            vpcs = client.describe_vpcs()
            vpc_ids = [vpc["VpcId"] for vpc in vpcs.get("Vpcs", [])]

            # Get flow logs
            flow_logs = client.describe_flow_logs()
            logged_vpcs = set()
            for fl in flow_logs.get("FlowLogs", []):
                if fl.get("ResourceId") in vpc_ids and fl.get("FlowLogStatus") == "ACTIVE":
                    logged_vpcs.add(fl["ResourceId"])

            # Check each VPC
            for vpc_id in vpc_ids:
                if vpc_id not in logged_vpcs:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title=self.title,
                            severity=self.severity,
                            service=Service.EC2,
                            resource_id=vpc_id,
                            region=region,
                            evidence=f"VPC {vpc_id} does not have flow logs enabled",
                            cis_control=self.cis_control,
                            remediation=self.remediation,
                            metadata={"vpc_id": vpc_id},
                        )
                    )

        except ClientError as e:
            logger.warning(f"VPC describe_vpcs/flow_logs failed in {region}: {e}")
        return findings