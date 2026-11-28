"""
IAM Security Rules

Checks for common IAM misconfigurations mapped to CIS AWS Foundations Benchmark.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any
from botocore.exceptions import ClientError

from cspm.rules.registry import Rule, rule
from cspm.engine.models import Finding, Severity, Service

logger = logging.getLogger(__name__)


@rule("IAM_001")
class IAMWildcardActionRule(Rule):
    """Check for IAM policies with wildcard (*) Action."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            # Check managed policies
            paginator = client.get_paginator("list_policies")
            for page in paginator.paginate(Scope="Local"):
                for policy in page.get("Policies", []):
                    policy_arn = policy["Arn"]
                    try:
                        version = client.get_policy_version(
                            PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"]
                        )
                        doc = version["PolicyVersion"]["Document"]
                        if self._has_wildcard_action(doc):
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.IAM,
                                    resource_id=policy_arn,
                                    region=region,
                                    evidence="Policy contains wildcard Action (*)",
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"policy_name": policy["PolicyName"]},
                                )
                            )
                    except ClientError as e:
                        logger.debug(f"Cannot check policy {policy_arn}: {e}")

            # Check inline user policies
            user_paginator = client.get_paginator("list_users")
            for page in user_paginator.paginate():
                for user in page.get("Users", []):
                    user_name = user["UserName"]
                    try:
                        inline_policies = client.list_user_policies(UserName=user_name)
                        for policy_name in inline_policies.get("PolicyNames", []):
                            policy_doc = client.get_user_policy(
                                UserName=user_name, PolicyName=policy_name
                            )["PolicyDocument"]
                            if self._has_wildcard_action(policy_doc):
                                findings.append(
                                    Finding(
                                        rule_id=self.rule_id,
                                        title=self.title,
                                        severity=self.severity,
                                        service=Service.IAM,
                                        resource_id=f"arn:aws:iam::{user['Arn'].split(':')[4]}:user/{user_name}",
                                        region=region,
                                        evidence=f"Inline policy {policy_name} contains wildcard Action (*)",
                                        cis_control=self.cis_control,
                                        remediation=self.remediation,
                                        metadata={"user_name": user_name, "policy_name": policy_name},
                                    )
                                )
                    except ClientError as e:
                        logger.debug(f"Cannot check inline policies for {user_name}: {e}")

        except ClientError as e:
            logger.warning(f"IAM list_policies failed in {region}: {e}")
        return findings

    def _has_wildcard_action(self, policy_doc: dict) -> bool:
        """Check if policy document has wildcard Action."""
        statements = policy_doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            action = stmt.get("Action", [])
            if isinstance(action, str):
                action = [action]
            if "*" in action:
                return True
        return False


@rule("IAM_002")
class IAMWildcardResourceRule(Rule):
    """Check for IAM policies with wildcard (*) Resource."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("list_policies")
            for page in paginator.paginate(Scope="Local"):
                for policy in page.get("Policies", []):
                    policy_arn = policy["Arn"]
                    try:
                        version = client.get_policy_version(
                            PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"]
                        )
                        doc = version["PolicyVersion"]["Document"]
                        if self._has_wildcard_resource(doc):
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.IAM,
                                    resource_id=policy_arn,
                                    region=region,
                                    evidence="Policy contains wildcard Resource (*)",
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"policy_name": policy["PolicyName"]},
                                )
                            )
                    except ClientError as e:
                        logger.debug(f"Cannot check policy {policy_arn}: {e}")

        except ClientError as e:
            logger.warning(f"IAM list_policies failed in {region}: {e}")
        return findings

    def _has_wildcard_resource(self, policy_doc: dict) -> bool:
        """Check if policy document has wildcard Resource."""
        statements = policy_doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            resource = stmt.get("Resource", [])
            if isinstance(resource, str):
                resource = [resource]
            if "*" in resource:
                # Allow wildcard for services that require it (e.g., S3 bucket policies)
                # But flag it for IAM identity policies
                if stmt.get("Effect") == "Allow":
                    return True
        return False


@rule("IAM_003")
class IAMUserWithoutMFARule(Rule):
    """Check for IAM users with console access but no MFA."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("list_users")
            for page in paginator.paginate():
                for user in page.get("Users", []):
                    user_name = user["UserName"]
                    # Check if user has console access (has login profile)
                    try:
                        client.get_login_profile(UserName=user_name)
                        has_console = True
                    except ClientError as e:
                        if e.response["Error"]["Code"] == "NoSuchEntity":
                            has_console = False
                        else:
                            logger.debug(f"Error checking login profile for {user_name}: {e}")
                            continue

                    if has_console:
                        # Check MFA devices
                        mfa_devices = client.list_mfa_devices(UserName=user_name)
                        if not mfa_devices.get("MFADevices"):
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.IAM,
                                    resource_id=user["Arn"],
                                    region=region,
                                    evidence=f"User {user_name} has console access but no MFA enabled",
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"user_name": user_name},
                                )
                            )
        except ClientError as e:
            logger.warning(f"IAM list_users failed in {region}: {e}")
        return findings


@rule("IAM_004")
class IAMRootWithoutMFARule(Rule):
    """Check if root account has MFA enabled."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            # Get account summary to check root MFA
            summary = client.get_account_summary()
            # AccountMFAEnabled is 1 if root has MFA
            if summary.get("SummaryMap", {}).get("AccountMFAEnabled", 0) == 0:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        service=Service.IAM,
                        resource_id="root",
                        region=region,
                        evidence="Root account does not have MFA enabled",
                        cis_control=self.cis_control,
                        remediation=self.remediation,
                        metadata={},
                    )
                )
        except ClientError as e:
            logger.warning(f"IAM get_account_summary failed in {region}: {e}")
        return findings


@rule("IAM_005")
class IAMRootAccessKeysRule(Rule):
    """Check if root account has active access keys."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            # Root access keys are listed under the account
            # We need to check credential report or try to list access keys for root
            # Since root doesn't have a user name, we check credential report
            try:
                client.generate_credential_report()
                # Wait a bit and get report
                import time

                time.sleep(1)
                report = client.get_credential_report()
                import csv
                import io

                content = report["Content"].decode("utf-8")
                reader = csv.DictReader(io.StringIO(content))
                for row in reader:
                    if row["user"] == "<root>":
                        if row["access_key_1_active"] == "true":
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.IAM,
                                    resource_id="root",
                                    region=region,
                                    evidence="Root account has active access key 1",
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"key_id": row["access_key_1_id"]},
                                )
                            )
                        if row["access_key_2_active"] == "true":
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.IAM,
                                    resource_id="root",
                                    region=region,
                                    evidence="Root account has active access key 2",
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"key_id": row["access_key_2_id"]},
                                )
                            )
            except ClientError as e:
                logger.debug(f"Cannot get credential report: {e}")
        except Exception as e:
            logger.warning(f"Root access key check failed in {region}: {e}")
        return findings


@rule("IAM_006")
class IAMAccessKeyAgeRule(Rule):
    """Check for IAM access keys older than 90 days."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            paginator = client.get_paginator("list_users")
            for page in paginator.paginate():
                for user in page.get("Users", []):
                    user_name = user["UserName"]
                    try:
                        keys = client.list_access_keys(UserName=user_name)
                        for key in keys.get("AccessKeyMetadata", []):
                            if key["Status"] == "Active":
                                create_date = key["CreateDate"]
                                if create_date.tzinfo is None:
                                    create_date = create_date.replace(tzinfo=timezone.utc)
                                age = (datetime.now(timezone.utc) - create_date).days
                                if age > 90:
                                    findings.append(
                                        Finding(
                                            rule_id=self.rule_id,
                                            title=self.title,
                                            severity=self.severity,
                                            service=Service.IAM,
                                            resource_id=key["AccessKeyId"],
                                            region=region,
                                            evidence=f"Access key {key['AccessKeyId']} for user {user_name} is {age} days old",
                                            cis_control=self.cis_control,
                                            remediation=self.remediation,
                                            metadata={"user_name": user_name, "age_days": age},
                                        )
                                    )
                    except ClientError as e:
                        logger.debug(f"Cannot check access keys for {user_name}: {e}")
        except ClientError as e:
            logger.warning(f"IAM list_users failed in {region}: {e}")
        return findings


@rule("IAM_007")
class IAMUnusedCredentialsRule(Rule):
    """Check for unused IAM credentials (password/keys) for 90+ days."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            client.generate_credential_report()
            import time

            time.sleep(1)
            report = client.get_credential_report()
            import csv
            import io

            content = report["Content"].decode("utf-8")
            reader = csv.DictReader(io.StringIO(content))
            for row in reader:
                user = row["user"]
                if user == "<root>":
                    continue

                # Check password last used
                pwd_last_used = row["password_last_used"]
                if pwd_last_used != "no_information" and pwd_last_used != "N/A":
                    try:
                        last_used = datetime.fromisoformat(pwd_last_used.replace("Z", "+00:00"))
                        age = (datetime.now(timezone.utc) - last_used).days
                        if age > 90:
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    title=self.title,
                                    severity=self.severity,
                                    service=Service.IAM,
                                    resource_id=f"user/{user}",
                                    region=region,
                                    evidence=f"User {user} password unused for {age} days",
                                    cis_control=self.cis_control,
                                    remediation=self.remediation,
                                    metadata={"user": user, "type": "password", "age_days": age},
                                )
                            )
                    except Exception:
                        pass

                # Check access key 1 last used
                for key_num in ["1", "2"]:
                    key_last_used = row[f"access_key_{key_num}_last_used"]
                    key_active = row[f"access_key_{key_num}_active"]
                    if key_active == "true" and key_last_used not in ["no_information", "N/A"]:
                        try:
                            last_used = datetime.fromisoformat(key_last_used.replace("Z", "+00:00"))
                            age = (datetime.now(timezone.utc) - last_used).days
                            if age > 90:
                                findings.append(
                                    Finding(
                                        rule_id=self.rule_id,
                                        title=self.title,
                                        severity=self.severity,
                                        service=Service.IAM,
                                        resource_id=row[f"access_key_{key_num}_id"],
                                        region=region,
                                        evidence=f"Access key {key_num} for user {user} unused for {age} days",
                                        cis_control=self.cis_control,
                                        remediation=self.remediation,
                                        metadata={"user": user, "key_number": key_num, "age_days": age},
                                    )
                                )
                        except Exception:
                            pass

        except ClientError as e:
            logger.warning(f"Credential report failed in {region}: {e}")
        return findings


@rule("IAM_008")
class IAMWeakPasswordPolicyRule(Rule):
    """Check for weak IAM password policy."""

    def check(self, client: Any, region: str) -> list[Finding]:
        findings = []
        try:
            policy = client.get_account_password_policy()
            pwd_policy = policy.get("PasswordPolicy", {})

            issues = []
            if pwd_policy.get("MinimumPasswordLength", 0) < 14:
                issues.append(f"Minimum length: {pwd_policy.get('MinimumPasswordLength', 0)} (< 14)")
            if not pwd_policy.get("RequireUppercaseCharacters", False):
                issues.append("No uppercase requirement")
            if not pwd_policy.get("RequireLowercaseCharacters", False):
                issues.append("No lowercase requirement")
            if not pwd_policy.get("RequireNumbers", False):
                issues.append("No numbers requirement")
            if not pwd_policy.get("RequireSymbols", False):
                issues.append("No symbols requirement")
            if pwd_policy.get("MaxPasswordAge", 0) == 0 or pwd_policy.get("MaxPasswordAge", 0) > 90:
                issues.append(f"Max age: {pwd_policy.get('MaxPasswordAge', 'none')} (> 90 or none)")
            if pwd_policy.get("PasswordReusePrevention", 0) < 24:
                issues.append(f"Reuse prevention: {pwd_policy.get('PasswordReusePrevention', 0)} (< 24)")

            if issues:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        service=Service.IAM,
                        resource_id="account-password-policy",
                        region=region,
                        evidence="; ".join(issues),
                        cis_control=self.cis_control,
                        remediation=self.remediation,
                        metadata={},
                    )
                )

        except ClientError as e:
            if e.response["Error"]["Code"] == "NoSuchEntity":
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        service=Service.IAM,
                        resource_id="account-password-policy",
                        region=region,
                        evidence="No password policy set (using AWS defaults)",
                        cis_control=self.cis_control,
                        remediation=self.remediation,
                        metadata={},
                    )
                )
            else:
                logger.warning(f"get_account_password_policy failed in {region}: {e}")
        return findings