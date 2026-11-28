"""
CSPM Rules Package

All security rules organized by service.
"""

from cspm.rules.registry import Rule, RuleRegistry, RuleMetadata, registry, rule

# Import all rule modules to trigger registration
from cspm.rules import s3, iam, ec2_vpc, logging  # noqa: F401

__all__ = [
    "Rule",
    "RuleRegistry",
    "RuleMetadata",
    "registry",
    "rule",
]