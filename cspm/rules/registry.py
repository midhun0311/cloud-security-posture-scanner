"""
Rules Registry - Auto-registers and manages security rules.

Loads rule metadata from YAML and provides a decorator-based
registration system for rule implementations.
"""

import yaml
from pathlib import Path
from typing import Callable, Any
from dataclasses import dataclass, field
from abc import ABC, abstractmethod

from cspm.engine.models import Finding, Service, Severity


@dataclass
class RuleMetadata:
    """Metadata for a rule loaded from YAML configuration."""

    rule_id: str
    title: str
    severity: Severity
    service: Service
    cis_control: str
    description: str
    remediation: str


class Rule(ABC):
    """
    Base class for security rules.

    Each rule implements a check() method that takes a boto3 client
    and region, returning a list of Findings.
    """

    def __init__(self, metadata: RuleMetadata):
        self.metadata = metadata
        self.rule_id = metadata.rule_id
        self.title = metadata.title
        self.severity = metadata.severity
        self.service = metadata.service
        self.cis_control = metadata.cis_control
        self.remediation = metadata.remediation

    @abstractmethod
    def check(self, client: Any, region: str) -> list[Finding]:
        """
        Execute the rule check against the AWS service.

        Args:
            client: boto3 client for the service
            region: AWS region being scanned

        Returns:
            List of Finding objects (empty if no issues found)
        """
        pass


class RuleRegistry:
    """
    Registry for all security rules.

    Loads rule metadata from YAML and allows rule classes to be
    registered via decorator. Provides lookup by service.
    """

    def __init__(self, mappings_path: str | None = None):
        self._rules: dict[str, Rule] = {}
        self._metadata: dict[str, RuleMetadata] = {}
        self._mappings_path = mappings_path or self._default_mappings_path()
        self._load_metadata()

    def _default_mappings_path(self) -> str:
        """Get the default path to mappings.yaml."""
        return str(Path(__file__).parent / "mappings.yaml")

    def _load_metadata(self) -> None:
        """Load rule metadata from YAML file."""
        with open(self._mappings_path) as f:
            data = yaml.safe_load(f)

        for rule_data in data.get("rules", []):
            metadata = RuleMetadata(
                rule_id=rule_data["rule_id"],
                title=rule_data["title"],
                severity=Severity(rule_data["severity"]),
                service=Service(rule_data["service"]),
                cis_control=rule_data["cis_control"],
                description=rule_data["description"],
                remediation=rule_data["remediation"],
            )
            self._metadata[metadata.rule_id] = metadata

    def register(self, rule_class: type[Rule]) -> type[Rule]:
        """
        Decorator to register a rule implementation.

        Usage:
            @registry.register
            class MyRule(Rule):
                def check(self, client, region):
                    ...
        """
        # Create instance to get rule_id
        instance = rule_class(self._metadata.get(rule_class.__name__, None))
        if not instance.rule_id:
            # Try to find metadata by matching class name pattern
            for rid, meta in self._metadata.items():
                if rid.lower() in rule_class.__name__.lower():
                    instance = rule_class(meta)
                    break

        if instance.rule_id in self._rules:
            raise ValueError(f"Rule {instance.rule_id} already registered")

        self._rules[instance.rule_id] = instance
        return rule_class

    def get_rule(self, rule_id: str) -> Rule | None:
        """Get a rule by its ID."""
        return self._rules.get(rule_id)

    def get_rules_for_service(self, service: Service) -> list[Rule]:
        """Get all rules for a specific service."""
        return [r for r in self._rules.values() if r.service == service]

    def get_all_rules(self) -> list[Rule]:
        """Get all registered rules."""
        return list(self._rules.values())

    def get_rule_ids(self) -> list[str]:
        """Get all registered rule IDs."""
        return list(self._rules.keys())

    def load_metadata_for_rule(self, rule_id: str) -> RuleMetadata | None:
        """Get metadata for a rule ID (even if not implemented)."""
        return self._metadata.get(rule_id)

    def list_all_metadata(self) -> list[RuleMetadata]:
        """List all rule metadata from YAML."""
        return list(self._metadata.values())


# Global registry instance
registry = RuleRegistry()


def rule(rule_id: str) -> Callable[[type[Rule]], type[Rule]]:
    """
    Decorator to register a rule class with the global registry.

    Usage:
        @rule("S3_001")
        class S3PublicBucketRule(Rule):
            def check(self, client, region):
                ...
    """

    def decorator(cls: type[Rule]) -> type[Rule]:
        # Get metadata from registry
        metadata = registry._metadata.get(rule_id)
        if not metadata:
            raise ValueError(f"No metadata found for rule_id: {rule_id}")

        # Instantiate and register
        instance = cls(metadata)
        if rule_id in registry._rules:
            raise ValueError(f"Rule {rule_id} already registered")
        registry._rules[rule_id] = instance
        return cls

    return decorator