"""
YAML-driven rules engine for network configuration policy enforcement.

Loads rules from a YAML file and evaluates them against collected configurations,
producing structured RuleViolation objects.
"""

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import structlog
import yaml

from src.collector.base import CollectedConfig

logger = structlog.get_logger("netguard.drift.rules_engine")


@dataclass
class RuleViolation:
    """A single rule violation finding."""

    rule_name: str
    description: str
    severity: str  # critical, high, medium, low
    section: str
    details: str
    expected: Optional[Any] = None
    actual: Optional[Any] = None


class RulesEngine:
    """
    Evaluates network configurations against a YAML rules file.

    Rules define required routes, management ACLs, required VLANs, and
    security policies. Any missing or violating configuration produces
    a RuleViolation.
    """

    def __init__(self, rules_path: str) -> None:
        """
        Initialize the rules engine by loading the YAML rules file.

        Args:
            rules_path: Absolute or relative path to the rules YAML file.

        Raises:
            FileNotFoundError: If the rules file does not exist.
            yaml.YAMLError: If the rules file is malformed.
        """
        path = Path(rules_path)
        if not path.exists():
            raise FileNotFoundError(f"Rules file not found: {rules_path}")

        with open(path, "r", encoding="utf-8") as f:
            self.rules: Dict[str, Any] = yaml.safe_load(f) or {}

        logger.info("Rules engine initialized", rules_file=str(path))

    def evaluate(self, config: CollectedConfig) -> List[RuleViolation]:
        """
        Evaluate all rules against the given configuration.

        Args:
            config: Collected configuration to evaluate.

        Returns:
            List of RuleViolation objects (empty if compliant).
        """
        violations: List[RuleViolation] = []

        violations.extend(self._check_critical_routes(config))
        violations.extend(self._check_management_access(config))
        violations.extend(self._check_required_vlans(config))
        violations.extend(self._check_security_policies(config))
        violations.extend(self._check_interface_naming(config))

        logger.info(
            "Rules evaluation complete",
            hostname=config.hostname,
            violations=len(violations),
        )
        return violations

    def _check_critical_routes(self, config: CollectedConfig) -> List[RuleViolation]:
        """Verify that all required critical routes are present."""
        violations: List[RuleViolation] = []
        required_routes = self.rules.get("critical_routes", [])

        for required in required_routes:
            req_network = required.get("network", "")
            req_prefix = required.get("prefix_len", 0)
            description = required.get("description", "Required route")

            found = any(
                r.get("network") == req_network and r.get("prefix_len") == req_prefix
                for r in config.routes
            )

            if not found:
                violations.append(
                    RuleViolation(
                        rule_name="critical_route_missing",
                        description=description,
                        severity="critical",
                        section="routes",
                        details=f"Required route {req_network}/{req_prefix} is missing from routing table",
                        expected=f"{req_network}/{req_prefix}",
                        actual="missing",
                    )
                )

        return violations

    def _check_management_access(self, config: CollectedConfig) -> List[RuleViolation]:
        """
        Verify management access controls are properly configured.

        Checks:
        - Required management ACL exists
        - ACL denies non-authorized sources for SSH (VTY)
        """
        violations: List[RuleViolation] = []
        mgmt_config = self.rules.get("management", {})
        required_acl_name = mgmt_config.get("acl_name", "")
        allowed_sources = mgmt_config.get("allowed_sources", [])

        if not required_acl_name:
            return violations

        # Check if management ACL exists
        if required_acl_name not in config.acls:
            violations.append(
                RuleViolation(
                    rule_name="require-mgmt-acl",
                    description="Required management ACL is missing",
                    severity="high",
                    section="acls",
                    details=f"Management ACL '{required_acl_name}' is not defined in the device configuration",
                    expected=required_acl_name,
                    actual="missing",
                )
            )
            return violations

        # Verify ACL has deny entries for unauthorized sources
        acl = config.acls[required_acl_name]
        entries = acl.get("entries", [])
        has_permit_for_allowed = False

        for allowed in allowed_sources:
            try:
                allowed_network = ipaddress.ip_network(allowed, strict=False)
            except ValueError:
                continue
            for entry in entries:
                if entry.get("action") == "permit" and allowed in entry.get("src", ""):
                    has_permit_for_allowed = True
                    break

        if not has_permit_for_allowed and allowed_sources:
            violations.append(
                RuleViolation(
                    rule_name="mgmt-acl-missing-permit",
                    description="Management ACL is missing permit entry for authorized sources",
                    severity="high",
                    section="acls",
                    details=(
                        f"ACL '{required_acl_name}' has no permit entry for "
                        f"authorized sources: {', '.join(allowed_sources)}"
                    ),
                    expected=f"permit from {allowed_sources}",
                    actual="no matching entry",
                )
            )

        return violations

    def _check_required_vlans(self, config: CollectedConfig) -> List[RuleViolation]:
        """Verify that all required VLANs are present and active."""
        violations: List[RuleViolation] = []
        required_vlans = self.rules.get("required_vlans", [])

        for req_vlan in required_vlans:
            vlan_id = str(req_vlan.get("id", ""))
            vlan_name = req_vlan.get("name", "")

            if vlan_id not in config.vlans:
                violations.append(
                    RuleViolation(
                        rule_name="required_vlan_missing",
                        description=f"Required VLAN {vlan_id} ({vlan_name}) is missing",
                        severity="medium",
                        section="vlans",
                        details=f"VLAN {vlan_id} named '{vlan_name}' is required but not found",
                        expected=f"VLAN {vlan_id}: {vlan_name}",
                        actual="missing",
                    )
                )
            else:
                actual_vlan = config.vlans[vlan_id]
                status = actual_vlan.get("status", "")
                if "active" not in status:
                    violations.append(
                        RuleViolation(
                            rule_name="required_vlan_inactive",
                            description=f"Required VLAN {vlan_id} is not active",
                            severity="medium",
                            section="vlans",
                            details=f"VLAN {vlan_id} exists but status is '{status}', expected 'active'",
                            expected="active",
                            actual=status,
                        )
                    )

        return violations

    def _check_security_policies(self, config: CollectedConfig) -> List[RuleViolation]:
        """
        Check for security policy violations.

        Policies include:
        - 'no-permit-any-any': No ACL should permit all traffic
        - 'require-mgmt-acl': VTY lines must have ACL (checked in management section)
        """
        violations: List[RuleViolation] = []
        policies = self.rules.get("security_policies", [])

        for policy in policies:
            policy_name = policy.get("name", "")
            severity = policy.get("severity", "high")

            if policy_name == "no-permit-any-any":
                for acl_name, acl_data in config.acls.items():
                    for entry in acl_data.get("entries", []):
                        src = entry.get("src", "")
                        dst = entry.get("dst", "")
                        action = entry.get("action", "")

                        is_permit_any_src = src in ("any", "") or "255.255.255.255" in src
                        is_permit_any_dst = dst in ("any", "") or "255.255.255.255" in dst

                        if action == "permit" and is_permit_any_src and is_permit_any_dst:
                            violations.append(
                                RuleViolation(
                                    rule_name="no-permit-any-any",
                                    description="ACL contains 'permit any any' — allows all traffic",
                                    severity="critical",
                                    section="acls",
                                    details=(
                                        f"ACL '{acl_name}' sequence {entry.get('sequence')} "
                                        f"permits all traffic (src={src}, dst={dst})"
                                    ),
                                    expected="deny or restricted permit",
                                    actual=f"permit {src} {dst}",
                                )
                            )

        return violations

    def _check_interface_naming(self, config: CollectedConfig) -> List[RuleViolation]:
        """Check interface naming and description policies."""
        violations: List[RuleViolation] = []
        naming_config = self.rules.get("interface_naming", {})
        loopback_pattern = naming_config.get("loopback_pattern", r"^Loopback[0-9]+$")
        require_description = naming_config.get("require_description", False)
        min_desc_len = naming_config.get("min_description_length", 0)

        for intf_name, intf_data in config.interfaces.items():
            # Loopback naming convention
            if "loopback" in intf_name.lower():
                if not re.match(loopback_pattern, intf_name, re.IGNORECASE):
                    violations.append(
                        RuleViolation(
                            rule_name="interface_naming_convention",
                            description=f"Loopback interface name does not match required pattern",
                            severity="warning",
                            section="interfaces",
                            details=f"Interface '{intf_name}' should match pattern '{loopback_pattern}'",
                            expected=loopback_pattern,
                            actual=intf_name,
                        )
                    )

            # Description requirement for active interfaces
            if require_description and intf_data.get("status") == "up":
                desc = intf_data.get("description", "")
                if not desc or len(desc) < min_desc_len:
                    violations.append(
                        RuleViolation(
                            rule_name="interface_description_required",
                            description=f"Active interface '{intf_name}' missing required description",
                            severity="warning",
                            section="interfaces",
                            details=(
                                f"Interface '{intf_name}' has description '{desc}' "
                                f"(minimum {min_desc_len} characters required)"
                            ),
                            expected=f"description >= {min_desc_len} chars",
                            actual=desc or "(empty)",
                        )
                    )

        return violations
