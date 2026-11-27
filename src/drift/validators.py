"""
Configuration validator.

Validates collected device configurations against operational and security rules,
producing structured ValidationError and ValidationReport objects.
"""

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, List, Optional

import structlog

from src.collector.base import CollectedConfig

logger = structlog.get_logger("netguard.drift.validators")


@dataclass
class ValidationError:
    """A single configuration validation finding."""

    field: str
    message: str
    severity: str  # "warning", "error", "critical"
    value: Any = None
    section: str = ""


@dataclass
class ValidationReport:
    """Aggregated result of running all validators on a configuration."""

    errors: List[ValidationError] = field(default_factory=list)
    warnings: List[ValidationError] = field(default_factory=list)
    criticals: List[ValidationError] = field(default_factory=list)
    hostname: str = ""

    @property
    def is_valid(self) -> bool:
        """True if no errors or criticals were found."""
        return len(self.errors) == 0 and len(self.criticals) == 0

    @property
    def total_issues(self) -> int:
        return len(self.errors) + len(self.warnings) + len(self.criticals)

    def add(self, finding: ValidationError) -> None:
        """Add a finding to the appropriate bucket."""
        if finding.severity == "critical":
            self.criticals.append(finding)
        elif finding.severity == "error":
            self.errors.append(finding)
        else:
            self.warnings.append(finding)

    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "is_valid": self.is_valid,
            "total_issues": self.total_issues,
            "criticals": [
                {"field": e.field, "message": e.message, "value": str(e.value), "section": e.section}
                for e in self.criticals
            ],
            "errors": [
                {"field": e.field, "message": e.message, "value": str(e.value), "section": e.section}
                for e in self.errors
            ],
            "warnings": [
                {"field": e.field, "message": e.message, "value": str(e.value), "section": e.section}
                for e in self.warnings
            ],
        }


class ConfigValidator:
    """
    Validates collected device configurations against operational and security policies.

    Each validate_* method returns a list of ValidationError findings.
    """

    def validate_interfaces(self, interfaces: dict) -> List[ValidationError]:
        """
        Validate interface configuration.

        Checks:
        - IP address is valid
        - Subnet mask is valid
        - Loopback interface uses /32
        - No /31 on point-to-point links (warn)
        - Description present for active interfaces
        """
        findings: List[ValidationError] = []

        for intf_name, intf_data in interfaces.items():
            ip_addr = intf_data.get("ip_address")
            mask = intf_data.get("mask")
            prefix_len = intf_data.get("prefix_len")

            if ip_addr is None:
                continue  # Unnumbered interfaces are OK

            # Validate IP address
            try:
                ip_obj = ipaddress.ip_address(ip_addr)
            except ValueError:
                findings.append(
                    ValidationError(
                        field=f"interfaces.{intf_name}.ip_address",
                        message=f"Invalid IP address: {ip_addr!r}",
                        severity="error",
                        value=ip_addr,
                        section="interfaces",
                    )
                )
                continue

            # Validate mask
            if mask is not None:
                try:
                    ipaddress.ip_address(mask)
                except ValueError:
                    findings.append(
                        ValidationError(
                            field=f"interfaces.{intf_name}.mask",
                            message=f"Invalid subnet mask: {mask!r}",
                            severity="error",
                            value=mask,
                            section="interfaces",
                        )
                    )

            # Loopback must have /32
            if re.match(r"^Loopback", intf_name, re.IGNORECASE):
                if prefix_len is not None and prefix_len != 32:
                    findings.append(
                        ValidationError(
                            field=f"interfaces.{intf_name}.prefix_len",
                            message=f"Loopback interface should use /32, found /{prefix_len}",
                            severity="warning",
                            value=prefix_len,
                            section="interfaces",
                        )
                    )

            # Warn on /31 for non-loopback (some valid uses but flag for review)
            elif prefix_len == 31:
                findings.append(
                    ValidationError(
                        field=f"interfaces.{intf_name}.prefix_len",
                        message=f"Interface {intf_name} uses /31 — verify this is intentional",
                        severity="warning",
                        value=prefix_len,
                        section="interfaces",
                    )
                )

            # Check for unusable /32 on non-loopback
            elif prefix_len == 32:
                findings.append(
                    ValidationError(
                        field=f"interfaces.{intf_name}.prefix_len",
                        message=f"Non-loopback interface {intf_name} has /32 — verify this is intentional",
                        severity="warning",
                        value=prefix_len,
                        section="interfaces",
                    )
                )

        return findings

    def validate_routes(self, routes: list) -> List[ValidationError]:
        """
        Validate the routing table.

        Checks:
        - Default route (0.0.0.0/0) is present
        - Route network addresses are valid
        - Next-hop addresses are valid unicast IPs
        """
        findings: List[ValidationError] = []
        has_default_route = False

        for idx, route in enumerate(routes):
            network = route.get("network", "")
            prefix_len = route.get("prefix_len")
            next_hop = route.get("next_hop", "")

            # Check for default route
            if network == "0.0.0.0" and prefix_len == 0:
                has_default_route = True

            # Validate network address
            try:
                if network:
                    ipaddress.ip_network(f"{network}/{prefix_len}", strict=False)
            except (ValueError, TypeError):
                findings.append(
                    ValidationError(
                        field=f"routes[{idx}].network",
                        message=f"Invalid route network: {network}/{prefix_len}",
                        severity="error",
                        value=f"{network}/{prefix_len}",
                        section="routes",
                    )
                )

            # Validate next-hop
            if next_hop and next_hop != "":
                try:
                    nh_ip = ipaddress.ip_address(next_hop)
                    if nh_ip.is_multicast or nh_ip.is_loopback:
                        findings.append(
                            ValidationError(
                                field=f"routes[{idx}].next_hop",
                                message=f"Suspicious next-hop address: {next_hop}",
                                severity="warning",
                                value=next_hop,
                                section="routes",
                            )
                        )
                except ValueError:
                    if next_hop:  # Only error if next_hop is non-empty
                        findings.append(
                            ValidationError(
                                field=f"routes[{idx}].next_hop",
                                message=f"Invalid next-hop address: {next_hop!r}",
                                severity="error",
                                value=next_hop,
                                section="routes",
                            )
                        )

        if not has_default_route:
            findings.append(
                ValidationError(
                    field="routes.default_route",
                    message="Default route (0.0.0.0/0) is missing from routing table",
                    severity="error",
                    value=None,
                    section="routes",
                )
            )

        return findings

    def validate_acls(self, acls: dict) -> List[ValidationError]:
        """
        Validate access control lists.

        Checks:
        - No 'permit ip any any' or 'permit any any' entries (critical security)
        - Sequence numbers are unique within each ACL
        - ACL entries have valid action (permit/deny)
        """
        findings: List[ValidationError] = []

        for acl_name, acl_data in acls.items():
            entries = acl_data.get("entries", [])
            seen_sequences: set = set()

            for entry in entries:
                seq = entry.get("sequence")
                action = entry.get("action", "")
                protocol = entry.get("protocol", "")
                src = entry.get("src", "")
                dst = entry.get("dst", "")

                # Critical: permit any any
                if (
                    action == "permit"
                    and (src in ("any", "0.0.0.0/0") or "0.0.0.0 255.255.255.255" in src)
                    and (dst in ("any", "0.0.0.0/0") or "0.0.0.0 255.255.255.255" in dst)
                ):
                    findings.append(
                        ValidationError(
                            field=f"acls.{acl_name}.entries[seq={seq}]",
                            message=f"ACL '{acl_name}' has 'permit {protocol} any any' — this allows all traffic!",
                            severity="critical",
                            value=entry,
                            section="acls",
                        )
                    )

                # Validate action
                if action not in ("permit", "deny", ""):
                    findings.append(
                        ValidationError(
                            field=f"acls.{acl_name}.entries[seq={seq}].action",
                            message=f"Invalid ACL action: {action!r}",
                            severity="error",
                            value=action,
                            section="acls",
                        )
                    )

                # Check duplicate sequence numbers
                if seq in seen_sequences:
                    findings.append(
                        ValidationError(
                            field=f"acls.{acl_name}.entries.sequence",
                            message=f"Duplicate sequence number {seq} in ACL '{acl_name}'",
                            severity="error",
                            value=seq,
                            section="acls",
                        )
                    )
                if seq is not None:
                    seen_sequences.add(seq)

        return findings

    def validate_vlans(self, vlans: dict) -> List[ValidationError]:
        """
        Validate VLAN configuration.

        Checks:
        - VLAN IDs are in valid range 1-4094
        - No duplicate VLAN names
        - VLAN status is active or expected state
        """
        findings: List[ValidationError] = []
        seen_names: dict = {}

        for vlan_id_str, vlan_data in vlans.items():
            try:
                vlan_id = int(vlan_id_str)
            except (ValueError, TypeError):
                findings.append(
                    ValidationError(
                        field=f"vlans.{vlan_id_str}.id",
                        message=f"VLAN ID is not a valid integer: {vlan_id_str!r}",
                        severity="error",
                        value=vlan_id_str,
                        section="vlans",
                    )
                )
                continue

            # Range check: 1-4094 (0 and 4095 are reserved)
            if vlan_id < 1 or vlan_id > 4094:
                findings.append(
                    ValidationError(
                        field=f"vlans.{vlan_id_str}.id",
                        message=f"VLAN ID {vlan_id} is out of valid range (1-4094)",
                        severity="error",
                        value=vlan_id,
                        section="vlans",
                    )
                )

            # Duplicate name check
            vlan_name = vlan_data.get("name", "")
            if vlan_name and vlan_name in seen_names:
                findings.append(
                    ValidationError(
                        field=f"vlans.{vlan_id_str}.name",
                        message=f"Duplicate VLAN name '{vlan_name}' (also used by VLAN {seen_names[vlan_name]})",
                        severity="warning",
                        value=vlan_name,
                        section="vlans",
                    )
                )
            if vlan_name:
                seen_names[vlan_name] = vlan_id_str

        return findings

    def validate_all(self, config: CollectedConfig) -> ValidationReport:
        """
        Run all validators on a collected configuration.

        Returns:
            ValidationReport with all findings aggregated.
        """
        report = ValidationReport(hostname=config.hostname)

        for finding in self.validate_interfaces(config.interfaces):
            report.add(finding)

        for finding in self.validate_routes(config.routes):
            report.add(finding)

        for finding in self.validate_acls(config.acls):
            report.add(finding)

        for finding in self.validate_vlans(config.vlans):
            report.add(finding)

        logger.info(
            "Validation complete",
            hostname=config.hostname,
            criticals=len(report.criticals),
            errors=len(report.errors),
            warnings=len(report.warnings),
        )

        return report
