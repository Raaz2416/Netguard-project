"""
Configuration drift detector.

Uses DeepDiff to compare structured configuration snapshots and
produces categorized, human-readable drift reports.
"""

from typing import Any, Dict, List, Optional

import structlog
from deepdiff import DeepDiff

from src.collector.base import CollectedConfig
from src.models.drift import DriftSeverity

logger = structlog.get_logger("netguard.drift.detector")


class DriftDetector:
    """
    Detects configuration drift between a baseline and a current snapshot.

    Uses DeepDiff for structural comparison and applies severity rules
    based on the type and criticality of the detected changes.
    """

    def compare_configs(
        self,
        baseline: CollectedConfig,
        current: CollectedConfig,
    ) -> Dict[str, Any]:
        """
        Compare two CollectedConfig objects and return a categorized diff.

        Args:
            baseline: The reference configuration snapshot.
            current: The current configuration snapshot to compare against.

        Returns:
            Dict with keys: interfaces, routes, vlans, acls, hostname, version
            Each value is a DeepDiff result dict (or empty dict if no changes).
        """
        diff: Dict[str, Any] = {}

        # Compare each section independently
        sections = {
            "interfaces": (baseline.interfaces, current.interfaces),
            "routes": (baseline.routes, current.routes),
            "vlans": (baseline.vlans, current.vlans),
            "acls": (baseline.acls, current.acls),
        }

        for section, (base_data, curr_data) in sections.items():
            section_diff = DeepDiff(
                base_data,
                curr_data,
                ignore_order=True,
                report_repetition=True,
                view="text",
            )
            if section_diff:
                diff[section] = section_diff.to_dict()

        # Check metadata changes
        if baseline.hostname != current.hostname:
            diff["hostname"] = {
                "old": baseline.hostname,
                "new": current.hostname,
            }
        if baseline.version != current.version:
            diff["version"] = {
                "old": baseline.version,
                "new": current.version,
            }

        return diff

    def calculate_severity(self, diff: Dict[str, Any]) -> DriftSeverity:
        """
        Determine the severity of detected drift.

        Severity rules (highest wins):
        - critical: default route removed, management interface IP changed
        - high: any ACL changes, interface going down
        - medium: routing table changes (non-default), VLAN changes
        - low: description changes, speed/MTU changes, metric changes

        Args:
            diff: Categorized diff from compare_configs().

        Returns:
            DriftSeverity enum value.
        """
        if not diff:
            return DriftSeverity.low

        severity = DriftSeverity.low

        # Check route changes
        if "routes" in diff:
            route_diff = diff["routes"]
            # Promote to medium for any route change
            severity = max(severity, DriftSeverity.medium, key=self._severity_rank)

            # Check if default route was removed
            route_diff_str = str(route_diff)
            if "0.0.0.0" in route_diff_str and (
                "removed" in route_diff_str or "iterable_item_removed" in route_diff_str
            ):
                severity = DriftSeverity.critical
                logger.warning("Critical: default route removed")

        # Check ACL changes — always high or above
        if "acls" in diff:
            severity = max(severity, DriftSeverity.high, key=self._severity_rank)

        # Check interface changes
        if "interfaces" in diff:
            intf_diff = diff["interfaces"]
            intf_diff_str = str(intf_diff)

            # Interface going down
            if "'down'" in intf_diff_str or '"down"' in intf_diff_str:
                severity = max(severity, DriftSeverity.high, key=self._severity_rank)

            # Management interface IP change (loopback or Mgmt)
            if any(kw in intf_diff_str for kw in ("Loopback0", "Mgmt", "Management")):
                if "ip_address" in intf_diff_str:
                    severity = DriftSeverity.critical
                    logger.warning("Critical: management interface IP changed")

            # Promote to medium for any interface change
            if severity == DriftSeverity.low:
                # Only description or MTU changes -> low
                is_only_desc_or_mtu = all(
                    kw in intf_diff_str
                    for kw in ("description", "mtu")
                    if kw in intf_diff_str
                ) and "ip_address" not in intf_diff_str
                if not is_only_desc_or_mtu:
                    severity = DriftSeverity.medium

        # Check VLAN changes
        if "vlans" in diff:
            severity = max(severity, DriftSeverity.medium, key=self._severity_rank)

        return severity

    def generate_drift_summary(
        self, diff: Dict[str, Any], baseline_hostname: str, current_hostname: str
    ) -> str:
        """
        Generate a human-readable summary of the drift.

        Args:
            diff: Categorized diff from compare_configs().
            baseline_hostname: Hostname in baseline snapshot.
            current_hostname: Hostname in current snapshot.

        Returns:
            Multi-line string description of the changes.
        """
        lines: List[str] = []

        if not diff:
            return "No configuration drift detected."

        lines.append(f"Configuration drift detected on {current_hostname}:")

        if "interfaces" in diff:
            changes = self._categorize_interface_changes(diff["interfaces"])
            if changes:
                lines.append(f"\nInterface changes ({len(changes)}):")
                for change in changes:
                    lines.append(f"  - {change}")

        if "routes" in diff:
            route_changes = self._describe_route_changes(diff["routes"])
            if route_changes:
                lines.append(f"\nRouting changes ({len(route_changes)}):")
                for change in route_changes:
                    lines.append(f"  - {change}")

        if "acls" in diff:
            acl_changes = self._describe_acl_changes(diff["acls"])
            if acl_changes:
                lines.append(f"\nACL changes ({len(acl_changes)}):")
                for change in acl_changes:
                    lines.append(f"  - {change}")

        if "vlans" in diff:
            vlan_changes = self._describe_vlan_changes(diff["vlans"])
            if vlan_changes:
                lines.append(f"\nVLAN changes ({len(vlan_changes)}):")
                for change in vlan_changes:
                    lines.append(f"  - {change}")

        if "hostname" in diff:
            lines.append(
                f"\nHostname changed: {diff['hostname']['old']} -> {diff['hostname']['new']}"
            )

        if "version" in diff:
            lines.append(
                f"\nIOS version changed: {diff['version']['old']} -> {diff['version']['new']}"
            )

        return "\n".join(lines)

    def generate_drift_report(
        self,
        device_id: int,
        baseline_id: int,
        current_id: int,
        diff: Dict[str, Any],
        severity: DriftSeverity,
        baseline_config: Optional[CollectedConfig] = None,
        current_config: Optional[CollectedConfig] = None,
    ) -> Dict[str, Any]:
        """
        Build a complete drift report dict ready for DB insertion.

        Args:
            device_id: ID of the device.
            baseline_id: ID of the baseline snapshot.
            current_id: ID of the current snapshot.
            diff: Categorized diff from compare_configs().
            severity: Computed severity.
            baseline_config: Optional CollectedConfig for summary generation.
            current_config: Optional CollectedConfig for summary generation.

        Returns:
            Dict matching DriftReport model fields.
        """
        hostname = (
            current_config.hostname
            if current_config
            else f"device_id={device_id}"
        )
        baseline_hostname = (
            baseline_config.hostname
            if baseline_config
            else f"device_id={device_id}"
        )

        summary = self.generate_drift_summary(diff, baseline_hostname, hostname)
        sections_changed = list(diff.keys())

        return {
            "device_id": device_id,
            "baseline_snapshot_id": baseline_id,
            "current_snapshot_id": current_id,
            "drift_details": diff,
            "drift_summary": summary,
            "severity": severity,
            "rules_violated": [],  # filled by rules engine
            "sections_changed": sections_changed,
        }

    def _categorize_interface_changes(self, interface_diff: Dict[str, Any]) -> List[str]:
        """Return list of human-readable interface change descriptions."""
        changes: List[str] = []
        diff_str = str(interface_diff)

        # Parse DeepDiff output keys for meaningful descriptions
        for key, value in interface_diff.items():
            if "type_changes" in key or "values_changed" in key:
                if isinstance(value, dict):
                    for path, change in value.items():
                        old_val = change.get("old_value") if isinstance(change, dict) else "?"
                        new_val = change.get("new_value") if isinstance(change, dict) else "?"
                        changes.append(f"Changed '{path}': {old_val!r} -> {new_val!r}")
            elif "dictionary_item_added" in key:
                for path in (value if isinstance(value, (list, set)) else [value]):
                    changes.append(f"Added interface: {path}")
            elif "dictionary_item_removed" in key:
                for path in (value if isinstance(value, (list, set)) else [value]):
                    changes.append(f"Removed interface: {path}")

        if not changes and diff_str:
            changes.append("Interface configuration changed (see drift_details for specifics)")

        return changes

    def _describe_route_changes(self, route_diff: Dict[str, Any]) -> List[str]:
        """Return human-readable descriptions of route changes."""
        changes: List[str] = []
        for key, value in route_diff.items():
            if "added" in key:
                changes.append(f"Route(s) added: {value}")
            elif "removed" in key:
                changes.append(f"Route(s) removed: {value}")
            elif "changed" in key:
                changes.append(f"Route(s) changed: {value}")
        if not changes:
            changes.append("Routing table changed (see drift_details)")
        return changes

    def _describe_acl_changes(self, acl_diff: Dict[str, Any]) -> List[str]:
        """Return human-readable descriptions of ACL changes."""
        changes: List[str] = []
        for key, value in acl_diff.items():
            if "added" in key:
                changes.append(f"ACL entry/list added: {value}")
            elif "removed" in key:
                changes.append(f"ACL entry/list removed: {value}")
            elif "changed" in key:
                changes.append(f"ACL entry changed: {value}")
        if not changes:
            changes.append("ACL configuration changed (see drift_details)")
        return changes

    def _describe_vlan_changes(self, vlan_diff: Dict[str, Any]) -> List[str]:
        """Return human-readable descriptions of VLAN changes."""
        changes: List[str] = []
        for key, value in vlan_diff.items():
            if "added" in key:
                changes.append(f"VLAN added: {value}")
            elif "removed" in key:
                changes.append(f"VLAN removed: {value}")
            elif "changed" in key:
                changes.append(f"VLAN changed: {value}")
        if not changes:
            changes.append("VLAN database changed (see drift_details)")
        return changes

    @staticmethod
    def _severity_rank(s: DriftSeverity) -> int:
        """Return numeric rank for severity comparison."""
        return {
            DriftSeverity.low: 0,
            DriftSeverity.medium: 1,
            DriftSeverity.high: 2,
            DriftSeverity.critical: 3,
        }[s]
