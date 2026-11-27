"""
Remediation plan generator.

Analyzes detected drift and generates ordered, executable IOS CLI commands
to restore the device to its baseline configuration, along with rollback commands.
"""

from typing import Any, Dict, List, Tuple

import structlog

from src.collector.base import CollectedConfig

logger = structlog.get_logger("netguard.remediation.planner")

# Command priority: lower number = executed first
PRIORITY_MANAGEMENT = 1
PRIORITY_ROUTING = 2
PRIORITY_ACL = 3
PRIORITY_VLAN = 4
PRIORITY_INTERFACE = 5


class RemediationPlanner:
    """
    Generates ordered CLI command sequences to fix detected configuration drift.

    Commands are generated in priority order: management, routing, ACLs,
    VLANs, then interface-level changes. Each command includes a matching
    rollback command to undo the change.
    """

    def generate_plan(
        self,
        drift_details: Dict[str, Any],
        baseline_config: CollectedConfig,
    ) -> Dict[str, Any]:
        """
        Generate a complete remediation plan from a drift report.

        Args:
            drift_details: The drift_details dict from a DriftReport.
            baseline_config: The baseline CollectedConfig to restore to.

        Returns:
            Dict with 'commands' and 'rollback_commands' lists.
        """
        commands: List[Dict[str, Any]] = []
        rollback_commands: List[Dict[str, Any]] = []

        # Process each drift section
        if "interfaces" in drift_details:
            intf_cmds, intf_rollback = self._generate_interface_commands(
                drift_details["interfaces"], baseline_config.interfaces
            )
            commands.extend(intf_cmds)
            rollback_commands.extend(intf_rollback)

        if "routes" in drift_details:
            route_cmds, route_rollback = self._generate_route_commands(
                drift_details["routes"], baseline_config.routes
            )
            commands.extend(route_cmds)
            rollback_commands.extend(route_rollback)

        if "acls" in drift_details:
            acl_cmds, acl_rollback = self._generate_acl_commands(
                drift_details["acls"], baseline_config.acls
            )
            commands.extend(acl_cmds)
            rollback_commands.extend(acl_rollback)

        if "vlans" in drift_details:
            vlan_cmds, vlan_rollback = self._generate_vlan_commands(
                drift_details["vlans"], baseline_config.vlans
            )
            commands.extend(vlan_cmds)
            rollback_commands.extend(vlan_rollback)

        # Sort by priority
        commands = self.prioritize_commands(commands)
        rollback_commands = list(reversed(self.prioritize_commands(rollback_commands)))

        return {
            "commands": commands,
            "rollback_commands": rollback_commands,
            "total_commands": len(commands),
            "sections_addressed": list(drift_details.keys()),
        }

    def _generate_interface_commands(
        self, interface_diff: Dict[str, Any], baseline_interfaces: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Generate IOS commands to restore interface configuration.

        Handles: IP address changes, interface status changes.
        """
        commands: List[Dict[str, Any]] = []
        rollback: List[Dict[str, Any]] = []
        diff_str = str(interface_diff)

        for intf_name, intf_data in baseline_interfaces.items():
            ip = intf_data.get("ip_address")
            mask = intf_data.get("mask")

            if ip and mask:
                # Generate interface IP restore command
                cmd = {
                    "priority": PRIORITY_INTERFACE,
                    "section": "interface",
                    "interface": intf_name,
                    "command": f"interface {intf_name}",
                    "sub_commands": [f"ip address {ip} {mask}"],
                    "description": f"Restore IP address on {intf_name} to {ip} {mask}",
                    "mode": "config-if",
                }
                commands.append(cmd)

                # Rollback: re-apply the same (we don't know what it changed to without more info)
                rollback.append(
                    {
                        "priority": PRIORITY_INTERFACE,
                        "section": "interface",
                        "interface": intf_name,
                        "command": f"interface {intf_name}",
                        "sub_commands": [f"no ip address {ip} {mask}"],
                        "description": f"Remove restored IP on {intf_name}",
                        "mode": "config-if",
                    }
                )

            # Restore 'no shutdown' for interfaces that should be up
            status = intf_data.get("status", "")
            if status == "up":
                cmd_no_shut = {
                    "priority": PRIORITY_INTERFACE,
                    "section": "interface",
                    "interface": intf_name,
                    "command": f"interface {intf_name}",
                    "sub_commands": ["no shutdown"],
                    "description": f"Bring up interface {intf_name}",
                    "mode": "config-if",
                }
                commands.append(cmd_no_shut)
                rollback.append(
                    {
                        "priority": PRIORITY_INTERFACE,
                        "section": "interface",
                        "interface": intf_name,
                        "command": f"interface {intf_name}",
                        "sub_commands": ["shutdown"],
                        "description": f"Rollback: shutdown {intf_name}",
                        "mode": "config-if",
                    }
                )

        return commands, rollback

    def _generate_route_commands(
        self, route_diff: Dict[str, Any], baseline_routes: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Generate IOS commands to restore routing table entries.

        Handles: missing static routes.
        """
        commands: List[Dict[str, Any]] = []
        rollback: List[Dict[str, Any]] = []

        # For routes that are in the baseline, generate 'ip route' commands
        for route in baseline_routes:
            network = route.get("network", "")
            prefix_len = route.get("prefix_len", 0)
            next_hop = route.get("next_hop", "")
            protocol = route.get("protocol", "")
            metric = route.get("metric", 0)

            # Only generate commands for static routes (can't add dynamic routes via CLI)
            if protocol not in ("static", "s", "S"):
                continue

            if not network or not next_hop:
                continue

            import ipaddress

            try:
                net = ipaddress.ip_network(f"{network}/{prefix_len}", strict=False)
                mask = str(net.netmask)
            except ValueError:
                continue

            metric_str = f" {metric}" if metric and metric != 0 else ""
            ip_route_cmd = f"ip route {network} {mask} {next_hop}{metric_str}"

            commands.append(
                {
                    "priority": PRIORITY_ROUTING,
                    "section": "routing",
                    "command": ip_route_cmd,
                    "sub_commands": [],
                    "description": f"Add missing route: {network}/{prefix_len} via {next_hop}",
                    "mode": "config",
                }
            )
            rollback.append(
                {
                    "priority": PRIORITY_ROUTING,
                    "section": "routing",
                    "command": f"no {ip_route_cmd}",
                    "sub_commands": [],
                    "description": f"Rollback: remove route {network}/{prefix_len}",
                    "mode": "config",
                }
            )

        return commands, rollback

    def _generate_acl_commands(
        self, acl_diff: Dict[str, Any], baseline_acls: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Generate IOS commands to restore ACL configuration.

        Handles: recreating ACLs from baseline, removing spurious entries.
        """
        commands: List[Dict[str, Any]] = []
        rollback: List[Dict[str, Any]] = []

        for acl_name, acl_data in baseline_acls.items():
            acl_type = acl_data.get("type", "extended")
            entries = acl_data.get("entries", [])

            if not entries:
                continue

            # Generate: ip access-list {type} {name} with all baseline entries
            type_keyword = "extended" if acl_type == "extended" else "standard"
            sub_cmds = []
            rollback_sub_cmds = []

            for entry in sorted(entries, key=lambda e: e.get("sequence", 0)):
                seq = entry.get("sequence", "")
                action = entry.get("action", "permit")
                protocol = entry.get("protocol", "ip")
                src = entry.get("src", "any")
                dst = entry.get("dst", "any")
                extra = entry.get("extra", "")

                if acl_type == "extended":
                    entry_line = f"{seq} {action} {protocol} {src} {dst}"
                    if extra:
                        entry_line += f" {extra}"
                else:
                    entry_line = f"{seq} {action} {src}"

                sub_cmds.append(entry_line)
                rollback_sub_cmds.append(f"no {seq}")

            commands.append(
                {
                    "priority": PRIORITY_ACL,
                    "section": "acl",
                    "acl_name": acl_name,
                    "command": f"ip access-list {type_keyword} {acl_name}",
                    "sub_commands": sub_cmds,
                    "description": f"Restore ACL '{acl_name}' to baseline configuration",
                    "mode": "config-nacl",
                }
            )
            rollback.append(
                {
                    "priority": PRIORITY_ACL,
                    "section": "acl",
                    "acl_name": acl_name,
                    "command": f"no ip access-list {type_keyword} {acl_name}",
                    "sub_commands": [],
                    "description": f"Rollback: remove ACL '{acl_name}'",
                    "mode": "config",
                }
            )

        return commands, rollback

    def _generate_vlan_commands(
        self, vlan_diff: Dict[str, Any], baseline_vlans: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Generate IOS commands to restore VLAN database.

        Handles: missing VLANs, incorrect VLAN names.
        """
        commands: List[Dict[str, Any]] = []
        rollback: List[Dict[str, Any]] = []

        for vlan_id, vlan_data in baseline_vlans.items():
            vlan_name = vlan_data.get("name", f"VLAN{vlan_id}")

            commands.append(
                {
                    "priority": PRIORITY_VLAN,
                    "section": "vlan",
                    "vlan_id": vlan_id,
                    "command": f"vlan {vlan_id}",
                    "sub_commands": [f"name {vlan_name}", "state active"],
                    "description": f"Restore VLAN {vlan_id} ({vlan_name})",
                    "mode": "config-vlan",
                }
            )
            rollback.append(
                {
                    "priority": PRIORITY_VLAN,
                    "section": "vlan",
                    "vlan_id": vlan_id,
                    "command": f"no vlan {vlan_id}",
                    "sub_commands": [],
                    "description": f"Rollback: remove VLAN {vlan_id}",
                    "mode": "config",
                }
            )

        return commands, rollback

    def prioritize_commands(self, commands: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Sort commands by priority field, then by section.

        Lower priority number = executed first.
        Within the same priority, group by section for logical ordering.
        """
        return sorted(
            commands,
            key=lambda c: (c.get("priority", 99), c.get("section", ""), c.get("command", "")),
        )
