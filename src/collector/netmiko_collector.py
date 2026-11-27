"""
Netmiko-based configuration collector.

Uses SSH to connect to network devices and collects structured configuration
by parsing CLI output from show commands.
"""

import asyncio
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

import structlog

from src.collector.base import (
    AuthenticationError,
    BaseCollector,
    CollectedConfig,
    CollectionTimeoutError,
    CollectorError,
    ConnectivityError,
    DeviceCredentials,
)

logger = structlog.get_logger("netguard.collector.netmiko")

# Thread pool for running blocking netmiko operations
_executor = ThreadPoolExecutor(max_workers=20, thread_name_prefix="netmiko")


class NetmikoCollector(BaseCollector):
    """
    Configuration collector using the Netmiko SSH library.

    Sends CLI show commands and parses text output into structured data.
    Runs all blocking I/O in a thread pool to remain async-compatible.
    """

    def __init__(self, credentials: DeviceCredentials) -> None:
        super().__init__(credentials)
        self._connection_params = {
            "device_type": credentials.device_type,
            "host": credentials.ip_address,
            "username": credentials.username,
            "password": credentials.password,
            "port": credentials.ssh_port,
            "secret": credentials.enable_secret or "",
            "timeout": credentials.timeout,
            "session_timeout": credentials.session_timeout,
            "fast_cli": False,
        }

    async def collect_config(self) -> CollectedConfig:
        """Collect full device configuration via SSH show commands."""
        loop = asyncio.get_event_loop()
        try:
            result = await asyncio.wait_for(
                loop.run_in_executor(_executor, self._collect_sync),
                timeout=120.0,
            )
            return result
        except asyncio.TimeoutError:
            raise CollectionTimeoutError(
                f"Collection timed out for {self.credentials.hostname}"
            )

    def _collect_sync(self) -> CollectedConfig:
        """Synchronous collection worker executed in thread pool."""
        try:
            from netmiko import ConnectHandler
            from netmiko.exceptions import (
                NetmikoAuthenticationException,
                NetmikoTimeoutException,
            )
        except ImportError:
            raise CollectorError("netmiko is not installed. Run: pip install netmiko")

        try:
            with ConnectHandler(**self._connection_params) as conn:
                if self.credentials.enable_secret:
                    conn.enable()

                raw_config = conn.send_command("show running-config")
                show_interfaces = conn.send_command("show interfaces")
                show_ip_route = conn.send_command("show ip route")
                show_vlan = conn.send_command("show vlan brief")
                show_acls = conn.send_command("show access-lists")
                show_version = conn.send_command("show version")

                hostname = self._parse_hostname(raw_config)
                version = self._parse_version(show_version)

                return CollectedConfig(
                    raw_config=raw_config,
                    hostname=hostname or self.credentials.hostname,
                    version=version,
                    collection_timestamp=self._now_iso(),
                    interfaces=self._parse_interfaces(show_interfaces),
                    routes=self._parse_routes(show_ip_route),
                    vlans=self._parse_vlans(show_vlan),
                    acls=self._parse_acls(show_acls),
                )

        except Exception as exc:
            exc_name = type(exc).__name__
            if "Authentication" in exc_name or "auth" in str(exc).lower():
                raise AuthenticationError(
                    f"Authentication failed for {self.credentials.hostname}: {exc}"
                )
            if "Timeout" in exc_name or "timed out" in str(exc).lower():
                raise CollectionTimeoutError(
                    f"SSH timeout for {self.credentials.hostname}: {exc}"
                )
            if "refused" in str(exc).lower() or "unreachable" in str(exc).lower():
                raise ConnectivityError(
                    f"Cannot connect to {self.credentials.hostname} ({self.credentials.ip_address}): {exc}"
                )
            raise CollectorError(f"Collection failed for {self.credentials.hostname}: {exc}")

    async def get_interfaces(self) -> Dict[str, Any]:
        """Collect and parse interface state."""
        loop = asyncio.get_event_loop()
        output = await loop.run_in_executor(
            _executor, self._run_command, "show interfaces"
        )
        return self._parse_interfaces(output)

    async def get_routes(self) -> List[Dict[str, Any]]:
        """Collect and parse routing table."""
        loop = asyncio.get_event_loop()
        output = await loop.run_in_executor(
            _executor, self._run_command, "show ip route"
        )
        return self._parse_routes(output)

    async def get_vlans(self) -> Dict[str, Any]:
        """Collect and parse VLAN database."""
        loop = asyncio.get_event_loop()
        output = await loop.run_in_executor(
            _executor, self._run_command, "show vlan brief"
        )
        return self._parse_vlans(output)

    async def get_acls(self) -> Dict[str, Any]:
        """Collect and parse access control lists."""
        loop = asyncio.get_event_loop()
        output = await loop.run_in_executor(
            _executor, self._run_command, "show access-lists"
        )
        return self._parse_acls(output)

    def _run_command(self, command: str) -> str:
        """Run a single show command synchronously."""
        try:
            from netmiko import ConnectHandler
        except ImportError:
            raise CollectorError("netmiko is not installed")
        with ConnectHandler(**self._connection_params) as conn:
            if self.credentials.enable_secret:
                conn.enable()
            return conn.send_command(command)

    # ── Parsing Methods ──────────────────────────────────────────────────────

    @staticmethod
    def _parse_hostname(raw_config: str) -> Optional[str]:
        """Extract hostname from running-config."""
        match = re.search(r"^hostname\s+(\S+)", raw_config, re.MULTILINE)
        return match.group(1) if match else None

    @staticmethod
    def _parse_version(show_version: str) -> str:
        """Extract IOS version string."""
        match = re.search(r"Cisco IOS.*?Version\s+([\d.()A-Za-z]+)", show_version)
        if match:
            return match.group(1)
        match = re.search(r"Version\s+([\d.()A-Za-z]+)", show_version)
        return match.group(1) if match else "unknown"

    @staticmethod
    def _parse_interfaces(output: str) -> Dict[str, Any]:
        """
        Parse 'show interfaces' output into a structured dict.

        Returns:
            {
                "GigabitEthernet0/0": {
                    "status": "up",
                    "line_protocol": "up",
                    "ip_address": "192.168.1.1",
                    "mask": "255.255.255.0",
                    "description": "WAN Link",
                    "mtu": 1500,
                    "speed": "1000Mb/s",
                    "duplex": "Full-duplex"
                }, ...
            }
        """
        interfaces: Dict[str, Any] = {}
        current_intf: Optional[str] = None

        # Regex patterns
        intf_header = re.compile(
            r"^(\S+(?:\s\S+)?) is (up|down|administratively down),\s+"
            r"line protocol is (up|down)"
        )
        ip_pattern = re.compile(r"Internet address is (\d+\.\d+\.\d+\.\d+)/(\d+)")
        desc_pattern = re.compile(r"Description:\s+(.+)")
        mtu_pattern = re.compile(r"MTU (\d+) bytes")
        speed_pattern = re.compile(r"(\d+(?:\.\d+)?[KMG]b/s)")
        duplex_pattern = re.compile(r"(Full|Half|Auto)-duplex")

        for line in output.splitlines():
            m = intf_header.match(line)
            if m:
                current_intf = m.group(1).strip()
                interfaces[current_intf] = {
                    "status": m.group(2),
                    "line_protocol": m.group(3),
                    "ip_address": None,
                    "mask": None,
                    "prefix_len": None,
                    "description": "",
                    "mtu": None,
                    "speed": None,
                    "duplex": None,
                }
                continue

            if current_intf is None:
                continue

            m = ip_pattern.search(line)
            if m:
                import ipaddress

                prefix_len = int(m.group(2))
                network = ipaddress.ip_network(f"{m.group(1)}/{prefix_len}", strict=False)
                interfaces[current_intf]["ip_address"] = m.group(1)
                interfaces[current_intf]["mask"] = str(network.netmask)
                interfaces[current_intf]["prefix_len"] = prefix_len
                continue

            m = desc_pattern.search(line)
            if m:
                interfaces[current_intf]["description"] = m.group(1).strip()
                continue

            m = mtu_pattern.search(line)
            if m:
                interfaces[current_intf]["mtu"] = int(m.group(1))

            m = speed_pattern.search(line)
            if m:
                interfaces[current_intf]["speed"] = m.group(1)

            m = duplex_pattern.search(line)
            if m:
                interfaces[current_intf]["duplex"] = m.group(1)

        return interfaces

    @staticmethod
    def _parse_routes(output: str) -> List[Dict[str, Any]]:
        """
        Parse 'show ip route' output into a list of route dicts.

        Returns:
            [{"network": "10.0.0.0", "prefix_len": 8, "next_hop": "192.168.1.1",
              "protocol": "static", "metric": 0, "interface": "Gi0/0"}, ...]
        """
        routes: List[Dict[str, Any]] = []

        # Protocol code mapping
        proto_map = {
            "S": "static",
            "C": "connected",
            "O": "ospf",
            "B": "bgp",
            "R": "rip",
            "E": "eigrp",
            "L": "local",
            "i": "isis",
        }

        # Pattern: "S  10.0.0.0/8 [1/0] via 192.168.1.1" or "C  10.0.0.0/8 is directly connected, Gi0/0"
        route_pattern = re.compile(
            r"^\s*([A-Za-z*]+)\s+"
            r"(\d+\.\d+\.\d+\.\d+)/(\d+)"
            r"(?:\s+\[(\d+)/(\d+)\])?"
            r"(?:\s+via\s+(\d+\.\d+\.\d+\.\d+))?"
            r"(?:.*?,\s+(\S+))?"
        )
        # Default route pattern
        default_pattern = re.compile(
            r"^\s*([A-Za-z*]+)\s+0\.0\.0\.0/0"
            r"(?:\s+\[(\d+)/(\d+)\])?"
            r"(?:\s+via\s+(\d+\.\d+\.\d+\.\d+))?"
        )

        for line in output.splitlines():
            m = default_pattern.match(line)
            if m:
                proto_code = m.group(1).lstrip("*").strip()
                routes.append(
                    {
                        "network": "0.0.0.0",
                        "prefix_len": 0,
                        "next_hop": m.group(4) or "",
                        "protocol": proto_map.get(proto_code, proto_code),
                        "metric": int(m.group(3)) if m.group(3) else 0,
                        "interface": "",
                    }
                )
                continue

            m = route_pattern.match(line)
            if m:
                proto_code = m.group(1).lstrip("*").strip()
                routes.append(
                    {
                        "network": m.group(2),
                        "prefix_len": int(m.group(3)),
                        "next_hop": m.group(6) or "",
                        "protocol": proto_map.get(proto_code, proto_code),
                        "metric": int(m.group(5)) if m.group(5) else 0,
                        "interface": m.group(7) or "",
                    }
                )

        return routes

    @staticmethod
    def _parse_vlans(output: str) -> Dict[str, Any]:
        """
        Parse 'show vlan brief' output.

        Returns:
            {"1": {"name": "default", "status": "active", "interfaces": ["Fa0/1", ...]}, ...}
        """
        vlans: Dict[str, Any] = {}

        # Pattern: "1    default                          active    Fa0/1, Fa0/2"
        vlan_pattern = re.compile(
            r"^(\d{1,4})\s+([\w-]+)\s+(active|act\/unsup|suspended|act\/lshut)\s*(.*)?$"
        )
        continuation_pattern = re.compile(r"^\s{20,}(.+)$")
        last_vlan_id: Optional[str] = None

        for line in output.splitlines():
            m = vlan_pattern.match(line)
            if m:
                vlan_id = m.group(1)
                interfaces_str = m.group(4).strip() if m.group(4) else ""
                interfaces = [i.strip() for i in interfaces_str.split(",") if i.strip()]
                vlans[vlan_id] = {
                    "name": m.group(2),
                    "status": m.group(3),
                    "interfaces": interfaces,
                }
                last_vlan_id = vlan_id
                continue

            m = continuation_pattern.match(line)
            if m and last_vlan_id and last_vlan_id in vlans:
                extra = [i.strip() for i in m.group(1).split(",") if i.strip()]
                vlans[last_vlan_id]["interfaces"].extend(extra)

        return vlans

    @staticmethod
    def _parse_acls(output: str) -> Dict[str, Any]:
        """
        Parse 'show access-lists' output.

        Returns:
            {
                "MANAGEMENT-ACCESS": {
                    "type": "extended",
                    "entries": [
                        {"sequence": 10, "action": "permit", "protocol": "tcp",
                         "src": "10.100.0.0/24", "dst": "any", "extra": "eq 22"},
                        ...
                    ]
                }, ...
            }
        """
        acls: Dict[str, Any] = {}
        current_acl: Optional[str] = None
        current_type: Optional[str] = None

        # ACL header patterns
        ext_header = re.compile(r"^Extended IP access list (.+)$")
        std_header = re.compile(r"^Standard IP access list (.+)$")
        # Entry pattern: "    10 permit tcp 10.100.0.0 0.0.0.255 any eq 22"
        entry_pattern = re.compile(
            r"^\s+(\d+)\s+(permit|deny)\s+(\w+)\s+(.+)$"
        )
        # Simple entry for standard ACLs: "    10 permit 10.0.0.0, wildcard bits 0.0.0.255"
        std_entry_pattern = re.compile(r"^\s+(\d+)\s+(permit|deny)\s+(.+)$")

        for line in output.splitlines():
            m = ext_header.match(line)
            if m:
                current_acl = m.group(1).strip()
                current_type = "extended"
                acls[current_acl] = {"type": "extended", "entries": []}
                continue

            m = std_header.match(line)
            if m:
                current_acl = m.group(1).strip()
                current_type = "standard"
                acls[current_acl] = {"type": "standard", "entries": []}
                continue

            if current_acl is None:
                continue

            m = entry_pattern.match(line)
            if m and current_type == "extended":
                parts = m.group(4).split()
                src = parts[0] if parts else "any"
                dst = parts[1] if len(parts) > 1 else "any"
                extra = " ".join(parts[2:]) if len(parts) > 2 else ""
                acls[current_acl]["entries"].append(
                    {
                        "sequence": int(m.group(1)),
                        "action": m.group(2),
                        "protocol": m.group(3),
                        "src": src,
                        "dst": dst,
                        "extra": extra,
                    }
                )
                continue

            m = std_entry_pattern.match(line)
            if m and current_type == "standard":
                acls[current_acl]["entries"].append(
                    {
                        "sequence": int(m.group(1)),
                        "action": m.group(2),
                        "protocol": "ip",
                        "src": m.group(3).strip(),
                        "dst": "any",
                        "extra": "",
                    }
                )

        return acls
