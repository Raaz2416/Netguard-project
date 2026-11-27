"""
NAPALM-based configuration collector.

Uses the NAPALM multi-vendor network automation library to collect structured
device configuration. NAPALM provides a uniform API across vendors.
"""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List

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

logger = structlog.get_logger("netguard.collector.napalm")

_executor = ThreadPoolExecutor(max_workers=10, thread_name_prefix="napalm")

# Mapping from our platform names to NAPALM driver names
PLATFORM_TO_NAPALM = {
    "napalm_ios": "ios",
    "ios": "ios",
    "napalm_eos": "eos",
    "eos": "eos",
    "napalm_junos": "junos",
    "junos": "junos",
    "napalm_nxos": "nxos",
    "nxos": "nxos",
    "napalm_nxos_ssh": "nxos_ssh",
}


class NAPALMCollector(BaseCollector):
    """
    Configuration collector using the NAPALM library.

    NAPALM provides vendor-normalized getters for common network data.
    All blocking I/O runs in a thread pool executor.
    """

    def __init__(self, credentials: DeviceCredentials) -> None:
        super().__init__(credentials)
        driver_name = PLATFORM_TO_NAPALM.get(credentials.platform, "ios")
        self._driver_name = driver_name

    async def collect_config(self) -> CollectedConfig:
        """Collect full device configuration using NAPALM getters."""
        loop = asyncio.get_event_loop()
        try:
            result = await asyncio.wait_for(
                loop.run_in_executor(_executor, self._collect_sync),
                timeout=120.0,
            )
            return result
        except asyncio.TimeoutError:
            raise CollectionTimeoutError(
                f"NAPALM collection timed out for {self.credentials.hostname}"
            )

    def _collect_sync(self) -> CollectedConfig:
        """Synchronous NAPALM collection worker."""
        try:
            import napalm
        except ImportError:
            raise CollectorError("napalm is not installed. Run: pip install napalm")

        try:
            driver = napalm.get_network_driver(self._driver_name)
            device = driver(
                hostname=self.credentials.ip_address,
                username=self.credentials.username,
                password=self.credentials.password,
                optional_args={
                    "port": self.credentials.ssh_port,
                    "secret": self.credentials.enable_secret,
                    "timeout": self.credentials.timeout,
                },
            )
            device.open()
            try:
                facts = device.get_facts()
                raw_config = device.get_config(retrieve="running").get("running", "")
                interfaces_ip = device.get_interfaces_ip()
                interfaces_counters = device.get_interfaces()
                vlans = device.get_vlans() if hasattr(device, "get_vlans") else {}
                bgp_neighbors = (
                    device.get_bgp_neighbors()
                    if hasattr(device, "get_bgp_neighbors")
                    else {}
                )

                return CollectedConfig(
                    raw_config=raw_config,
                    hostname=facts.get("hostname", self.credentials.hostname),
                    version=facts.get("os_version", "unknown"),
                    collection_timestamp=self._now_iso(),
                    interfaces=self._map_interfaces(interfaces_ip, interfaces_counters),
                    routes=self._extract_routes(bgp_neighbors),
                    vlans=self._map_vlans(vlans),
                    acls={},  # NAPALM doesn't have a universal ACL getter
                )
            finally:
                device.close()

        except Exception as exc:
            exc_str = str(exc).lower()
            if "authentication" in exc_str or "auth" in exc_str:
                raise AuthenticationError(
                    f"NAPALM authentication failed for {self.credentials.hostname}: {exc}"
                )
            if "timeout" in exc_str or "timed out" in exc_str:
                raise CollectionTimeoutError(
                    f"NAPALM timeout for {self.credentials.hostname}: {exc}"
                )
            if "refused" in exc_str or "unreachable" in exc_str:
                raise ConnectivityError(
                    f"NAPALM cannot connect to {self.credentials.hostname}: {exc}"
                )
            raise CollectorError(f"NAPALM collection failed for {self.credentials.hostname}: {exc}")

    async def get_interfaces(self) -> Dict[str, Any]:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_executor, self._get_interfaces_sync)

    async def get_routes(self) -> List[Dict[str, Any]]:
        return []  # NAPALM route getter requires specific network destination

    async def get_vlans(self) -> Dict[str, Any]:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_executor, self._get_vlans_sync)

    async def get_acls(self) -> Dict[str, Any]:
        return {}  # No universal NAPALM ACL getter

    def _get_interfaces_sync(self) -> Dict[str, Any]:
        import napalm

        driver = napalm.get_network_driver(self._driver_name)
        with driver(
            hostname=self.credentials.ip_address,
            username=self.credentials.username,
            password=self.credentials.password,
        ) as device:
            ip_data = device.get_interfaces_ip()
            counters = device.get_interfaces()
            return self._map_interfaces(ip_data, counters)

    def _get_vlans_sync(self) -> Dict[str, Any]:
        import napalm

        driver = napalm.get_network_driver(self._driver_name)
        with driver(
            hostname=self.credentials.ip_address,
            username=self.credentials.username,
            password=self.credentials.password,
        ) as device:
            if hasattr(device, "get_vlans"):
                return self._map_vlans(device.get_vlans())
        return {}

    @staticmethod
    def _map_interfaces(
        interfaces_ip: Dict[str, Any], interfaces_counters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Map NAPALM interface data to our CollectedConfig.interfaces format."""
        import ipaddress

        result: Dict[str, Any] = {}
        for intf_name, counter_data in interfaces_counters.items():
            ip_data = interfaces_ip.get(intf_name, {})
            ipv4_data = ip_data.get("ipv4", {})
            ip_address = None
            mask = None
            prefix_len = None
            if ipv4_data:
                first_ip = next(iter(ipv4_data))
                prefix_len = ipv4_data[first_ip].get("prefix_length")
                ip_address = first_ip
                if prefix_len is not None:
                    network = ipaddress.ip_network(f"{first_ip}/{prefix_len}", strict=False)
                    mask = str(network.netmask)

            result[intf_name] = {
                "status": "up" if counter_data.get("is_up") else "down",
                "line_protocol": "up" if counter_data.get("is_up") else "down",
                "ip_address": ip_address,
                "mask": mask,
                "prefix_len": prefix_len,
                "description": counter_data.get("description", ""),
                "mtu": counter_data.get("mtu"),
                "speed": counter_data.get("speed"),
                "duplex": None,
            }
        return result

    @staticmethod
    def _map_vlans(napalm_vlans: Dict[str, Any]) -> Dict[str, Any]:
        """Map NAPALM vlan data to our vlans format."""
        result: Dict[str, Any] = {}
        for vlan_id, vlan_data in napalm_vlans.items():
            result[str(vlan_id)] = {
                "name": vlan_data.get("name", f"VLAN{vlan_id}"),
                "status": "active",
                "interfaces": vlan_data.get("interfaces", []),
            }
        return result

    @staticmethod
    def _extract_routes(bgp_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract BGP routes from NAPALM bgp_neighbors (limited)."""
        return []  # BGP neighbor data doesn't directly give routing table
