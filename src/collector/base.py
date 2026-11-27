"""
Abstract base classes for network device configuration collectors.

Defines the interface that all collectors (Netmiko, NAPALM) must implement.
"""

import asyncio
import socket
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class DeviceCredentials:
    """SSH connection credentials and device metadata for a network device."""

    hostname: str
    ip_address: str
    username: str
    password: str
    device_type: str
    platform: str
    ssh_port: int = 22
    enable_secret: str = ""
    timeout: int = 30
    session_timeout: int = 60


@dataclass
class CollectedConfig:
    """
    Structured configuration collected from a network device.

    Contains both a raw text representation and parsed structured data
    for each major configuration section.
    """

    raw_config: str
    hostname: str
    version: str
    collection_timestamp: str
    interfaces: Dict[str, Any] = field(default_factory=dict)
    # {name: {ip, mask, status, line_protocol, description, mtu}}
    routes: List[Dict[str, Any]] = field(default_factory=list)
    # [{network, prefix_len, next_hop, protocol, metric, interface}]
    vlans: Dict[str, Any] = field(default_factory=dict)
    # {vlan_id: {name, status, interfaces: []}}
    acls: Dict[str, Any] = field(default_factory=dict)
    # {acl_name: {type, entries: [{sequence, action, protocol, src, dst}]}}

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a dict suitable for JSONB storage."""
        return {
            "hostname": self.hostname,
            "version": self.version,
            "collection_timestamp": self.collection_timestamp,
            "interfaces": self.interfaces,
            "routes": self.routes,
            "vlans": self.vlans,
            "acls": self.acls,
        }


class CollectorError(Exception):
    """Base exception for collector errors."""


class ConnectivityError(CollectorError):
    """Raised when the collector cannot reach the device."""


class AuthenticationError(CollectorError):
    """Raised when SSH authentication fails."""


class CollectionTimeoutError(CollectorError):
    """Raised when a collection operation times out."""


class BaseCollector(ABC):
    """
    Abstract base class for network configuration collectors.

    Subclasses must implement the abstract methods to support specific
    SSH libraries (Netmiko, NAPALM, etc.).
    """

    def __init__(self, credentials: DeviceCredentials) -> None:
        self.credentials = credentials
        self._loop = asyncio.get_event_loop

    @abstractmethod
    async def collect_config(self) -> CollectedConfig:
        """
        Collect the full device configuration.

        Returns:
            CollectedConfig with all sections populated.

        Raises:
            ConnectivityError: If device is unreachable.
            AuthenticationError: If credentials are invalid.
            CollectionTimeoutError: If collection exceeds timeout.
        """
        ...

    @abstractmethod
    async def get_interfaces(self) -> Dict[str, Any]:
        """
        Collect interface configuration and status.

        Returns:
            Dict mapping interface name to {ip, mask, status, description, ...}
        """
        ...

    @abstractmethod
    async def get_routes(self) -> List[Dict[str, Any]]:
        """
        Collect the routing table.

        Returns:
            List of route dicts with keys: network, prefix_len, next_hop, protocol, metric
        """
        ...

    @abstractmethod
    async def get_vlans(self) -> Dict[str, Any]:
        """
        Collect VLAN database.

        Returns:
            Dict mapping VLAN ID string to {name, status, interfaces}
        """
        ...

    @abstractmethod
    async def get_acls(self) -> Dict[str, Any]:
        """
        Collect access control lists.

        Returns:
            Dict mapping ACL name to {type, entries: [...]}
        """
        ...

    async def test_connectivity(self) -> bool:
        """
        Test basic TCP connectivity to the device SSH port.

        Returns:
            True if the port is reachable, False otherwise.
        """
        loop = asyncio.get_event_loop()
        try:
            future = loop.run_in_executor(
                None,
                self._check_port,
                self.credentials.ip_address,
                self.credentials.ssh_port,
            )
            return await asyncio.wait_for(future, timeout=10.0)
        except (asyncio.TimeoutError, Exception):
            return False

    @staticmethod
    def _check_port(host: str, port: int) -> bool:
        """Synchronous TCP port check."""
        try:
            with socket.create_connection((host, port), timeout=5):
                return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False

    @staticmethod
    def _now_iso() -> str:
        """Return current UTC time as ISO 8601 string."""
        return datetime.now(timezone.utc).isoformat()
