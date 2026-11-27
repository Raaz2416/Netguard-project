"""
Collector factory.

Selects the appropriate collector implementation based on device platform.
"""

from src.collector.base import BaseCollector, DeviceCredentials
from src.collector.napalm_collector import PLATFORM_TO_NAPALM, NAPALMCollector
from src.collector.netmiko_collector import NetmikoCollector

# Platforms that should use NAPALM (they have good NAPALM driver support)
NAPALM_PLATFORMS = set(PLATFORM_TO_NAPALM.keys())


def get_collector(
    hostname: str,
    ip_address: str,
    device_type: str,
    platform: str,
    username: str,
    password: str,
    ssh_port: int = 22,
    enable_secret: str = "",
) -> BaseCollector:
    """
    Factory function that returns the appropriate collector for a device.

    Devices with well-supported NAPALM drivers use NAPALMCollector.
    All others fall back to NetmikoCollector.

    Args:
        hostname: Device hostname (for logging/identification).
        ip_address: Management IP address.
        device_type: Netmiko device_type string (e.g., 'cisco_ios').
        platform: Platform identifier (e.g., 'ios', 'junos', 'eos').
        username: SSH username.
        password: SSH password.
        ssh_port: SSH port (default 22).
        enable_secret: Enable/privileged password (Cisco).

    Returns:
        A BaseCollector subclass instance ready for use.
    """
    creds = DeviceCredentials(
        hostname=hostname,
        ip_address=ip_address,
        username=username,
        password=password,
        device_type=device_type,
        platform=platform,
        ssh_port=ssh_port,
        enable_secret=enable_secret,
    )

    if platform in NAPALM_PLATFORMS:
        return NAPALMCollector(creds)

    return NetmikoCollector(creds)
