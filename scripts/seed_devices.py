"""
Seed NetGuard database with the 10-device inventory from config/devices.yaml
and realistic baseline configuration snapshots.
"""

import asyncio
import sys
from pathlib import Path

import yaml
from rich.console import Console
from rich.table import Table
from sqlalchemy import select

# Ensure project root is on sys.path when invoked directly
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.db.session import AsyncSessionLocal, init_db  # noqa: E402
from src.models.audit import AuditLog  # noqa: E402
from src.models.configuration import ConfigurationSnapshot  # noqa: E402
from src.models.device import Device  # noqa: E402
from src.utils.checksum import compute_config_checksum  # noqa: E402
from src.utils.crypto import encrypt_credential  # noqa: E402

console = Console()


def _build_baseline_config(hostname: str, ip_address: str) -> tuple[dict, str]:
    """Generate a realistic baseline structured config and raw IOS text."""
    raw_config = (
        f"hostname {hostname}\n"
        "!\n"
        "interface Loopback0\n"
        f" description Management Loopback for {hostname}\n"
        f" ip address {ip_address} 255.255.255.255\n"
        "!\n"
        "interface GigabitEthernet0/0\n"
        " description Core Uplink Interface\n"
        " ip address 10.0.0.1 255.255.255.252\n"
        " no shutdown\n"
        "!\n"
        "ip route 0.0.0.0 0.0.0.0 10.0.0.2\n"
        "ip route 10.0.0.0 255.0.0.0 10.0.0.2\n"
        "!\n"
        "ip access-list extended MANAGEMENT-ACCESS\n"
        " 10 permit tcp 10.100.0.0 0.0.0.255 any eq 22\n"
        " 20 deny ip any any\n"
        "!\n"
        "end\n"
    )
    structured = {
        "hostname": hostname,
        "version": "15.2(4)M",
        "collection_timestamp": "2026-01-01T00:00:00+00:00",
        "interfaces": {
            "Loopback0": {
                "status": "up",
                "line_protocol": "up",
                "ip_address": ip_address,
                "mask": "255.255.255.255",
                "prefix_len": 32,
                "description": f"Management Loopback for {hostname}",
            },
            "GigabitEthernet0/0": {
                "status": "up",
                "line_protocol": "up",
                "ip_address": "10.0.0.1",
                "mask": "255.255.255.252",
                "prefix_len": 30,
                "description": "Core Uplink Interface",
            },
        },
        "routes": [
            {
                "network": "0.0.0.0",
                "prefix_len": 0,
                "next_hop": "10.0.0.2",
                "protocol": "static",
                "metric": 0,
            },
            {
                "network": "10.0.0.0",
                "prefix_len": 8,
                "next_hop": "10.0.0.2",
                "protocol": "static",
                "metric": 0,
            },
        ],
        "vlans": {
            "1": {"name": "default", "status": "active", "interfaces": []},
            "100": {"name": "management", "status": "active", "interfaces": []},
            "200": {"name": "servers", "status": "active", "interfaces": []},
            "300": {"name": "users", "status": "active", "interfaces": []},
        },
        "acls": {
            "MANAGEMENT-ACCESS": {
                "type": "extended",
                "entries": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "protocol": "tcp",
                        "src": "10.100.0.0/24",
                        "dst": "any",
                        "extra": "eq 22",
                    },
                    {
                        "sequence": 20,
                        "action": "deny",
                        "protocol": "ip",
                        "src": "any",
                        "dst": "any",
                        "extra": "",
                    },
                ],
            }
        },
    }
    return structured, raw_config


async def seed() -> None:
    """Load config/devices.yaml and seed devices + baseline snapshots."""
    await init_db()

    devices_file = PROJECT_ROOT / "config" / "devices.yaml"
    with open(devices_file, "r", encoding="utf-8") as f:
        inventory = yaml.safe_load(f) or {}

    device_entries = inventory.get("devices", [])
    summary_rows = []

    async with AsyncSessionLocal() as db:
        for entry in device_entries:
            hostname = entry["hostname"]
            existing = await db.execute(select(Device).where(Device.hostname == hostname))
            device = existing.scalar_one_or_none()

            if device is None:
                device = Device(
                    hostname=hostname,
                    ip_address=entry["ip_address"],
                    device_type=entry["device_type"],
                    vendor=entry["vendor"],
                    platform=entry["platform"],
                    ssh_port=entry.get("ssh_port", 22),
                    username=entry.get("username", "admin"),
                    password_encrypted=encrypt_credential("netguard-demo-pass"),
                    status="reachable",
                    is_active=True,
                )
                db.add(device)
                await db.flush()

                structured, raw_config = _build_baseline_config(hostname, entry["ip_address"])
                snapshot = ConfigurationSnapshot(
                    device_id=device.id,
                    snapshot_data=structured,
                    raw_config=raw_config,
                    is_baseline=True,
                    checksum=compute_config_checksum(raw_config),
                    collection_method="netmiko",
                )
                db.add(snapshot)
                db.add(
                    AuditLog(
                        device_id=device.id,
                        action="DEVICE_ADDED",
                        actor="seed_script",
                        details={"hostname": hostname, "baseline_seeded": True},
                    )
                )
                action_status = "Seeded"
            else:
                action_status = "Existing"

            summary_rows.append(
                (hostname, entry["ip_address"], entry["vendor"], entry["platform"], action_status)
            )

        await db.commit()

    table = Table(title="NetGuard Seeded Device Inventory")
    table.add_column("Hostname", style="cyan")
    table.add_column("IP Address", style="green")
    table.add_column("Vendor")
    table.add_column("Platform")
    table.add_column("Status", style="magenta")

    for row in summary_rows:
        table.add_row(*row)

    console.print(table)


if __name__ == "__main__":
    asyncio.run(seed())
