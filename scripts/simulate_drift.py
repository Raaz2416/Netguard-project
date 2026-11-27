"""
Simulate a configuration drift event on a random active device.

Applies a random mutation (IP change, route removal, VLAN removal, or ACL change),
saves a new snapshot, runs DriftDetector, and prints the detected drift with Rich.
"""

import asyncio
import copy
import random
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from sqlalchemy import select

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.collector.base import CollectedConfig  # noqa: E402
from src.db.session import AsyncSessionLocal, init_db  # noqa: E402
from src.drift.detector import DriftDetector  # noqa: E402
from src.models.audit import AuditLog  # noqa: E402
from src.models.configuration import ConfigurationSnapshot  # noqa: E402
from src.models.device import Device  # noqa: E402
from src.models.drift import DriftReport, DriftStatus  # noqa: E402
from src.utils.checksum import compute_config_checksum  # noqa: E402

console = Console()


def _apply_random_drift(snap_data: dict) -> tuple[dict, str]:
    """Mutate a copy of snapshot_data with a random drift scenario."""
    mutated = copy.deepcopy(snap_data)
    scenario = random.choice(["ip_change", "route_removal", "vlan_removal", "acl_change"])

    if scenario == "ip_change":
        if "GigabitEthernet0/0" in mutated.get("interfaces", {}):
            mutated["interfaces"]["GigabitEthernet0/0"]["ip_address"] = "10.99.99.1"
    elif scenario == "route_removal":
        if mutated.get("routes"):
            mutated["routes"].pop(0)
    elif scenario == "vlan_removal":
        vlans = mutated.get("vlans", {})
        for vid in list(vlans.keys()):
            if vid != "1":
                del vlans[vid]
                break
    elif scenario == "acl_change":
        acls = mutated.get("acls", {})
        if "MANAGEMENT-ACCESS" in acls:
            acls["MANAGEMENT-ACCESS"]["entries"].append(
                {
                    "sequence": 99,
                    "action": "permit",
                    "protocol": "ip",
                    "src": "any",
                    "dst": "any",
                    "extra": "",
                }
            )

    return mutated, scenario


async def simulate() -> None:
    """Pick a random active device with a baseline and simulate drift."""
    await init_db()

    async with AsyncSessionLocal() as db:
        dev_res = await db.execute(select(Device).where(Device.is_active == True))  # noqa: E712
        devices = list(dev_res.scalars().all())
        if not devices:
            console.print("[red]No active devices found. Run scripts/seed_devices.py first.[/red]")
            return

        device = random.choice(devices)
        base_res = await db.execute(
            select(ConfigurationSnapshot)
            .where(
                ConfigurationSnapshot.device_id == device.id,
                ConfigurationSnapshot.is_baseline == True,  # noqa: E712
            )
            .limit(1)
        )
        baseline_snap = base_res.scalar_one_or_none()
        if not baseline_snap:
            console.print(f"[red]Device {device.hostname} has no baseline snapshot.[/red]")
            return

        mutated_data, scenario = _apply_random_drift(baseline_snap.snapshot_data)
        raw_mutated = baseline_snap.raw_config + f"\n! simulated drift: {scenario}\n"

        current_snap = ConfigurationSnapshot(
            device_id=device.id,
            snapshot_data=mutated_data,
            raw_config=raw_mutated,
            is_baseline=False,
            checksum=compute_config_checksum(raw_mutated),
            collection_method="netmiko",
        )
        db.add(current_snap)
        await db.flush()

        baseline_cfg = CollectedConfig(
            raw_config=baseline_snap.raw_config,
            hostname=baseline_snap.snapshot_data.get("hostname", device.hostname),
            version=baseline_snap.snapshot_data.get("version", "15.2"),
            collection_timestamp=baseline_snap.snapshot_data.get("collection_timestamp", ""),
            interfaces=baseline_snap.snapshot_data.get("interfaces", {}),
            routes=baseline_snap.snapshot_data.get("routes", []),
            vlans=baseline_snap.snapshot_data.get("vlans", {}),
            acls=baseline_snap.snapshot_data.get("acls", {}),
        )
        current_cfg = CollectedConfig(
            raw_config=raw_mutated,
            hostname=mutated_data.get("hostname", device.hostname),
            version=mutated_data.get("version", "15.2"),
            collection_timestamp=mutated_data.get("collection_timestamp", ""),
            interfaces=mutated_data.get("interfaces", {}),
            routes=mutated_data.get("routes", []),
            vlans=mutated_data.get("vlans", {}),
            acls=mutated_data.get("acls", {}),
        )

        detector = DriftDetector()
        diff = detector.compare_configs(baseline_cfg, current_cfg)
        severity = detector.calculate_severity(diff)
        summary = detector.generate_drift_summary(diff, baseline_cfg.hostname, current_cfg.hostname)

        report = DriftReport(
            device_id=device.id,
            baseline_snapshot_id=baseline_snap.id,
            current_snapshot_id=current_snap.id,
            drift_details=diff,
            drift_summary=summary,
            severity=severity,
            status=DriftStatus.detected,
            rules_violated=[],
        )
        db.add(report)
        db.add(
            AuditLog(
                device_id=device.id,
                action="DRIFT_DETECTED",
                actor="simulate_script",
                details={"scenario": scenario, "severity": severity.value},
            )
        )
        await db.commit()

        console.print(
            Panel(
                f"[bold]Device:[/bold] {device.hostname}\n"
                f"[bold]Scenario:[/bold] {scenario}\n"
                f"[bold]Severity:[/bold] {severity.value.upper()}\n\n"
                f"{summary}",
                title="Simulated Drift Detected",
                border_style="yellow",
            )
        )


if __name__ == "__main__":
    asyncio.run(simulate())
