"""
Configuration snapshot API endpoints.
"""

from typing import List, Optional
import time

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.audit import AuditLog
from src.models.configuration import ConfigurationSnapshot
from src.models.device import Device
from src.schemas.snapshot import DiffResult, SnapshotRead

logger = structlog.get_logger("netguard.api.snapshots")
router = APIRouter()


@router.get("", response_model=List[SnapshotRead], summary="List snapshots")
async def list_snapshots(
    device_id: Optional[int] = Query(default=None),
    is_baseline: Optional[bool] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> List[ConfigurationSnapshot]:
    """List configuration snapshots with optional filtering."""
    stmt = select(ConfigurationSnapshot)
    if device_id is not None:
        stmt = stmt.where(ConfigurationSnapshot.device_id == device_id)
    if is_baseline is not None:
        stmt = stmt.where(ConfigurationSnapshot.is_baseline == is_baseline)
    stmt = stmt.order_by(ConfigurationSnapshot.collected_at.desc()).offset(offset).limit(limit)
    result = await db.execute(stmt)
    return list(result.scalars().all())


@router.get("/{snapshot_id}", response_model=SnapshotRead, summary="Get snapshot")
async def get_snapshot(
    snapshot_id: int,
    db: AsyncSession = Depends(get_db),
) -> ConfigurationSnapshot:
    """Retrieve a single snapshot by ID."""
    result = await db.execute(
        select(ConfigurationSnapshot).where(ConfigurationSnapshot.id == snapshot_id)
    )
    snapshot = result.scalar_one_or_none()
    if not snapshot:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Snapshot {snapshot_id} not found",
        )
    return snapshot


@router.post("/collect/{device_id}", response_model=SnapshotRead, summary="Manual snapshot collection")
async def collect_snapshot(
    device_id: int,
    db: AsyncSession = Depends(get_db),
) -> ConfigurationSnapshot:
    """Trigger manual configuration collection for a device."""
    from src.collector.collector_factory import get_collector
    from src.utils.checksum import compute_config_checksum
    from src.utils.crypto import decrypt_credential

    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"Device {device_id} not found"
        )

    try:
        password = decrypt_credential(device.password_encrypted) if device.password_encrypted else ""
        enable_secret = (
            decrypt_credential(device.enable_secret_encrypted)
            if device.enable_secret_encrypted
            else ""
        )
        collector = get_collector(
            hostname=device.hostname,
            ip_address=device.ip_address,
            device_type=device.device_type,
            platform=device.platform,
            username=device.username,
            password=password,
            ssh_port=device.ssh_port,
            enable_secret=enable_secret,
        )
        config = await collector.collect_config()
        checksum = compute_config_checksum(config.raw_config)

        snapshot = ConfigurationSnapshot(
            device_id=device.id,
            snapshot_data=config.to_dict(),
            raw_config=config.raw_config,
            is_baseline=False,
            checksum=checksum,
            collection_method="netmiko",
        )
        db.add(snapshot)
        await db.commit()
        await db.refresh(snapshot)
        return snapshot

    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Collection failed: {exc}",
        )


@router.get("/{snapshot_id}/diff", response_model=DiffResult, summary="Diff two snapshots")
async def diff_snapshots(
    snapshot_id: int,
    compare_to: Optional[int] = Query(default=None, description="ID of snapshot to compare against; defaults to baseline"),
    db: AsyncSession = Depends(get_db),
) -> DiffResult:
    """
    Compare two snapshots and return a structured diff.

    If compare_to is omitted, compares against the device's current baseline.
    """
    from src.collector.base import CollectedConfig
    from src.drift.detector import DriftDetector

    result = await db.execute(
        select(ConfigurationSnapshot).where(ConfigurationSnapshot.id == snapshot_id)
    )
    current_snap = result.scalar_one_or_none()
    if not current_snap:
        raise HTTPException(status_code=404, detail=f"Snapshot {snapshot_id} not found")

    if compare_to:
        baseline_result = await db.execute(
            select(ConfigurationSnapshot).where(ConfigurationSnapshot.id == compare_to)
        )
        baseline_snap = baseline_result.scalar_one_or_none()
        if not baseline_snap:
            raise HTTPException(status_code=404, detail=f"Snapshot {compare_to} not found")
    else:
        baseline_result = await db.execute(
            select(ConfigurationSnapshot)
            .where(
                ConfigurationSnapshot.device_id == current_snap.device_id,
                ConfigurationSnapshot.is_baseline == True,  # noqa: E712
            )
            .order_by(ConfigurationSnapshot.collected_at.desc())
            .limit(1)
        )
        baseline_snap = baseline_result.scalar_one_or_none()
        if not baseline_snap:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No baseline snapshot found for this device",
            )

    def snap_to_config(snap: ConfigurationSnapshot) -> CollectedConfig:
        d = snap.snapshot_data
        return CollectedConfig(
            raw_config=snap.raw_config,
            hostname=d.get("hostname", ""),
            version=d.get("version", "unknown"),
            collection_timestamp=d.get("collection_timestamp", ""),
            interfaces=d.get("interfaces", {}),
            routes=d.get("routes", []),
            vlans=d.get("vlans", {}),
            acls=d.get("acls", {}),
        )

    t0 = time.time()
    detector = DriftDetector()
    baseline_config = snap_to_config(baseline_snap)
    current_config = snap_to_config(current_snap)
    diff = detector.compare_configs(baseline_config, current_config)
    comparison_ms = (time.time() - t0) * 1000

    has_drift = bool(diff)
    severity = detector.calculate_severity(diff) if has_drift else None
    summary = detector.generate_drift_summary(
        diff, baseline_config.hostname, current_config.hostname
    )

    return DiffResult(
        baseline_id=baseline_snap.id,
        current_id=current_snap.id,
        has_drift=has_drift,
        severity=severity,
        changes=diff,
        changed_sections=list(diff.keys()),
        summary=summary,
        comparison_time_ms=comparison_ms,
    )


@router.post("/{snapshot_id}/set-baseline", response_model=SnapshotRead, summary="Set baseline")
async def set_baseline(
    snapshot_id: int,
    db: AsyncSession = Depends(get_db),
) -> ConfigurationSnapshot:
    """
    Promote a snapshot to be the device baseline.

    Clears the is_baseline flag on any existing baseline for this device
    and sets it on the specified snapshot.
    """
    result = await db.execute(
        select(ConfigurationSnapshot).where(ConfigurationSnapshot.id == snapshot_id)
    )
    snapshot = result.scalar_one_or_none()
    if not snapshot:
        raise HTTPException(status_code=404, detail=f"Snapshot {snapshot_id} not found")

    # Clear existing baselines for this device
    existing = await db.execute(
        select(ConfigurationSnapshot).where(
            ConfigurationSnapshot.device_id == snapshot.device_id,
            ConfigurationSnapshot.is_baseline == True,  # noqa: E712
        )
    )
    for existing_snap in existing.scalars().all():
        existing_snap.is_baseline = False

    snapshot.is_baseline = True

    db.add(AuditLog(
        device_id=snapshot.device_id,
        action="BASELINE_SET",
        actor="api_user",
        details={"snapshot_id": snapshot_id},
    ))

    await db.commit()
    await db.refresh(snapshot)
    logger.info("Baseline set", device_id=snapshot.device_id, snapshot_id=snapshot_id)
    return snapshot
