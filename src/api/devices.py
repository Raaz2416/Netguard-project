"""
Device management API endpoints.

Provides CRUD operations for network devices and triggers on-demand
configuration polling with drift detection.
"""

import time
from typing import List, Optional

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.audit import AuditLog
from src.models.device import Device
from src.schemas.device import DeviceCreate, DevicePollResult, DeviceRead, DeviceUpdate
from src.utils.crypto import decrypt_credential, encrypt_credential

logger = structlog.get_logger("netguard.api.devices")
router = APIRouter()


@router.get("", response_model=List[DeviceRead], summary="List all devices")
async def list_devices(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    is_active: bool = Query(default=True),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> List[Device]:
    """List all network devices with optional filtering by status."""
    stmt = select(Device).where(Device.is_active == is_active)
    if status_filter:
        stmt = stmt.where(Device.status == status_filter)
    stmt = stmt.offset(offset).limit(limit).order_by(Device.hostname)
    result = await db.execute(stmt)
    return list(result.scalars().all())


@router.post("", response_model=DeviceRead, status_code=status.HTTP_201_CREATED, summary="Create device")
async def create_device(
    payload: DeviceCreate,
    db: AsyncSession = Depends(get_db),
) -> Device:
    """
    Register a new network device.

    The password is encrypted using Fernet symmetric encryption before storage.
    An audit log entry is created for the registration event.
    """
    # Encrypt credentials
    try:
        password_encrypted = encrypt_credential(payload.password)
        enable_secret_encrypted = (
            encrypt_credential(payload.enable_secret) if payload.enable_secret else None
        )
    except Exception as exc:
        logger.error("Credential encryption failed", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to encrypt device credentials",
        )

    device = Device(
        hostname=payload.hostname,
        ip_address=payload.ip_address,
        device_type=payload.device_type,
        vendor=payload.vendor,
        platform=payload.platform,
        ssh_port=payload.ssh_port,
        username=payload.username,
        password_encrypted=password_encrypted,
        enable_secret_encrypted=enable_secret_encrypted,
        status="unknown",
    )

    db.add(device)
    try:
        await db.flush()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Device with hostname '{payload.hostname}' already exists",
        )

    # Audit log
    audit = AuditLog(
        device_id=device.id,
        action="DEVICE_ADDED",
        actor="api_user",
        details={
            "hostname": payload.hostname,
            "ip_address": payload.ip_address,
            "device_type": payload.device_type,
        },
    )
    db.add(audit)
    await db.commit()
    await db.refresh(device)

    logger.info("Device created", device_id=device.id, hostname=device.hostname)
    return device


@router.get("/{device_id}", response_model=DeviceRead, summary="Get device by ID")
async def get_device(
    device_id: int,
    db: AsyncSession = Depends(get_db),
) -> Device:
    """Retrieve a single device by its database ID."""
    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device {device_id} not found",
        )
    return device


@router.put("/{device_id}", response_model=DeviceRead, summary="Update device")
async def update_device(
    device_id: int,
    payload: DeviceUpdate,
    db: AsyncSession = Depends(get_db),
) -> Device:
    """Update device configuration fields. All fields are optional."""
    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device {device_id} not found",
        )

    update_data = payload.model_dump(exclude_unset=True)

    # Handle password encryption
    if "password" in update_data:
        update_data["password_encrypted"] = encrypt_credential(update_data.pop("password"))
    if "enable_secret" in update_data and update_data["enable_secret"]:
        update_data["enable_secret_encrypted"] = encrypt_credential(update_data.pop("enable_secret"))
    elif "enable_secret" in update_data:
        update_data.pop("enable_secret")

    for key, value in update_data.items():
        setattr(device, key, value)

    db.add(AuditLog(
        device_id=device_id,
        action="DEVICE_UPDATED",
        actor="api_user",
        details={"updated_fields": list(update_data.keys())},
    ))

    await db.commit()
    await db.refresh(device)
    return device


@router.delete("/{device_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete device")
async def delete_device(
    device_id: int,
    db: AsyncSession = Depends(get_db),
) -> None:
    """
    Soft-delete a device by setting is_active=False.

    The device record is retained for historical drift and audit data.
    """
    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device {device_id} not found",
        )

    device.is_active = False
    device.status = "decommissioned"

    db.add(AuditLog(
        device_id=device_id,
        action="DEVICE_DELETED",
        actor="api_user",
        details={"hostname": device.hostname},
    ))

    await db.commit()
    logger.info("Device soft-deleted", device_id=device_id, hostname=device.hostname)


@router.post("/{device_id}/poll", response_model=DevicePollResult, summary="Poll device config")
async def poll_device(
    device_id: int,
    db: AsyncSession = Depends(get_db),
) -> DevicePollResult:
    """
    Trigger on-demand configuration collection for a device.

    1. Collects current configuration via SSH
    2. Saves it as a new snapshot
    3. Compares to baseline snapshot (if one exists)
    4. Creates a drift report if drift is detected
    5. Returns poll result with snapshot and drift IDs
    """
    from datetime import datetime, timezone

    from src.collector.collector_factory import get_collector
    from src.drift.detector import DriftDetector
    from src.models.configuration import ConfigurationSnapshot
    from src.models.drift import DriftReport, DriftSeverity, DriftStatus
    from src.utils.checksum import compute_config_checksum

    result = await db.execute(select(Device).where(Device.id == device_id))
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device {device_id} not found",
        )

    if not device.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Device {device_id} is not active",
        )

    # Decrypt credentials
    try:
        password = decrypt_credential(device.password_encrypted) if device.password_encrypted else ""
        enable_secret = (
            decrypt_credential(device.enable_secret_encrypted)
            if device.enable_secret_encrypted
            else ""
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to decrypt device credentials",
        )

    # Update device status to polling
    device.status = "polling"
    await db.commit()

    start_time = time.time()

    try:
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
        collection_time_ms = (time.time() - start_time) * 1000

        # Save snapshot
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
        await db.flush()

        # Update device status
        device.status = "reachable"
        device.last_polled = datetime.now(timezone.utc)

        # Audit log
        db.add(AuditLog(
            device_id=device.id,
            action="CONFIG_COLLECTED",
            actor="system",
            details={"snapshot_id": snapshot.id, "checksum": checksum},
        ))

        # Check for drift against baseline
        drift_report_id = None
        drift_detected = False

        baseline_result = await db.execute(
            select(ConfigurationSnapshot)
            .where(
                ConfigurationSnapshot.device_id == device.id,
                ConfigurationSnapshot.is_baseline == True,  # noqa: E712
            )
            .order_by(ConfigurationSnapshot.collected_at.desc())
            .limit(1)
        )
        baseline = baseline_result.scalar_one_or_none()

        if baseline:
            from src.collector.base import CollectedConfig

            baseline_data = baseline.snapshot_data
            baseline_config = CollectedConfig(
                raw_config=baseline.raw_config,
                hostname=baseline_data.get("hostname", device.hostname),
                version=baseline_data.get("version", "unknown"),
                collection_timestamp=baseline_data.get("collection_timestamp", ""),
                interfaces=baseline_data.get("interfaces", {}),
                routes=baseline_data.get("routes", []),
                vlans=baseline_data.get("vlans", {}),
                acls=baseline_data.get("acls", {}),
            )

            detector = DriftDetector()
            diff = detector.compare_configs(baseline_config, config)

            if diff:
                drift_detected = True
                severity = detector.calculate_severity(diff)
                summary = detector.generate_drift_summary(
                    diff, baseline_config.hostname, config.hostname
                )

                drift = DriftReport(
                    device_id=device.id,
                    baseline_snapshot_id=baseline.id,
                    current_snapshot_id=snapshot.id,
                    drift_details=diff,
                    drift_summary=summary,
                    severity=severity,
                    status=DriftStatus.detected,
                    rules_violated=[],
                )
                db.add(drift)
                await db.flush()
                drift_report_id = drift.id

                db.add(AuditLog(
                    device_id=device.id,
                    action="DRIFT_DETECTED",
                    actor="system",
                    details={
                        "drift_report_id": drift_report_id,
                        "severity": severity.value,
                        "sections": list(diff.keys()),
                    },
                ))

        await db.commit()

        return DevicePollResult(
            status="success",
            message=f"Configuration collected successfully in {collection_time_ms:.0f}ms",
            snapshot_id=snapshot.id,
            drift_report_id=drift_report_id,
            drift_detected=drift_detected,
            collection_time_ms=collection_time_ms,
        )

    except Exception as exc:
        device.status = "unreachable"
        await db.commit()
        logger.error("Device poll failed", device_id=device_id, error=str(exc))
        return DevicePollResult(
            status="error",
            message=f"Collection failed: {exc}",
            drift_detected=False,
            collection_time_ms=(time.time() - start_time) * 1000,
        )
