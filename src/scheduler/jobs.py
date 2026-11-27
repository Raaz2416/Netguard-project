"""
Background job scheduler using APScheduler.

Manages periodic device polling, snapshot cleanup, and CloudWatch metrics publishing.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional

import structlog
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import FastAPI
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.db.session import AsyncSessionLocal

logger = structlog.get_logger("netguard.scheduler")

scheduler = AsyncIOScheduler()


async def poll_all_devices_job(db: Optional[AsyncSession] = None) -> None:
    """
    Poll all active devices, collect configurations, detect drift, and push metrics.
    """
    from src.collector.base import CollectedConfig
    from src.collector.collector_factory import get_collector
    from src.drift.detector import DriftDetector
    from src.models.audit import AuditLog
    from src.models.configuration import ConfigurationSnapshot
    from src.models.device import Device
    from src.models.drift import DriftReport, DriftSeverity, DriftStatus
    from src.utils.checksum import compute_config_checksum
    from src.utils.crypto import decrypt_credential

    own_session = db is None
    session = AsyncSessionLocal() if own_session else db

    try:
        result = await session.execute(select(Device).where(Device.is_active == True))  # noqa: E712
        devices = list(result.scalars().all())

        drift_count = 0
        critical_count = 0
        detector = DriftDetector()

        for device in devices:
            try:
                password = (
                    decrypt_credential(device.password_encrypted)
                    if device.password_encrypted
                    else ""
                )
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
                session.add(snapshot)
                await session.flush()

                device.status = "reachable"
                device.last_polled = datetime.now(timezone.utc)

                # Compare against baseline
                baseline_res = await session.execute(
                    select(ConfigurationSnapshot)
                    .where(
                        ConfigurationSnapshot.device_id == device.id,
                        ConfigurationSnapshot.is_baseline == True,  # noqa: E712
                    )
                    .order_by(ConfigurationSnapshot.collected_at.desc())
                    .limit(1)
                )
                baseline = baseline_res.scalar_one_or_none()

                if baseline:
                    b_data = baseline.snapshot_data
                    baseline_config = CollectedConfig(
                        raw_config=baseline.raw_config,
                        hostname=b_data.get("hostname", device.hostname),
                        version=b_data.get("version", "unknown"),
                        collection_timestamp=b_data.get("collection_timestamp", ""),
                        interfaces=b_data.get("interfaces", {}),
                        routes=b_data.get("routes", []),
                        vlans=b_data.get("vlans", {}),
                        acls=b_data.get("acls", {}),
                    )
                    diff = detector.compare_configs(baseline_config, config)
                    if diff:
                        drift_count += 1
                        severity = detector.calculate_severity(diff)
                        if severity == DriftSeverity.critical:
                            critical_count += 1

                        summary = detector.generate_drift_summary(
                            diff, baseline_config.hostname, config.hostname
                        )
                        session.add(
                            DriftReport(
                                device_id=device.id,
                                baseline_snapshot_id=baseline.id,
                                current_snapshot_id=snapshot.id,
                                drift_details=diff,
                                drift_summary=summary,
                                severity=severity,
                                status=DriftStatus.detected,
                                rules_violated=[],
                            )
                        )
                        session.add(
                            AuditLog(
                                device_id=device.id,
                                action="DRIFT_DETECTED",
                                actor="system",
                                details={"severity": severity.value, "sections": list(diff.keys())},
                            )
                        )

            except Exception as exc:
                device.status = "unreachable"
                logger.warning("Scheduled poll failed", device=device.hostname, error=str(exc))

        await session.commit()

        if settings.aws_enabled:
            from src.aws.cloudwatch_client import CloudWatchClient

            cw = CloudWatchClient()
            await cw.put_drift_metrics(len(devices), drift_count, critical_count)

    except Exception as exc:
        logger.error("poll_all_devices_job failed", error=str(exc))
        await session.rollback()
    finally:
        if own_session:
            await session.close()


async def cleanup_old_snapshots_job(db: Optional[AsyncSession] = None) -> None:
    """
    Delete non-baseline configuration snapshots older than 90 days.
    """
    from src.models.configuration import ConfigurationSnapshot

    own_session = db is None
    session = AsyncSessionLocal() if own_session else db
    cutoff = datetime.now(timezone.utc) - timedelta(days=90)

    try:
        stmt = delete(ConfigurationSnapshot).where(
            ConfigurationSnapshot.is_baseline == False,  # noqa: E712
            ConfigurationSnapshot.collected_at < cutoff,
        )
        result = await session.execute(stmt)
        await session.commit()
        logger.info("Old snapshots cleaned up", deleted_count=result.rowcount)
    except Exception as exc:
        logger.error("cleanup_old_snapshots_job failed", error=str(exc))
        await session.rollback()
    finally:
        if own_session:
            await session.close()


async def publish_metrics_job(db: Optional[AsyncSession] = None) -> None:
    """
    Aggregate device and drift stats and push metrics to CloudWatch.
    """
    if not settings.aws_enabled:
        return

    from src.aws.cloudwatch_client import CloudWatchClient
    from src.models.device import Device
    from src.models.drift import DriftReport, DriftSeverity, DriftStatus

    own_session = db is None
    session = AsyncSessionLocal() if own_session else db

    try:
        dev_res = await session.execute(select(Device).where(Device.is_active == True))  # noqa: E712
        device_count = len(list(dev_res.scalars().all()))

        drift_res = await session.execute(select(DriftReport))
        reports = list(drift_res.scalars().all())

        open_drifts = sum(1 for r in reports if r.status == DriftStatus.detected)
        critical_drifts = sum(
            1
            for r in reports
            if r.status == DriftStatus.detected and r.severity == DriftSeverity.critical
        )
        acknowledged = sum(1 for r in reports if r.status == DriftStatus.acknowledged)
        remediated = sum(1 for r in reports if r.status == DriftStatus.remediated)

        cw = CloudWatchClient()
        await cw.put_drift_metrics(
            device_count=device_count,
            drift_count=open_drifts,
            critical_count=critical_drifts,
            acknowledged_count=acknowledged,
            remediated_count=remediated,
        )
    except Exception as exc:
        logger.error("publish_metrics_job failed", error=str(exc))
    finally:
        if own_session:
            await session.close()


def setup_scheduler(app: FastAPI) -> None:
    """Register periodic jobs and start the APScheduler instance."""
    if not scheduler.running:
        scheduler.add_job(
            poll_all_devices_job,
            "interval",
            seconds=settings.device_poll_interval,
            id="poll_all_devices",
            replace_existing=True,
        )
        scheduler.add_job(
            cleanup_old_snapshots_job,
            "cron",
            hour=2,
            minute=0,
            id="cleanup_old_snapshots",
            replace_existing=True,
        )
        scheduler.add_job(
            publish_metrics_job,
            "interval",
            minutes=5,
            id="publish_metrics",
            replace_existing=True,
        )
        scheduler.start()
        logger.info("APScheduler started with 3 jobs")
