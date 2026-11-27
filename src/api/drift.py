"""
Drift detection report API endpoints.

Provides listing, filtering, acknowledgement, ignoring, and summary statistics
for configuration drift reports.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.audit import AuditLog
from src.models.device import Device
from src.models.drift import DriftReport, DriftSeverity, DriftStatus
from src.schemas.drift import (
    DriftAcknowledge,
    DriftIgnore,
    DriftReportRead,
    DriftStatsSummary,
    DriftSummaryList,
)

logger = structlog.get_logger("netguard.api.drift")
router = APIRouter()


@router.get("", response_model=DriftSummaryList, summary="List drift reports")
async def list_drift_reports(
    device_id: Optional[int] = Query(default=None),
    severity: Optional[DriftSeverity] = Query(default=None),
    status_filter: Optional[DriftStatus] = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> DriftSummaryList:
    """List drift reports with optional filtering by device, severity, and status."""
    base_stmt = select(DriftReport)
    count_stmt = select(func.count()).select_from(DriftReport)

    if device_id is not None:
        base_stmt = base_stmt.where(DriftReport.device_id == device_id)
        count_stmt = count_stmt.where(DriftReport.device_id == device_id)
    if severity is not None:
        base_stmt = base_stmt.where(DriftReport.severity == severity)
        count_stmt = count_stmt.where(DriftReport.severity == severity)
    if status_filter is not None:
        base_stmt = base_stmt.where(DriftReport.status == status_filter)
        count_stmt = count_stmt.where(DriftReport.status == status_filter)

    total_result = await db.execute(count_stmt)
    total = total_result.scalar_one()

    stmt = (
        base_stmt.order_by(DriftReport.detected_at.desc())
        .offset(offset)
        .limit(limit)
    )
    result = await db.execute(stmt)
    items = list(result.scalars().all())

    return DriftSummaryList(
        total=total,
        items=[DriftReportRead.model_validate(item) for item in items],
        offset=offset,
        limit=limit,
    )


@router.get("/stats/summary", response_model=DriftStatsSummary, summary="Drift statistics summary")
async def get_drift_stats_summary(
    db: AsyncSession = Depends(get_db),
) -> DriftStatsSummary:
    """Aggregate drift statistics by severity, status, and device."""
    all_reports_result = await db.execute(select(DriftReport))
    reports = list(all_reports_result.scalars().all())

    by_severity: Dict[str, int] = {s.value: 0 for s in DriftSeverity}
    by_status: Dict[str, int] = {s.value: 0 for s in DriftStatus}
    device_counts: Dict[int, int] = {}

    for report in reports:
        sev_key = report.severity.value if isinstance(report.severity, DriftSeverity) else str(report.severity)
        stat_key = report.status.value if isinstance(report.status, DriftStatus) else str(report.status)
        if sev_key in by_severity:
            by_severity[sev_key] += 1
        if stat_key in by_status:
            by_status[stat_key] += 1
        device_counts[report.device_id] = device_counts.get(report.device_id, 0) + 1

    # Fetch hostnames for devices
    by_device: List[Dict[str, Any]] = []
    if device_counts:
        devices_result = await db.execute(
            select(Device).where(Device.id.in_(list(device_counts.keys())))
        )
        device_map = {d.id: d.hostname for d in devices_result.scalars().all()}
        for dev_id, count in device_counts.items():
            by_device.append(
                {
                    "device_id": dev_id,
                    "hostname": device_map.get(dev_id, f"device-{dev_id}"),
                    "drift_count": count,
                }
            )

    total = len(reports)
    remediated = by_status.get(DriftStatus.remediated.value, 0)
    remediation_rate = remediated / total if total > 0 else 0.0

    return DriftStatsSummary(
        total_reports=total,
        by_severity=by_severity,
        by_status=by_status,
        by_device=by_device,
        remediation_rate=remediation_rate,
    )


@router.get("/{drift_id}", response_model=DriftReportRead, summary="Get drift report")
async def get_drift_report(
    drift_id: int,
    db: AsyncSession = Depends(get_db),
) -> DriftReport:
    """Retrieve a single drift report by ID."""
    result = await db.execute(select(DriftReport).where(DriftReport.id == drift_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Drift report {drift_id} not found",
        )
    return report


@router.put("/{drift_id}/acknowledge", response_model=DriftReportRead, summary="Acknowledge drift")
async def acknowledge_drift(
    drift_id: int,
    payload: DriftAcknowledge,
    db: AsyncSession = Depends(get_db),
) -> DriftReport:
    """Mark a drift report as acknowledged with an optional comment."""
    result = await db.execute(select(DriftReport).where(DriftReport.id == drift_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Drift report {drift_id} not found",
        )

    report.status = DriftStatus.acknowledged
    report.acknowledged_at = datetime.now(timezone.utc)
    report.acknowledged_by = payload.acknowledged_by

    db.add(
        AuditLog(
            device_id=report.device_id,
            action="DRIFT_ACKNOWLEDGED",
            actor=payload.acknowledged_by,
            details={"drift_report_id": drift_id, "comment": payload.comment},
        )
    )

    await db.commit()
    await db.refresh(report)
    logger.info("Drift acknowledged", drift_id=drift_id, by=payload.acknowledged_by)
    return report


@router.put("/{drift_id}/ignore", response_model=DriftReportRead, summary="Ignore drift")
async def ignore_drift(
    drift_id: int,
    payload: DriftIgnore,
    db: AsyncSession = Depends(get_db),
) -> DriftReport:
    """Mark a drift report as ignored with a required reason."""
    result = await db.execute(select(DriftReport).where(DriftReport.id == drift_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Drift report {drift_id} not found",
        )

    report.status = DriftStatus.ignored

    db.add(
        AuditLog(
            device_id=report.device_id,
            action="DRIFT_IGNORED",
            actor=payload.ignored_by,
            details={"drift_report_id": drift_id, "reason": payload.reason},
        )
    )

    await db.commit()
    await db.refresh(report)
    logger.info("Drift ignored", drift_id=drift_id, reason=payload.reason)
    return report
