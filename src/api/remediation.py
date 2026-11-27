"""
Remediation plan and execution API endpoints.

Provides plan generation, approval, execution (dry-run by default), and rollback.
"""

from datetime import datetime, timezone
from typing import List, Optional

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.collector.base import CollectedConfig
from src.config import settings
from src.db.session import get_db
from src.models.audit import AuditLog
from src.models.configuration import ConfigurationSnapshot
from src.models.device import Device
from src.models.drift import DriftReport, DriftStatus
from src.models.remediation import RemediationPlan, RemediationStatus
from src.remediation.executor import RemediationExecutor
from src.remediation.planner import RemediationPlanner
from src.remediation.rollback import RollbackManager
from src.schemas.remediation import (
    RemediationApprove,
    RemediationExecuteResult,
    RemediationPlanRead,
    RollbackRequest,
)
from src.utils.crypto import decrypt_credential

logger = structlog.get_logger("netguard.api.remediation")
router = APIRouter()


@router.get("", response_model=List[RemediationPlanRead], summary="List remediation plans")
async def list_remediation_plans(
    drift_id: Optional[int] = Query(default=None),
    status_filter: Optional[RemediationStatus] = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> List[RemediationPlan]:
    """List remediation plans with optional filtering."""
    stmt = select(RemediationPlan)
    if drift_id is not None:
        stmt = stmt.where(RemediationPlan.drift_report_id == drift_id)
    if status_filter is not None:
        stmt = stmt.where(RemediationPlan.status == status_filter)
    stmt = stmt.order_by(RemediationPlan.created_at.desc()).offset(offset).limit(limit)
    result = await db.execute(stmt)
    return list(result.scalars().all())


@router.get("/{plan_id}", response_model=RemediationPlanRead, summary="Get remediation plan")
async def get_remediation_plan(
    plan_id: int,
    db: AsyncSession = Depends(get_db),
) -> RemediationPlan:
    """Retrieve a single remediation plan by ID."""
    result = await db.execute(select(RemediationPlan).where(RemediationPlan.id == plan_id))
    plan = result.scalar_one_or_none()
    if not plan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Remediation plan {plan_id} not found",
        )
    return plan


@router.post(
    "/{drift_id}/plan",
    response_model=RemediationPlanRead,
    status_code=status.HTTP_201_CREATED,
    summary="Generate remediation plan",
)
async def create_remediation_plan(
    drift_id: int,
    db: AsyncSession = Depends(get_db),
) -> RemediationPlan:
    """Generate an ordered CLI remediation plan for a detected drift report."""
    drift_result = await db.execute(select(DriftReport).where(DriftReport.id == drift_id))
    drift = drift_result.scalar_one_or_none()
    if not drift:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Drift report {drift_id} not found",
        )

    baseline_result = await db.execute(
        select(ConfigurationSnapshot).where(
            ConfigurationSnapshot.id == drift.baseline_snapshot_id
        )
    )
    baseline_snap = baseline_result.scalar_one_or_none()
    if not baseline_snap:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Baseline snapshot {drift.baseline_snapshot_id} not found",
        )

    snap_data = baseline_snap.snapshot_data
    baseline_config = CollectedConfig(
        raw_config=baseline_snap.raw_config,
        hostname=snap_data.get("hostname", ""),
        version=snap_data.get("version", "unknown"),
        collection_timestamp=snap_data.get("collection_timestamp", ""),
        interfaces=snap_data.get("interfaces", {}),
        routes=snap_data.get("routes", []),
        vlans=snap_data.get("vlans", {}),
        acls=snap_data.get("acls", {}),
    )

    planner = RemediationPlanner()
    generated = planner.generate_plan(drift.drift_details, baseline_config)

    plan = RemediationPlan(
        drift_report_id=drift.id,
        commands=generated["commands"],
        rollback_commands=generated["rollback_commands"],
        status=RemediationStatus.pending,
        is_dry_run=settings.dry_run_default,
    )
    db.add(plan)
    await db.flush()

    db.add(
        AuditLog(
            device_id=drift.device_id,
            action="REMEDIATION_PLANNED",
            actor="api_user",
            details={
                "plan_id": plan.id,
                "drift_report_id": drift_id,
                "total_commands": len(plan.commands),
            },
        )
    )

    await db.commit()
    await db.refresh(plan)
    logger.info("Remediation plan generated", plan_id=plan.id, drift_id=drift_id)
    return plan


@router.post("/{plan_id}/approve", response_model=RemediationPlanRead, summary="Approve remediation plan")
async def approve_remediation_plan(
    plan_id: int,
    payload: RemediationApprove,
    db: AsyncSession = Depends(get_db),
) -> RemediationPlan:
    """Approve a pending remediation plan for execution."""
    result = await db.execute(select(RemediationPlan).where(RemediationPlan.id == plan_id))
    plan = result.scalar_one_or_none()
    if not plan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Remediation plan {plan_id} not found",
        )

    if plan.status not in (RemediationStatus.pending, RemediationStatus.approved):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Plan {plan_id} cannot be approved in status '{plan.status.value}'",
        )

    plan.status = RemediationStatus.approved
    plan.approved_at = datetime.now(timezone.utc)
    plan.approved_by = payload.approved_by
    if payload.override_dry_run:
        plan.is_dry_run = False

    drift_res = await db.execute(
        select(DriftReport).where(DriftReport.id == plan.drift_report_id)
    )
    drift = drift_res.scalar_one_or_none()

    db.add(
        AuditLog(
            device_id=drift.device_id if drift else None,
            action="REMEDIATION_APPROVED",
            actor=payload.approved_by,
            details={"plan_id": plan_id, "override_dry_run": payload.override_dry_run},
        )
    )

    await db.commit()
    await db.refresh(plan)
    return plan


@router.post("/{plan_id}/execute", response_model=RemediationExecuteResult, summary="Execute remediation plan")
async def execute_remediation_plan(
    plan_id: int,
    dry_run: Optional[bool] = Query(default=None, description="Override plan dry_run setting; defaults to True"),
    db: AsyncSession = Depends(get_db),
) -> RemediationExecuteResult:
    """Execute an approved (or dry-run) remediation plan."""
    result = await db.execute(select(RemediationPlan).where(RemediationPlan.id == plan_id))
    plan = result.scalar_one_or_none()
    if not plan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Remediation plan {plan_id} not found",
        )

    effective_dry_run = dry_run if dry_run is not None else plan.is_dry_run

    if not effective_dry_run and plan.status != RemediationStatus.approved:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Live remediation requires the plan to be approved first",
        )

    drift_res = await db.execute(
        select(DriftReport).where(DriftReport.id == plan.drift_report_id)
    )
    drift = drift_res.scalar_one_or_none()
    if not drift:
        raise HTTPException(status_code=404, detail="Associated drift report not found")

    dev_res = await db.execute(select(Device).where(Device.id == drift.device_id))
    device = dev_res.scalar_one_or_none()
    if not device:
        raise HTTPException(status_code=404, detail="Associated device not found")

    password = decrypt_credential(device.password_encrypted) if device.password_encrypted else ""
    enable_secret = (
        decrypt_credential(device.enable_secret_encrypted)
        if device.enable_secret_encrypted
        else ""
    )

    plan.status = RemediationStatus.executing
    await db.flush()

    executor = RemediationExecutor()
    exec_result = await executor.execute_plan(
        plan_id=plan.id,
        commands=plan.commands,
        rollback_commands=plan.rollback_commands,
        device_hostname=device.hostname,
        device_ip=device.ip_address,
        device_type=device.device_type,
        username=device.username,
        password=password,
        enable_secret=enable_secret,
        ssh_port=device.ssh_port,
        dry_run=effective_dry_run,
    )

    plan.executed_at = datetime.now(timezone.utc)
    plan.executed_by = "api_user"
    plan.execution_log = exec_result.to_log()
    plan.success_rate = exec_result.success_rate

    if exec_result.rollback_triggered:
        plan.status = RemediationStatus.rolled_back
    elif exec_result.failed_commands > 0 or exec_result.error:
        plan.status = RemediationStatus.failed
    else:
        plan.status = RemediationStatus.completed
        if not effective_dry_run:
            drift.status = DriftStatus.remediated
            drift.remediated_at = datetime.now(timezone.utc)

    db.add(
        AuditLog(
            device_id=device.id,
            action="REMEDIATION_EXECUTED",
            actor="api_user",
            details={
                "plan_id": plan.id,
                "dry_run": effective_dry_run,
                "status": plan.status.value,
                "success_rate": exec_result.success_rate,
            },
        )
    )

    await db.commit()

    return RemediationExecuteResult(
        plan_id=plan.id,
        status=plan.status,
        is_dry_run=effective_dry_run,
        total_commands=exec_result.total_commands,
        successful_commands=exec_result.successful_commands,
        failed_commands=exec_result.failed_commands,
        success_rate=exec_result.success_rate,
        execution_log=plan.execution_log or [],
        execution_time_ms=exec_result.execution_time_ms,
        post_verification_passed=exec_result.post_verification_passed,
        rollback_triggered=exec_result.rollback_triggered,
        message=(
            "Dry-run completed successfully"
            if effective_dry_run
            else f"Execution finished with status: {plan.status.value}"
        ),
    )


@router.post("/{plan_id}/rollback", response_model=RemediationPlanRead, summary="Rollback remediation")
async def rollback_remediation(
    plan_id: int,
    payload: RollbackRequest,
    db: AsyncSession = Depends(get_db),
) -> RemediationPlan:
    """Trigger a rollback for an executed remediation plan."""
    result = await db.execute(select(RemediationPlan).where(RemediationPlan.id == plan_id))
    plan = result.scalar_one_or_none()
    if not plan:
        raise HTTPException(status_code=404, detail=f"Remediation plan {plan_id} not found")

    drift_res = await db.execute(
        select(DriftReport).where(DriftReport.id == plan.drift_report_id)
    )
    drift = drift_res.scalar_one_or_none()
    if not drift:
        raise HTTPException(status_code=404, detail="Associated drift report not found")

    dev_res = await db.execute(select(Device).where(Device.id == drift.device_id))
    device = dev_res.scalar_one_or_none()
    if not device:
        raise HTTPException(status_code=404, detail="Associated device not found")

    password = decrypt_credential(device.password_encrypted) if device.password_encrypted else ""
    enable_secret = (
        decrypt_credential(device.enable_secret_encrypted)
        if device.enable_secret_encrypted
        else ""
    )

    manager = RollbackManager(db)
    if not plan.is_dry_run:
        await manager.execute_rollback(
            plan_id=plan.id,
            rollback_commands=plan.rollback_commands,
            device_hostname=device.hostname,
            device_ip=device.ip_address,
            device_type=device.device_type,
            username=device.username,
            password=password,
            enable_secret=enable_secret,
            ssh_port=device.ssh_port,
        )
    else:
        plan.status = RemediationStatus.rolled_back

    db.add(
        AuditLog(
            device_id=device.id,
            action="REMEDIATION_ROLLED_BACK",
            actor=payload.executed_by,
            details={"plan_id": plan_id, "reason": payload.reason},
        )
    )

    await db.commit()
    await db.refresh(plan)
    return plan
