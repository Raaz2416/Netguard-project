"""
Audit log API endpoints.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.models.audit import AuditLog

router = APIRouter()


class AuditLogRead(BaseModel):
    """Schema for reading audit log entries."""

    model_config = {"from_attributes": True}

    id: int
    device_id: Optional[int]
    action: str
    actor: str
    details: Dict[str, Any]
    ip_address: Optional[str]
    timestamp: datetime


@router.get("", response_model=List[AuditLogRead], summary="List audit logs")
async def list_audit_logs(
    device_id: Optional[int] = Query(default=None),
    action: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> List[AuditLog]:
    """List audit log entries with optional filtering by device_id and action."""
    stmt = select(AuditLog)
    if device_id is not None:
        stmt = stmt.where(AuditLog.device_id == device_id)
    if action is not None:
        stmt = stmt.where(AuditLog.action == action)
    stmt = stmt.order_by(AuditLog.timestamp.desc()).offset(offset).limit(limit)
    result = await db.execute(stmt)
    return list(result.scalars().all())


@router.get("/device/{device_id}", response_model=List[AuditLogRead], summary="Get device audit logs")
async def get_device_audit_logs(
    device_id: int,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> List[AuditLog]:
    """Retrieve audit logs for a specific device."""
    stmt = (
        select(AuditLog)
        .where(AuditLog.device_id == device_id)
        .order_by(AuditLog.timestamp.desc())
        .offset(offset)
        .limit(limit)
    )
    result = await db.execute(stmt)
    return list(result.scalars().all())
