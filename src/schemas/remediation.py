"""Pydantic v2 schemas for remediation endpoints."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.models.remediation import RemediationStatus


class RemediationPlanRead(BaseModel):
    """Schema for reading a remediation plan."""

    model_config = {"from_attributes": True}

    id: int
    drift_report_id: int
    commands: List[Dict[str, Any]]
    rollback_commands: List[Dict[str, Any]]
    status: RemediationStatus
    is_dry_run: bool
    created_at: datetime
    approved_at: Optional[datetime]
    approved_by: Optional[str]
    executed_at: Optional[datetime]
    executed_by: Optional[str]
    execution_log: Optional[List[Dict[str, Any]]]
    success_rate: Optional[float]


class RemediationApprove(BaseModel):
    """Schema for approving a remediation plan for execution."""

    approved_by: str = Field(
        ..., min_length=1, max_length=255, description="Username of the approver"
    )
    override_dry_run: bool = Field(
        default=False,
        description="If True, allows execution against real devices (dangerous!)",
    )


class RemediationExecuteResult(BaseModel):
    """Result schema after executing a remediation plan."""

    plan_id: int
    status: RemediationStatus
    is_dry_run: bool
    total_commands: int
    successful_commands: int
    failed_commands: int
    success_rate: float
    execution_log: List[Dict[str, Any]]
    execution_time_ms: float
    post_verification_passed: Optional[bool] = None
    rollback_triggered: bool = False
    message: str


class RollbackRequest(BaseModel):
    """Schema for requesting a rollback of a remediation plan."""

    reason: str = Field(..., min_length=1, description="Reason for initiating rollback")
    executed_by: str = Field(default="api_user", min_length=1, max_length=255)
