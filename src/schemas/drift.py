"""Pydantic v2 schemas for drift detection endpoints."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.models.drift import DriftSeverity, DriftStatus


class DriftReportRead(BaseModel):
    """Schema for reading a drift report."""

    model_config = {"from_attributes": True}

    id: int
    device_id: int
    baseline_snapshot_id: int
    current_snapshot_id: int
    drift_details: Dict[str, Any]
    drift_summary: str
    severity: DriftSeverity
    status: DriftStatus
    detected_at: datetime
    acknowledged_at: Optional[datetime]
    acknowledged_by: Optional[str]
    remediated_at: Optional[datetime]
    rules_violated: List[str]


class DriftSummaryList(BaseModel):
    """Paginated list of drift reports."""

    total: int
    items: List[DriftReportRead]
    offset: int
    limit: int


class DriftAcknowledge(BaseModel):
    """Schema for acknowledging a drift report."""

    comment: Optional[str] = Field(
        default=None,
        max_length=1000,
        description="Optional comment explaining the acknowledgement",
    )
    acknowledged_by: str = Field(
        default="api_user", min_length=1, max_length=255, description="Username of acknowledger"
    )


class DriftIgnore(BaseModel):
    """Schema for ignoring a drift report."""

    reason: str = Field(
        ..., min_length=1, max_length=1000, description="Reason for ignoring this drift"
    )
    ignored_by: str = Field(
        default="api_user", min_length=1, max_length=255, description="Username of the user ignoring"
    )


class DriftStatsSummary(BaseModel):
    """Aggregate drift statistics across all devices."""

    total_reports: int
    by_severity: Dict[str, int] = Field(
        description="Count of reports per severity: low, medium, high, critical"
    )
    by_status: Dict[str, int] = Field(
        description="Count of reports per status: detected, acknowledged, remediated, ignored"
    )
    by_device: List[Dict[str, Any]] = Field(
        description="Per-device drift counts with device hostname"
    )
    remediation_rate: float = Field(
        description="Fraction of detected drifts that have been remediated"
    )
