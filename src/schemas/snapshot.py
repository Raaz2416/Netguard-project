"""Pydantic v2 schemas for configuration snapshot endpoints."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.models.drift import DriftSeverity


class SnapshotCreate(BaseModel):
    """Schema for manually creating a snapshot record."""

    device_id: int
    snapshot_data: Dict[str, Any] = Field(..., description="Parsed structured configuration")
    raw_config: str = Field(..., description="Raw show running-config output")
    is_baseline: bool = Field(default=False)
    collection_method: str = Field(default="netmiko", pattern="^(netmiko|napalm)$")


class SnapshotRead(BaseModel):
    """Schema for reading a snapshot."""

    model_config = {"from_attributes": True}

    id: int
    device_id: int
    snapshot_data: Dict[str, Any]
    raw_config: str
    collected_at: datetime
    is_baseline: bool
    s3_key: Optional[str]
    checksum: str
    collection_method: str


class DiffResult(BaseModel):
    """
    Result of comparing two configuration snapshots.

    Provides structured diff per configuration section.
    """

    baseline_id: int = Field(..., description="ID of the baseline (reference) snapshot")
    current_id: int = Field(..., description="ID of the current snapshot being compared")
    has_drift: bool = Field(..., description="True if any differences were found")
    severity: Optional[DriftSeverity] = Field(
        default=None, description="Computed severity if drift exists"
    )
    changes: Dict[str, Any] = Field(
        default_factory=dict,
        description="Structured diff per section: interfaces, routes, vlans, acls",
    )
    changed_sections: List[str] = Field(
        default_factory=list,
        description="List of sections with changes (e.g., ['interfaces', 'routes'])",
    )
    summary: str = Field(default="", description="Human-readable diff summary")
    comparison_time_ms: Optional[float] = Field(
        default=None, description="Time taken to perform the comparison"
    )
