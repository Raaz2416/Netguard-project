"""SQLAlchemy ORM model for drift detection reports."""

import enum
from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.db.session import Base

if TYPE_CHECKING:
    from src.models.device import Device
    from src.models.remediation import RemediationPlan


class DriftSeverity(str, enum.Enum):
    """Classification of drift severity."""

    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class DriftStatus(str, enum.Enum):
    """Lifecycle status of a drift report."""

    detected = "detected"
    acknowledged = "acknowledged"
    remediated = "remediated"
    ignored = "ignored"


class DriftReport(Base):
    """
    Records detected configuration drift between a baseline and current snapshot.

    Tracks the full lifecycle from detection through acknowledgement and remediation.
    """

    __tablename__ = "drift_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    device_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    baseline_snapshot_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("configuration_snapshots.id", ondelete="RESTRICT"),
        nullable=False,
    )
    current_snapshot_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("configuration_snapshots.id", ondelete="RESTRICT"),
        nullable=False,
    )
    drift_details: Mapped[Dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        comment="Structured DeepDiff output per category: interfaces, routes, vlans, acls",
    )
    drift_summary: Mapped[str] = mapped_column(
        Text, nullable=False, comment="Human-readable drift description"
    )
    severity: Mapped[DriftSeverity] = mapped_column(
        Enum(DriftSeverity), nullable=False, index=True
    )
    status: Mapped[DriftStatus] = mapped_column(
        Enum(DriftStatus), nullable=False, default=DriftStatus.detected, index=True
    )
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    acknowledged_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    remediated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    rules_violated: Mapped[List[str]] = mapped_column(
        JSONB, nullable=False, default=list, comment="List of rule names that were violated"
    )

    # Relationships
    device: Mapped["Device"] = relationship("Device", back_populates="drift_reports")
    remediation_plans: Mapped[List["RemediationPlan"]] = relationship(
        "RemediationPlan", back_populates="drift_report", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return (
            f"<DriftReport(id={self.id}, device_id={self.device_id}, "
            f"severity={self.severity}, status={self.status})>"
        )
