"""SQLAlchemy ORM model for remediation plans and execution records."""

import enum
from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from sqlalchemy import Boolean, DateTime, Enum, Float, ForeignKey, Integer, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.db.session import Base

if TYPE_CHECKING:
    from src.models.drift import DriftReport


class RemediationStatus(str, enum.Enum):
    """Lifecycle status of a remediation plan."""

    pending = "pending"
    approved = "approved"
    executing = "executing"
    completed = "completed"
    failed = "failed"
    rolled_back = "rolled_back"


class RemediationPlan(Base):
    """
    Stores an auto-generated remediation plan for a drift report.

    Contains ordered CLI commands to fix the drift and rollback commands
    to undo the remediation if something goes wrong.
    """

    __tablename__ = "remediation_plans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    drift_report_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("drift_reports.id", ondelete="CASCADE"), nullable=False, index=True
    )
    commands: Mapped[List[Dict[str, Any]]] = mapped_column(
        JSONB,
        nullable=False,
        comment="Ordered list of CLI commands: [{priority, section, command, description}]",
    )
    rollback_commands: Mapped[List[Dict[str, Any]]] = mapped_column(
        JSONB,
        nullable=False,
        comment="Commands to undo remediation if it fails",
    )
    status: Mapped[RemediationStatus] = mapped_column(
        Enum(RemediationStatus),
        nullable=False,
        default=RemediationStatus.pending,
        index=True,
    )
    is_dry_run: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
        comment="If True, commands are simulated without being sent to device",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    approved_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    approved_by: Mapped[Optional[str]] = mapped_column(nullable=True)
    executed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    executed_by: Mapped[Optional[str]] = mapped_column(nullable=True)
    execution_log: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(
        JSONB,
        nullable=True,
        comment="Per-command execution results with timestamps and outputs",
    )
    success_rate: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True,
        comment="Fraction of commands that succeeded (0.0 - 1.0)",
    )

    # Relationships
    drift_report: Mapped["DriftReport"] = relationship(
        "DriftReport", back_populates="remediation_plans"
    )

    def __repr__(self) -> str:
        return (
            f"<RemediationPlan(id={self.id}, drift_report_id={self.drift_report_id}, "
            f"status={self.status}, is_dry_run={self.is_dry_run})>"
        )
