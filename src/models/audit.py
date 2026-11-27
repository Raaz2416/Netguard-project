"""SQLAlchemy ORM model for the audit log."""

from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, Optional

from sqlalchemy import DateTime, ForeignKey, Integer, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.db.session import Base

if TYPE_CHECKING:
    from src.models.device import Device


class AuditLog(Base):
    """
    Immutable audit trail of all significant actions in the system.

    Records who did what, when, and to which device. Actors can be
    'system' (automated polling/scheduler) or a username string.
    """

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    device_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
        comment="Associated device; NULL for system-level actions",
    )
    action: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
        comment=(
            "One of: DEVICE_ADDED, DEVICE_UPDATED, DEVICE_DELETED, "
            "CONFIG_COLLECTED, DRIFT_DETECTED, DRIFT_ACKNOWLEDGED, DRIFT_IGNORED, "
            "REMEDIATION_PLANNED, REMEDIATION_APPROVED, REMEDIATION_EXECUTED, "
            "REMEDIATION_ROLLED_BACK, BASELINE_SET"
        ),
    )
    actor: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        default="system",
        comment="'system' for automated actions or username for user-initiated actions",
    )
    details: Mapped[Dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, comment="Action-specific metadata"
    )
    ip_address: Mapped[Optional[str]] = mapped_column(
        String(45), nullable=True, comment="Client IP address for user-initiated actions"
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )

    # Relationships
    device: Mapped[Optional["Device"]] = relationship("Device", back_populates="audit_logs")

    def __repr__(self) -> str:
        return (
            f"<AuditLog(id={self.id}, action={self.action!r}, "
            f"actor={self.actor!r}, timestamp={self.timestamp})>"
        )
