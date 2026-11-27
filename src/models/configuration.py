"""SQLAlchemy ORM model for device configuration snapshots."""

from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.db.session import Base

if TYPE_CHECKING:
    from src.models.device import Device


class ConfigurationSnapshot(Base):
    """
    Stores a point-in-time snapshot of a device's configuration.

    Both structured (parsed) and raw (show run) representations are stored.
    Snapshots can be archived to S3 for long-term storage.
    """

    __tablename__ = "configuration_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    device_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    snapshot_data: Mapped[Dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        comment="Parsed structured configuration: interfaces, routes, vlans, acls",
    )
    raw_config: Mapped[str] = mapped_column(
        Text, nullable=False, comment="Raw 'show running-config' output"
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    is_baseline: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
        comment="If True, this snapshot is the drift comparison reference",
    )
    s3_key: Mapped[Optional[str]] = mapped_column(
        String(500), nullable=True, comment="S3 object key for archived config"
    )
    checksum: Mapped[str] = mapped_column(
        String(64), nullable=False, comment="SHA-256 hex digest of raw_config"
    )
    collection_method: Mapped[str] = mapped_column(
        String(50), nullable=False, default="netmiko", comment="netmiko or napalm"
    )

    # Relationships
    device: Mapped["Device"] = relationship("Device", back_populates="snapshots")

    def __repr__(self) -> str:
        return (
            f"<ConfigurationSnapshot(id={self.id}, device_id={self.device_id}, "
            f"is_baseline={self.is_baseline}, collected_at={self.collected_at})>"
        )
