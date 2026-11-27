"""SQLAlchemy ORM model for network devices."""

from datetime import datetime
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import Boolean, DateTime, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.db.session import Base

if TYPE_CHECKING:
    from src.models.audit import AuditLog
    from src.models.configuration import ConfigurationSnapshot
    from src.models.drift import DriftReport


class Device(Base):
    """
    Represents a network device managed by NetGuard.

    Stores connection parameters, encrypted credentials, and current status.
    """

    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    hostname: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)
    device_type: Mapped[str] = mapped_column(
        String(100), nullable=False, comment="e.g., cisco_ios, cisco_nxos, juniper_junos"
    )
    vendor: Mapped[str] = mapped_column(String(100), nullable=False, comment="e.g., cisco, juniper")
    platform: Mapped[str] = mapped_column(
        String(100), nullable=False, comment="e.g., ios, nxos, junos, eos"
    )
    ssh_port: Mapped[int] = mapped_column(Integer, default=22, nullable=False)
    username: Mapped[str] = mapped_column(String(255), nullable=False)
    password_encrypted: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True, comment="Fernet-encrypted SSH password"
    )
    enable_secret_encrypted: Mapped[Optional[str]] = mapped_column(
        Text, nullable=True, comment="Fernet-encrypted enable/enable secret"
    )
    status: Mapped[str] = mapped_column(
        String(50),
        default="unknown",
        nullable=False,
        comment="unknown, reachable, unreachable, polling",
    )
    last_polled: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    # Relationships
    snapshots: Mapped[List["ConfigurationSnapshot"]] = relationship(
        "ConfigurationSnapshot",
        back_populates="device",
        cascade="all, delete-orphan",
        lazy="select",
    )
    drift_reports: Mapped[List["DriftReport"]] = relationship(
        "DriftReport",
        back_populates="device",
        cascade="all, delete-orphan",
        lazy="select",
    )
    audit_logs: Mapped[List["AuditLog"]] = relationship(
        "AuditLog",
        back_populates="device",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self) -> str:
        return f"<Device(id={self.id}, hostname={self.hostname!r}, status={self.status!r})>"
