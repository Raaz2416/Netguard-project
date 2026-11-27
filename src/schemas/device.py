"""Pydantic v2 schemas for device endpoints."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, IPvAnyAddress, field_validator


class DeviceCreate(BaseModel):
    """Schema for creating a new device."""

    hostname: str = Field(..., min_length=1, max_length=255, description="Unique device hostname")
    ip_address: str = Field(..., description="Management IP address (IPv4 or IPv6)")
    device_type: str = Field(
        ...,
        description="Netmiko device type (e.g., cisco_ios, cisco_nxos, juniper_junos)",
    )
    vendor: str = Field(..., description="Device vendor (e.g., cisco, juniper, arista)")
    platform: str = Field(..., description="Platform/OS (e.g., ios, nxos, junos, eos)")
    ssh_port: int = Field(default=22, ge=1, le=65535, description="SSH port")
    username: str = Field(..., min_length=1, max_length=255, description="SSH username")
    password: str = Field(..., min_length=1, description="SSH password (will be encrypted at rest)")
    enable_secret: Optional[str] = Field(
        default=None, description="Enable/privileged mode password"
    )

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        """Validate that ip_address is a valid IP address."""
        try:
            IPvAnyAddress(v)
        except ValueError:
            raise ValueError(f"'{v}' is not a valid IP address")
        return v


class DeviceUpdate(BaseModel):
    """Schema for updating a device — all fields optional."""

    hostname: Optional[str] = Field(default=None, min_length=1, max_length=255)
    ip_address: Optional[str] = Field(default=None)
    device_type: Optional[str] = Field(default=None)
    vendor: Optional[str] = Field(default=None)
    platform: Optional[str] = Field(default=None)
    ssh_port: Optional[int] = Field(default=None, ge=1, le=65535)
    username: Optional[str] = Field(default=None, min_length=1, max_length=255)
    password: Optional[str] = Field(default=None, min_length=1)
    enable_secret: Optional[str] = Field(default=None)
    is_active: Optional[bool] = Field(default=None)

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            try:
                IPvAnyAddress(v)
            except ValueError:
                raise ValueError(f"'{v}' is not a valid IP address")
        return v


class DeviceRead(BaseModel):
    """Schema for reading device data (excludes sensitive credential fields)."""

    model_config = {"from_attributes": True}

    id: int
    hostname: str
    ip_address: str
    device_type: str
    vendor: str
    platform: str
    ssh_port: int
    username: str
    status: str
    last_polled: Optional[datetime]
    is_active: bool
    created_at: datetime
    updated_at: datetime


class DevicePollResult(BaseModel):
    """Result schema for triggering a device configuration poll."""

    status: str = Field(..., description="Poll result: success, error, unreachable")
    message: str = Field(..., description="Human-readable result message")
    snapshot_id: Optional[int] = Field(
        default=None, description="ID of the new snapshot if collection succeeded"
    )
    drift_report_id: Optional[int] = Field(
        default=None, description="ID of drift report if drift was detected"
    )
    drift_detected: bool = Field(default=False, description="Whether drift was detected")
    collection_time_ms: Optional[float] = Field(
        default=None, description="Collection time in milliseconds"
    )
