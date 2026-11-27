"""
NetGuard application configuration using Pydantic BaseSettings.

All settings are loaded from environment variables or .env file.
"""

from functools import lru_cache
from typing import Optional

from pydantic import Field, computed_field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings with environment variable support."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Database
    database_url: str = Field(
        default="postgresql+asyncpg://netguard:netguard@localhost:5432/netguard",
        description="Async PostgreSQL connection URL",
    )
    database_url_sync: str = Field(
        default="postgresql://netguard:netguard@localhost:5432/netguard",
        description="Sync PostgreSQL connection URL (for Alembic)",
    )

    # AWS
    aws_access_key_id: Optional[str] = Field(default=None, description="AWS access key ID")
    aws_secret_access_key: Optional[str] = Field(
        default=None, description="AWS secret access key"
    )
    aws_region: str = Field(default="us-east-1", description="AWS region")
    s3_bucket_name: str = Field(default="netguard-snapshots", description="S3 bucket for snapshots")
    dynamodb_table: str = Field(
        default="netguard-device-metadata", description="DynamoDB table name"
    )
    cloudwatch_log_group: str = Field(
        default="/netguard/app", description="CloudWatch log group"
    )

    # Security
    secret_key: str = Field(
        default="dev-secret-key-change-in-production",
        description="Application secret key",
    )
    fernet_key: str = Field(
        default="",
        description="Fernet encryption key for credentials. Generate with: from cryptography.fernet import Fernet; Fernet.generate_key().decode()",
    )

    # Polling
    device_poll_interval: int = Field(
        default=300,
        ge=30,
        description="Device polling interval in seconds",
    )

    # Logging
    log_level: str = Field(default="INFO", description="Logging level")
    environment: str = Field(default="development", description="Application environment")

    # Remediation
    dry_run_default: bool = Field(
        default=True,
        description="Default dry-run mode for remediation (safe default)",
    )

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Normalize log level to uppercase."""
        v = v.upper()
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if v not in valid_levels:
            raise ValueError(f"log_level must be one of {valid_levels}")
        return v

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, v: str) -> str:
        """Normalize environment name."""
        v = v.lower()
        valid_envs = {"development", "staging", "production", "test"}
        if v not in valid_envs:
            raise ValueError(f"environment must be one of {valid_envs}")
        return v

    @computed_field  # type: ignore[misc]
    @property
    def aws_enabled(self) -> bool:
        """True when real AWS credentials are configured."""
        return bool(
            self.aws_access_key_id
            and self.aws_access_key_id != "your_access_key_here"
            and self.aws_secret_access_key
            and self.aws_secret_access_key != "your_secret_key_here"
        )

    @computed_field  # type: ignore[misc]
    @property
    def is_production(self) -> bool:
        """True when running in production."""
        return self.environment == "production"

    @computed_field  # type: ignore[misc]
    @property
    def debug(self) -> bool:
        """True in development/test mode."""
        return self.environment in ("development", "test")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings singleton."""
    return Settings()


# Module-level singleton for convenience
settings = get_settings()
