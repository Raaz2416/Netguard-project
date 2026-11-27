"""
Rollback manager for remediation operations.

Provides methods to create pre-execution snapshots and execute rollbacks
when remediation fails or is manually requested.
"""

import asyncio
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from src.collector.base import CollectedConfig

logger = structlog.get_logger("netguard.remediation.rollback")


@dataclass
class RollbackResult:
    """Result of a rollback operation."""

    success: bool
    message: str
    commands_executed: int = 0
    commands_failed: int = 0
    snapshot_id: Optional[int] = None
    errors: List[str] = None

    def __post_init__(self) -> None:
        if self.errors is None:
            self.errors = []


class RollbackManager:
    """
    Manages pre-execution snapshots and rollback operations.

    Before any real remediation executes, a snapshot is taken so that
    the rollback can restore the device to its pre-remediation state
    if the remediation fails or produces unexpected results.
    """

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def create_pre_execution_snapshot(
        self,
        device_id: int,
        device_hostname: str,
        device_ip: str,
        device_type: str,
        platform: str,
        username: str,
        password: str,
        enable_secret: str = "",
        ssh_port: int = 22,
    ) -> Optional[int]:
        """
        Collect device configuration and save it as a pre-execution snapshot.

        This snapshot is used to restore the device if remediation goes wrong.

        Args:
            device_id: ID of the device.
            device_hostname: Hostname.
            device_ip: Management IP.
            device_type: Netmiko device type.
            platform: Platform string.
            username: SSH username.
            password: SSH password.
            enable_secret: Enable password.
            ssh_port: SSH port.

        Returns:
            ID of the created snapshot, or None if collection failed.
        """
        from src.collector.collector_factory import get_collector
        from src.models.configuration import ConfigurationSnapshot
        from src.utils.checksum import compute_config_checksum

        try:
            collector = get_collector(
                hostname=device_hostname,
                ip_address=device_ip,
                device_type=device_type,
                platform=platform,
                username=username,
                password=password,
                ssh_port=ssh_port,
                enable_secret=enable_secret,
            )
            config = await collector.collect_config()
            checksum = compute_config_checksum(config.raw_config)

            snapshot = ConfigurationSnapshot(
                device_id=device_id,
                snapshot_data=config.to_dict(),
                raw_config=config.raw_config,
                is_baseline=False,
                checksum=checksum,
                collection_method="netmiko",
            )
            self.db.add(snapshot)
            await self.db.flush()
            snapshot_id = snapshot.id

            # Try to upload to S3 if AWS is enabled
            try:
                from src.aws.s3_client import S3Client
                from src.config import settings

                if settings.aws_enabled:
                    s3 = S3Client()
                    s3_key = await s3.upload_snapshot(
                        device_hostname=device_hostname,
                        snapshot_id=snapshot_id,
                        config_data=config.raw_config,
                    )
                    snapshot.s3_key = s3_key
            except Exception as s3_exc:
                logger.warning("S3 upload failed for pre-execution snapshot", error=str(s3_exc))

            await self.db.commit()
            logger.info(
                "Pre-execution snapshot created",
                device_hostname=device_hostname,
                snapshot_id=snapshot_id,
            )
            return snapshot_id

        except Exception as exc:
            logger.error("Failed to create pre-execution snapshot", error=str(exc))
            return None

    async def execute_rollback(
        self,
        plan_id: int,
        rollback_commands: List[Dict[str, Any]],
        device_hostname: str,
        device_ip: str,
        device_type: str,
        username: str,
        password: str,
        enable_secret: str = "",
        ssh_port: int = 22,
    ) -> RollbackResult:
        """
        Execute rollback commands to undo a failed remediation.

        Args:
            plan_id: ID of the remediation plan being rolled back.
            rollback_commands: Commands to execute (from the plan).
            device_hostname: Hostname for logging.
            device_ip: Management IP.
            device_type: Netmiko device type.
            username: SSH username.
            password: SSH password.
            enable_secret: Enable password.
            ssh_port: SSH port.

        Returns:
            RollbackResult with success status and details.
        """
        from src.remediation.executor import RemediationExecutor

        logger.info(
            "Starting rollback",
            plan_id=plan_id,
            device=device_hostname,
            rollback_commands=len(rollback_commands),
        )

        executor = RemediationExecutor()
        # Execute rollback commands (commands = rollback_commands, rollback = [] to avoid recursion)
        result = await executor.execute_plan(
            plan_id=plan_id,
            commands=rollback_commands,
            rollback_commands=[],
            device_hostname=device_hostname,
            device_ip=device_ip,
            device_type=device_type,
            username=username,
            password=password,
            enable_secret=enable_secret,
            ssh_port=ssh_port,
            dry_run=False,
        )

        # Update remediation plan status in DB
        try:
            from sqlalchemy import select
            from src.models.remediation import RemediationPlan, RemediationStatus

            stmt = select(RemediationPlan).where(RemediationPlan.id == plan_id)
            db_result = await self.db.execute(stmt)
            plan = db_result.scalar_one_or_none()
            if plan:
                plan.status = RemediationStatus.rolled_back
                await self.db.commit()
        except Exception as db_exc:
            logger.error("Failed to update plan status after rollback", error=str(db_exc))

        return RollbackResult(
            success=result.failed_commands == 0,
            message=(
                "Rollback completed successfully"
                if result.failed_commands == 0
                else f"Rollback partially failed: {result.failed_commands} commands failed"
            ),
            commands_executed=result.successful_commands,
            commands_failed=result.failed_commands,
        )

    async def restore_from_snapshot(
        self,
        snapshot_id: int,
        device_hostname: str,
        device_ip: str,
        device_type: str,
        platform: str,
        username: str,
        password: str,
        enable_secret: str = "",
        ssh_port: int = 22,
    ) -> RollbackResult:
        """
        Restore a device from a previously saved configuration snapshot.

        Loads the snapshot from DB (or S3), generates restore commands
        using the remediation planner, and executes them.

        Args:
            snapshot_id: ID of the ConfigurationSnapshot to restore from.
            Other args: Device connection parameters.

        Returns:
            RollbackResult with success status and details.
        """
        from sqlalchemy import select

        from src.collector.base import CollectedConfig
        from src.models.configuration import ConfigurationSnapshot
        from src.remediation.planner import RemediationPlanner

        # Load the snapshot
        try:
            stmt = select(ConfigurationSnapshot).where(ConfigurationSnapshot.id == snapshot_id)
            result = await self.db.execute(stmt)
            snapshot = result.scalar_one_or_none()

            if not snapshot:
                return RollbackResult(
                    success=False,
                    message=f"Snapshot {snapshot_id} not found",
                )

            # Reconstruct CollectedConfig from snapshot
            snap_data = snapshot.snapshot_data
            baseline = CollectedConfig(
                raw_config=snapshot.raw_config,
                hostname=snap_data.get("hostname", device_hostname),
                version=snap_data.get("version", "unknown"),
                collection_timestamp=snap_data.get("collection_timestamp", ""),
                interfaces=snap_data.get("interfaces", {}),
                routes=snap_data.get("routes", []),
                vlans=snap_data.get("vlans", {}),
                acls=snap_data.get("acls", {}),
            )

        except Exception as exc:
            return RollbackResult(
                success=False,
                message=f"Failed to load snapshot {snapshot_id}: {exc}",
            )

        # Generate a full restore plan from the snapshot
        planner = RemediationPlanner()
        # Create a fake "full drift" to generate all restore commands
        restore_plan = planner.generate_plan(
            drift_details={"interfaces": {}, "routes": {}, "acls": {}, "vlans": {}},
            baseline_config=baseline,
        )

        logger.info(
            "Restoring device from snapshot",
            device=device_hostname,
            snapshot_id=snapshot_id,
            commands=len(restore_plan["commands"]),
        )

        from src.remediation.executor import RemediationExecutor

        executor = RemediationExecutor()
        exec_result = await executor.execute_plan(
            plan_id=snapshot_id,
            commands=restore_plan["commands"],
            rollback_commands=[],
            device_hostname=device_hostname,
            device_ip=device_ip,
            device_type=device_type,
            username=username,
            password=password,
            enable_secret=enable_secret,
            ssh_port=ssh_port,
            dry_run=False,
        )

        return RollbackResult(
            success=exec_result.failed_commands == 0,
            message=(
                f"Restored from snapshot {snapshot_id}"
                if exec_result.failed_commands == 0
                else f"Partial restore from snapshot {snapshot_id}: {exec_result.failed_commands} commands failed"
            ),
            commands_executed=exec_result.successful_commands,
            commands_failed=exec_result.failed_commands,
            snapshot_id=snapshot_id,
        )
