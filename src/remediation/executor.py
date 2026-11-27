"""
Remediation executor.

Executes or simulates remediation plan commands against network devices,
with per-command verification and automatic rollback on failure.
"""

import asyncio
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import structlog

from src.collector.base import CollectedConfig

logger = structlog.get_logger("netguard.remediation.executor")

_executor = ThreadPoolExecutor(max_workers=5, thread_name_prefix="remediation")


@dataclass
class CommandResult:
    """Result of executing a single CLI command."""

    command: str
    success: bool
    output: str = ""
    error: str = ""
    duration_ms: float = 0.0
    sequence: int = 0


@dataclass
class ExecutionResult:
    """
    Complete result of executing a remediation plan.
    """

    plan_id: int
    is_dry_run: bool
    total_commands: int
    successful_commands: int = 0
    failed_commands: int = 0
    success_rate: float = 0.0
    command_results: List[CommandResult] = field(default_factory=list)
    execution_time_ms: float = 0.0
    rollback_triggered: bool = False
    post_verification_passed: Optional[bool] = None
    error: Optional[str] = None

    def to_log(self) -> List[Dict[str, Any]]:
        """Serialize command results for JSONB storage."""
        return [
            {
                "sequence": r.sequence,
                "command": r.command,
                "success": r.success,
                "output": r.output[:2000],  # Truncate large outputs
                "error": r.error,
                "duration_ms": r.duration_ms,
            }
            for r in self.command_results
        ]


@dataclass
class VerificationResult:
    """Result of post-remediation configuration verification."""

    passed: bool
    sections_checked: List[str] = field(default_factory=list)
    failures: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)


class RemediationExecutor:
    """
    Executes or simulates remediation plan commands against network devices.

    In dry-run mode (default), simulates command execution without connecting
    to any device. In real mode, connects via Netmiko and sends commands with
    automatic rollback on failure.
    """

    async def execute_plan(
        self,
        plan_id: int,
        commands: List[Dict[str, Any]],
        rollback_commands: List[Dict[str, Any]],
        device_hostname: str,
        device_ip: str,
        device_type: str,
        username: str,
        password: str,
        enable_secret: str = "",
        ssh_port: int = 22,
        dry_run: bool = True,
    ) -> ExecutionResult:
        """
        Execute a remediation plan against a device.

        Args:
            plan_id: ID of the RemediationPlan being executed.
            commands: Ordered list of command dicts from the plan.
            rollback_commands: Rollback commands to execute on failure.
            device_hostname: Device hostname for logging.
            device_ip: Management IP address.
            device_type: Netmiko device type.
            username: SSH username.
            password: SSH password.
            enable_secret: Enable password.
            ssh_port: SSH port.
            dry_run: If True, simulate without connecting.

        Returns:
            ExecutionResult with per-command details.
        """
        start_time = time.time()
        result = ExecutionResult(
            plan_id=plan_id,
            is_dry_run=dry_run,
            total_commands=len(commands),
        )

        if dry_run:
            result = self._simulate_execution(plan_id, commands)
            result.execution_time_ms = (time.time() - start_time) * 1000
            logger.info(
                "Dry-run execution complete",
                plan_id=plan_id,
                total_commands=result.total_commands,
                success_rate=result.success_rate,
            )
            return result

        # Real execution
        try:
            loop = asyncio.get_event_loop()
            exec_result = await asyncio.wait_for(
                loop.run_in_executor(
                    _executor,
                    self._execute_real_sync,
                    plan_id,
                    commands,
                    rollback_commands,
                    device_ip,
                    device_type,
                    username,
                    password,
                    enable_secret,
                    ssh_port,
                ),
                timeout=300.0,  # 5 minute timeout for full plan
            )
            exec_result.execution_time_ms = (time.time() - start_time) * 1000
            return exec_result
        except asyncio.TimeoutError:
            result.error = "Execution timed out after 5 minutes"
            result.execution_time_ms = (time.time() - start_time) * 1000
            return result
        except Exception as exc:
            result.error = str(exc)
            result.execution_time_ms = (time.time() - start_time) * 1000
            return result

    def _execute_real_sync(
        self,
        plan_id: int,
        commands: List[Dict[str, Any]],
        rollback_commands: List[Dict[str, Any]],
        device_ip: str,
        device_type: str,
        username: str,
        password: str,
        enable_secret: str,
        ssh_port: int,
    ) -> ExecutionResult:
        """Synchronous real execution worker."""
        try:
            from netmiko import ConnectHandler
        except ImportError:
            raise RuntimeError("netmiko is required for real execution")

        result = ExecutionResult(
            plan_id=plan_id,
            is_dry_run=False,
            total_commands=len(commands),
        )

        try:
            conn_params = {
                "device_type": device_type,
                "host": device_ip,
                "username": username,
                "password": password,
                "port": ssh_port,
                "secret": enable_secret,
                "timeout": 30,
                "session_timeout": 60,
            }

            with ConnectHandler(**conn_params) as conn:
                if enable_secret:
                    conn.enable()
                conn.config_mode()

                for seq, cmd_dict in enumerate(commands, start=1):
                    command = cmd_dict.get("command", "")
                    sub_commands = cmd_dict.get("sub_commands", [])
                    cmd_start = time.time()

                    try:
                        output = conn.send_command(command, expect_string=r"[>#]")

                        for sub_cmd in sub_commands:
                            sub_output = conn.send_command(sub_cmd, expect_string=r"[>#]")
                            output += f"\n{sub_output}"

                        cmd_result = CommandResult(
                            command=command,
                            success=True,
                            output=output,
                            duration_ms=(time.time() - cmd_start) * 1000,
                            sequence=seq,
                        )
                        result.command_results.append(cmd_result)
                        result.successful_commands += 1

                    except Exception as cmd_exc:
                        cmd_result = CommandResult(
                            command=command,
                            success=False,
                            error=str(cmd_exc),
                            duration_ms=(time.time() - cmd_start) * 1000,
                            sequence=seq,
                        )
                        result.command_results.append(cmd_result)
                        result.failed_commands += 1

                        # Trigger rollback on failure
                        logger.error(
                            "Command failed, triggering rollback",
                            command=command,
                            error=str(cmd_exc),
                        )
                        self._execute_rollback_sync(conn, rollback_commands)
                        result.rollback_triggered = True
                        break

                conn.exit_config_mode()

        except Exception as exc:
            result.error = f"Connection failed: {exc}"
            return result

        total = result.successful_commands + result.failed_commands
        result.success_rate = result.successful_commands / total if total > 0 else 0.0
        return result

    def _execute_rollback_sync(
        self, conn: Any, rollback_commands: List[Dict[str, Any]]
    ) -> None:
        """Execute rollback commands on an existing connection."""
        logger.info("Executing rollback commands", count=len(rollback_commands))
        for cmd_dict in rollback_commands:
            command = cmd_dict.get("command", "")
            sub_commands = cmd_dict.get("sub_commands", [])
            try:
                conn.send_command(command, expect_string=r"[>#]")
                for sub_cmd in sub_commands:
                    conn.send_command(sub_cmd, expect_string=r"[>#]")
            except Exception as exc:
                logger.error("Rollback command failed", command=command, error=str(exc))

    def _simulate_execution(
        self, plan_id: int, commands: List[Dict[str, Any]]
    ) -> ExecutionResult:
        """
        Simulate execution without connecting to a real device.

        Returns a successful result for every command.
        """
        result = ExecutionResult(
            plan_id=plan_id,
            is_dry_run=True,
            total_commands=len(commands),
        )

        for seq, cmd_dict in enumerate(commands, start=1):
            command = cmd_dict.get("command", "")
            sub_commands = cmd_dict.get("sub_commands", [])

            # Simulate sub-command execution
            simulated_output = f"[DRY-RUN] Would execute: {command}"
            for sub in sub_commands:
                simulated_output += f"\n[DRY-RUN]   sub-command: {sub}"

            result.command_results.append(
                CommandResult(
                    command=command,
                    success=True,
                    output=simulated_output,
                    duration_ms=0.5,  # simulated
                    sequence=seq,
                )
            )
            result.successful_commands += 1

        result.success_rate = 1.0 if result.total_commands > 0 else 0.0
        return result

    async def verify_remediation(
        self,
        device_hostname: str,
        device_ip: str,
        device_type: str,
        username: str,
        password: str,
        expected_config: CollectedConfig,
        enable_secret: str = "",
        ssh_port: int = 22,
    ) -> VerificationResult:
        """
        Collect fresh configuration and compare to expected state.

        Args:
            device_hostname: Device hostname.
            device_ip: Management IP.
            device_type: Netmiko device type.
            username: SSH username.
            password: SSH password.
            expected_config: The CollectedConfig we expect after remediation.
            enable_secret: Enable password.
            ssh_port: SSH port.

        Returns:
            VerificationResult with pass/fail per section.
        """
        from src.collector.collector_factory import get_collector
        from src.drift.detector import DriftDetector

        try:
            collector = get_collector(
                hostname=device_hostname,
                ip_address=device_ip,
                device_type=device_type,
                platform=device_type.replace("cisco_", "").replace("juniper_", ""),
                username=username,
                password=password,
                ssh_port=ssh_port,
                enable_secret=enable_secret,
            )
            current = await collector.collect_config()
            detector = DriftDetector()
            diff = detector.compare_configs(expected_config, current)

            failures = []
            if diff:
                for section, section_diff in diff.items():
                    if section_diff:
                        failures.append(f"{section}: still has drift after remediation")

            return VerificationResult(
                passed=len(failures) == 0,
                sections_checked=list(vars(expected_config).keys()),
                failures=failures,
                details={"remaining_diff": diff},
            )
        except Exception as exc:
            return VerificationResult(
                passed=False,
                failures=[f"Verification failed: {exc}"],
            )
