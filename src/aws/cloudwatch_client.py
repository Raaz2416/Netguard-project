"""
AWS CloudWatch client for metrics and log publishing.

Publishes operational metrics and application logs to CloudWatch,
providing real-time observability for the NetGuard platform.
"""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import structlog

from src.config import settings

logger = structlog.get_logger("netguard.aws.cloudwatch")
_executor = ThreadPoolExecutor(max_workers=3, thread_name_prefix="cloudwatch")


class CloudWatchClient:
    """
    Async-compatible CloudWatch client for NetGuard metrics and logging.
    """

    NAMESPACE = "NetGuard/NetworkAutomation"

    def __init__(self) -> None:
        self._cw_client = None
        self._logs_client = None
        self._log_sequence_tokens: Dict[str, Optional[str]] = {}

    def _get_cw_client(self) -> Any:
        """Lazily initialize the CloudWatch metrics client."""
        if self._cw_client is None:
            import boto3

            kwargs: Dict[str, Any] = {"region_name": settings.aws_region}
            if settings.aws_access_key_id:
                kwargs["aws_access_key_id"] = settings.aws_access_key_id
                kwargs["aws_secret_access_key"] = settings.aws_secret_access_key
            self._cw_client = boto3.client("cloudwatch", **kwargs)
        return self._cw_client

    def _get_logs_client(self) -> Any:
        """Lazily initialize the CloudWatch Logs client."""
        if self._logs_client is None:
            import boto3

            kwargs: Dict[str, Any] = {"region_name": settings.aws_region}
            if settings.aws_access_key_id:
                kwargs["aws_access_key_id"] = settings.aws_access_key_id
                kwargs["aws_secret_access_key"] = settings.aws_secret_access_key
            self._logs_client = boto3.client("logs", **kwargs)
        return self._logs_client

    async def put_drift_metrics(
        self,
        device_count: int,
        drift_count: int,
        critical_count: int,
        acknowledged_count: int = 0,
        remediated_count: int = 0,
    ) -> None:
        """
        Publish drift detection metrics to CloudWatch.

        Metrics published:
        - DevicesMonitored: Number of active devices
        - DriftDetected: Number of open drift reports
        - CriticalDrifts: Number of critical severity drifts
        - AcknowledgedDrifts: Drifts that have been acknowledged
        - RemediatedDrifts: Drifts that have been remediated
        """
        now = datetime.now(timezone.utc)
        metric_data = [
            {
                "MetricName": "DevicesMonitored",
                "Value": float(device_count),
                "Unit": "Count",
                "Timestamp": now,
            },
            {
                "MetricName": "DriftDetected",
                "Value": float(drift_count),
                "Unit": "Count",
                "Timestamp": now,
            },
            {
                "MetricName": "CriticalDrifts",
                "Value": float(critical_count),
                "Unit": "Count",
                "Timestamp": now,
            },
            {
                "MetricName": "AcknowledgedDrifts",
                "Value": float(acknowledged_count),
                "Unit": "Count",
                "Timestamp": now,
            },
            {
                "MetricName": "RemediatedDrifts",
                "Value": float(remediated_count),
                "Unit": "Count",
                "Timestamp": now,
            },
        ]

        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            _executor, self._put_metric_data, metric_data
        )

    async def put_remediation_metrics(
        self,
        success_count: int,
        fail_count: int,
        avg_time_ms: float,
    ) -> None:
        """
        Publish remediation performance metrics.

        Metrics published:
        - RemediationSuccesses: Successful remediations
        - RemediationFailures: Failed remediations
        - RemediationSuccessRate: Fraction of successful remediations (0.0–1.0)
        - RemediationTime: Average time per remediation in milliseconds
        """
        now = datetime.now(timezone.utc)
        total = success_count + fail_count
        success_rate = success_count / total if total > 0 else 0.0

        metric_data = [
            {
                "MetricName": "RemediationSuccesses",
                "Value": float(success_count),
                "Unit": "Count",
                "Timestamp": now,
            },
            {
                "MetricName": "RemediationFailures",
                "Value": float(fail_count),
                "Unit": "Count",
                "Timestamp": now,
            },
            {
                "MetricName": "RemediationSuccessRate",
                "Value": success_rate,
                "Unit": "None",
                "Timestamp": now,
            },
            {
                "MetricName": "RemediationTime",
                "Value": avg_time_ms,
                "Unit": "Milliseconds",
                "Timestamp": now,
            },
        ]

        loop = asyncio.get_event_loop()
        await loop.run_in_executor(_executor, self._put_metric_data, metric_data)

    async def put_detection_time_metric(
        self,
        detection_time_ms: float,
        device_hostname: str,
    ) -> None:
        """
        Publish drift detection latency metric with device dimension.

        Args:
            detection_time_ms: Time taken to detect drift in milliseconds.
            device_hostname: Device hostname used as CloudWatch dimension.
        """
        now = datetime.now(timezone.utc)
        metric_data = [
            {
                "MetricName": "DriftDetectionTime",
                "Value": detection_time_ms,
                "Unit": "Milliseconds",
                "Timestamp": now,
                "Dimensions": [
                    {"Name": "DeviceHostname", "Value": device_hostname},
                ],
            }
        ]
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(_executor, self._put_metric_data, metric_data)

    async def log_event(
        self,
        log_stream: str,
        message: str,
        level: str = "INFO",
    ) -> None:
        """
        Put a log event to a CloudWatch Logs stream.

        Args:
            log_stream: Log stream name within the log group.
            message: Log message.
            level: Log level string (DEBUG, INFO, WARNING, ERROR, CRITICAL).
        """
        import time

        log_message = f"[{level}] {message}"
        log_event = {"timestamp": int(time.time() * 1000), "message": log_message}

        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            _executor,
            self._put_log_events,
            log_stream,
            [log_event],
        )

    def _put_metric_data(self, metric_data: List[Dict[str, Any]]) -> None:
        """Synchronous CloudWatch PutMetricData call."""
        client = self._get_cw_client()
        client.put_metric_data(Namespace=self.NAMESPACE, MetricData=metric_data)

    def _put_log_events(
        self, log_stream: str, log_events: List[Dict[str, Any]]
    ) -> None:
        """Synchronous CloudWatch Logs PutLogEvents call."""
        client = self._get_logs_client()
        log_group = settings.cloudwatch_log_group

        # Ensure log stream exists
        try:
            client.create_log_stream(logGroupName=log_group, logStreamName=log_stream)
        except client.exceptions.ResourceAlreadyExistsException:
            pass
        except Exception:
            pass  # Log group may not exist in test environments

        kwargs: Dict[str, Any] = {
            "logGroupName": log_group,
            "logStreamName": log_stream,
            "logEvents": log_events,
        }

        # Include sequence token if we have one
        token = self._log_sequence_tokens.get(log_stream)
        if token:
            kwargs["sequenceToken"] = token

        try:
            response = client.put_log_events(**kwargs)
            self._log_sequence_tokens[log_stream] = response.get("nextSequenceToken")
        except Exception as exc:
            logger.warning("CloudWatch log event failed", error=str(exc))
