"""
AWS DynamoDB client for device metadata and change history.

Stores device metadata and configuration change events in DynamoDB,
providing a time-series audit trail per device that complements the
relational PostgreSQL store.
"""

import asyncio
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

import structlog

from src.config import settings

logger = structlog.get_logger("netguard.aws.dynamodb")
_executor = ThreadPoolExecutor(max_workers=5, thread_name_prefix="dynamodb")


class DynamoDBClient:
    """
    Async-compatible DynamoDB client for NetGuard device history.

    Table schema:
    - PK (partition key): e.g., "DEVICE#core-router-01"
    - SK (sort key):
        - "METADATA" for device metadata records
        - "CHANGE#2024-01-15T10:00:00Z#{uuid}" for change events
    """

    def __init__(self) -> None:
        self._resource = None

    def _get_resource(self) -> Any:
        """Lazily initialize the boto3 DynamoDB resource."""
        if self._resource is None:
            import boto3

            kwargs: Dict[str, Any] = {"region_name": settings.aws_region}
            if settings.aws_access_key_id:
                kwargs["aws_access_key_id"] = settings.aws_access_key_id
                kwargs["aws_secret_access_key"] = settings.aws_secret_access_key
            self._resource = boto3.resource("dynamodb", **kwargs)
        return self._resource

    def _get_table(self) -> Any:
        return self._get_resource().Table(settings.dynamodb_table)

    async def put_device_metadata(self, device: Dict[str, Any]) -> None:
        """
        Upsert device metadata record.

        Args:
            device: Dict with device fields (hostname, ip, vendor, platform, status, last_seen).
        """
        hostname = device.get("hostname", "")
        item = {
            "PK": f"DEVICE#{hostname}",
            "SK": "METADATA",
            "hostname": hostname,
            "ip_address": device.get("ip_address", ""),
            "vendor": device.get("vendor", ""),
            "platform": device.get("platform", ""),
            "device_type": device.get("device_type", ""),
            "status": device.get("status", "unknown"),
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "is_active": device.get("is_active", True),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(_executor, self._put_item, item)
        logger.info("Device metadata updated in DynamoDB", hostname=hostname)

    async def record_config_change(
        self, device_hostname: str, change_event: Dict[str, Any]
    ) -> None:
        """
        Record a configuration change event.

        Args:
            device_hostname: Device hostname.
            change_event: Dict with change_type, severity, snapshot_id, remediated, details.
        """
        timestamp = datetime.now(timezone.utc).isoformat()
        event_id = str(uuid.uuid4())

        item = {
            "PK": f"DEVICE#{device_hostname}",
            "SK": f"CHANGE#{timestamp}#{event_id}",
            "event_id": event_id,
            "device_hostname": device_hostname,
            "timestamp": timestamp,
            "change_type": change_event.get("change_type", "DRIFT_DETECTED"),
            "severity": change_event.get("severity", "low"),
            "snapshot_id": change_event.get("snapshot_id"),
            "drift_report_id": change_event.get("drift_report_id"),
            "remediated": change_event.get("remediated", False),
            "details": change_event.get("details", {}),
        }

        loop = asyncio.get_event_loop()
        await loop.run_in_executor(_executor, self._put_item, item)
        logger.info(
            "Config change recorded in DynamoDB",
            hostname=device_hostname,
            change_type=item["change_type"],
        )

    async def get_device_history(
        self, device_hostname: str, days: int = 30
    ) -> List[Dict[str, Any]]:
        """
        Query configuration change history for a device.

        Args:
            device_hostname: Device hostname.
            days: Number of days of history to retrieve (default 30).

        Returns:
            List of change event dicts sorted by timestamp descending.
        """
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        loop = asyncio.get_event_loop()
        items = await loop.run_in_executor(
            _executor,
            self._query_history,
            device_hostname,
            cutoff,
        )
        return sorted(items, key=lambda x: x.get("timestamp", ""), reverse=True)

    def _query_history(self, device_hostname: str, cutoff_timestamp: str) -> List[Dict[str, Any]]:
        from boto3.dynamodb.conditions import Attr, Key

        table = self._get_table()
        response = table.query(
            KeyConditionExpression=(
                Key("PK").eq(f"DEVICE#{device_hostname}")
                & Key("SK").begins_with("CHANGE#")
            ),
            FilterExpression=Attr("timestamp").gte(cutoff_timestamp),
        )
        return response.get("Items", [])

    async def get_change_stats(self, device_hostname: str) -> Dict[str, Any]:
        """
        Compute change statistics for a device.

        Returns:
            Dict with counts by severity, remediation rate, total changes.
        """
        history = await self.get_device_history(device_hostname, days=90)

        stats: Dict[str, Any] = {
            "total_changes": len(history),
            "by_severity": {"low": 0, "medium": 0, "high": 0, "critical": 0},
            "remediated": 0,
            "unremediated": 0,
            "remediation_rate": 0.0,
        }

        for event in history:
            severity = event.get("severity", "low")
            if severity in stats["by_severity"]:
                stats["by_severity"][severity] += 1

            if event.get("remediated"):
                stats["remediated"] += 1
            else:
                stats["unremediated"] += 1

        total = stats["total_changes"]
        stats["remediation_rate"] = stats["remediated"] / total if total > 0 else 0.0
        return stats

    def _put_item(self, item: Dict[str, Any]) -> None:
        table = self._get_table()
        # DynamoDB doesn't support None values; remove them
        clean_item = {k: v for k, v in item.items() if v is not None}
        table.put_item(Item=clean_item)
