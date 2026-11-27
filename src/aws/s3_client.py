"""
AWS S3 client for configuration snapshot archival.

Provides async wrappers around the boto3 S3 API for uploading, downloading,
and managing configuration snapshots in an S3 bucket.
"""

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import structlog

from src.config import settings

logger = structlog.get_logger("netguard.aws.s3")
_executor = ThreadPoolExecutor(max_workers=5, thread_name_prefix="s3")


class S3Client:
    """
    Async-compatible AWS S3 client for NetGuard configuration snapshots.

    All boto3 calls are run in a thread pool executor to avoid blocking
    the asyncio event loop.
    """

    def __init__(self) -> None:
        self._client = None

    def _get_client(self) -> Any:
        """Lazily initialize and return the boto3 S3 client."""
        if self._client is None:
            import boto3

            kwargs: Dict[str, Any] = {"region_name": settings.aws_region}
            if settings.aws_access_key_id:
                kwargs["aws_access_key_id"] = settings.aws_access_key_id
                kwargs["aws_secret_access_key"] = settings.aws_secret_access_key
            self._client = boto3.client("s3", **kwargs)
        return self._client

    async def upload_snapshot(
        self,
        device_hostname: str,
        snapshot_id: int,
        config_data: str,
    ) -> str:
        """
        Upload a configuration snapshot to S3.

        Key format: configs/{hostname}/{YYYY-MM-DD}/{snapshot_id}.json

        Args:
            device_hostname: Device hostname (used in the S3 key path).
            snapshot_id: Unique snapshot ID.
            config_data: Raw configuration text to upload.

        Returns:
            S3 object key string.
        """
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        s3_key = f"configs/{device_hostname}/{date_str}/{snapshot_id}.json"

        payload = json.dumps(
            {
                "snapshot_id": snapshot_id,
                "device_hostname": device_hostname,
                "uploaded_at": datetime.now(timezone.utc).isoformat(),
                "config": config_data,
            }
        )

        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            _executor,
            self._upload_sync,
            s3_key,
            payload,
            device_hostname,
            snapshot_id,
        )

        logger.info("Snapshot uploaded to S3", s3_key=s3_key, snapshot_id=snapshot_id)
        return s3_key

    def _upload_sync(
        self,
        s3_key: str,
        payload: str,
        device_hostname: str,
        snapshot_id: int,
    ) -> None:
        client = self._get_client()
        client.put_object(
            Bucket=settings.s3_bucket_name,
            Key=s3_key,
            Body=payload.encode("utf-8"),
            ContentType="application/json",
            Metadata={
                "device_hostname": device_hostname,
                "snapshot_id": str(snapshot_id),
            },
            ServerSideEncryption="AES256",
        )

    async def download_snapshot(self, s3_key: str) -> str:
        """
        Download a configuration snapshot from S3.

        Args:
            s3_key: S3 object key.

        Returns:
            Raw configuration data string.
        """
        loop = asyncio.get_event_loop()
        payload = await loop.run_in_executor(_executor, self._download_sync, s3_key)
        data = json.loads(payload)
        return data.get("config", payload)

    def _download_sync(self, s3_key: str) -> str:
        client = self._get_client()
        response = client.get_object(Bucket=settings.s3_bucket_name, Key=s3_key)
        return response["Body"].read().decode("utf-8")

    async def list_versions(self, device_hostname: str) -> List[Dict[str, Any]]:
        """
        List all snapshot S3 keys for a device with metadata.

        Args:
            device_hostname: Device hostname to list snapshots for.

        Returns:
            List of dicts with keys: s3_key, last_modified, size.
        """
        prefix = f"configs/{device_hostname}/"
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_executor, self._list_sync, prefix)

    def _list_sync(self, prefix: str) -> List[Dict[str, Any]]:
        client = self._get_client()
        paginator = client.get_paginator("list_objects_v2")
        results = []
        for page in paginator.paginate(Bucket=settings.s3_bucket_name, Prefix=prefix):
            for obj in page.get("Contents", []):
                results.append(
                    {
                        "s3_key": obj["Key"],
                        "last_modified": obj["LastModified"].isoformat(),
                        "size_bytes": obj["Size"],
                    }
                )
        return sorted(results, key=lambda x: x["last_modified"], reverse=True)

    def generate_presigned_url(self, s3_key: str, expiry: int = 3600) -> str:
        """
        Generate a presigned GET URL for direct download.

        Args:
            s3_key: S3 object key.
            expiry: URL expiry in seconds (default 1 hour).

        Returns:
            Presigned URL string.
        """
        client = self._get_client()
        return client.generate_presigned_url(
            "get_object",
            Params={"Bucket": settings.s3_bucket_name, "Key": s3_key},
            ExpiresIn=expiry,
        )

    async def delete_snapshot(self, s3_key: str) -> None:
        """Delete a snapshot from S3."""
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(_executor, self._delete_sync, s3_key)
        logger.info("Deleted snapshot from S3", s3_key=s3_key)

    def _delete_sync(self, s3_key: str) -> None:
        client = self._get_client()
        client.delete_object(Bucket=settings.s3_bucket_name, Key=s3_key)
