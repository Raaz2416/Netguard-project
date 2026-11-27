"""Async API integration tests for device endpoints."""

from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient

from src.collector.base import CollectedConfig
from src.models.device import Device


def _device_payload(hostname: str = "switch-01", ip: str = "192.168.10.1") -> dict:
    return {
        "hostname": hostname,
        "ip_address": ip,
        "device_type": "cisco_ios",
        "vendor": "cisco",
        "platform": "ios",
        "ssh_port": 22,
        "username": "admin",
        "password": "SuperSecretPassword123",
    }


@pytest.mark.asyncio
async def test_create_device_success(client: AsyncClient) -> None:
    resp = await client.post("/api/v1/devices", json=_device_payload())
    assert resp.status_code == 201
    data = resp.json()
    assert data["hostname"] == "switch-01"
    assert data["ip_address"] == "192.168.10.1"
    assert "password" not in data
    assert "password_encrypted" not in data


@pytest.mark.asyncio
async def test_create_device_duplicate_hostname_fails(client: AsyncClient) -> None:
    resp1 = await client.post("/api/v1/devices", json=_device_payload())
    assert resp1.status_code == 201

    resp2 = await client.post("/api/v1/devices", json=_device_payload())
    assert resp2.status_code == 409


@pytest.mark.asyncio
async def test_list_devices_empty(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/devices")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_list_devices_with_data(
    client: AsyncClient, sample_device: Device
) -> None:
    resp = await client.get("/api/v1/devices")
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) == 1
    assert items[0]["hostname"] == sample_device.hostname


@pytest.mark.asyncio
async def test_get_device_by_id(
    client: AsyncClient, sample_device: Device
) -> None:
    resp = await client.get(f"/api/v1/devices/{sample_device.id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == sample_device.id


@pytest.mark.asyncio
async def test_get_device_not_found_404(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/devices/99999")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_update_device(
    client: AsyncClient, sample_device: Device
) -> None:
    resp = await client.put(
        f"/api/v1/devices/{sample_device.id}",
        json={"ssh_port": 2222, "username": "netops"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ssh_port"] == 2222
    assert data["username"] == "netops"


@pytest.mark.asyncio
async def test_delete_device_soft_delete(
    client: AsyncClient, sample_device: Device
) -> None:
    resp = await client.delete(f"/api/v1/devices/{sample_device.id}")
    assert resp.status_code == 204

    list_resp = await client.get("/api/v1/devices")
    assert list_resp.status_code == 200
    assert list_resp.json() == []

    get_resp = await client.get(f"/api/v1/devices/{sample_device.id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["is_active"] is False


@pytest.mark.asyncio
async def test_poll_device_returns_snapshot(
    client: AsyncClient, sample_device: Device
) -> None:
    fake_config = CollectedConfig(
        raw_config="hostname core-router-01\n",
        hostname="core-router-01",
        version="15.2(4)M",
        collection_timestamp="2026-01-01T00:00:00+00:00",
        interfaces={},
        routes=[],
        vlans={},
        acls={},
    )
    mock_collector = AsyncMock()
    mock_collector.collect_config.return_value = fake_config

    with patch("src.collector.collector_factory.get_collector", return_value=mock_collector):
        resp = await client.post(f"/api/v1/devices/{sample_device.id}/poll")

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert data["snapshot_id"] is not None
