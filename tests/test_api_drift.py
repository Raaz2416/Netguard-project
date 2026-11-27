"""Async API integration tests for drift endpoints."""

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.configuration import ConfigurationSnapshot
from src.models.device import Device
from src.models.drift import DriftReport, DriftSeverity, DriftStatus


@pytest_asyncio.fixture
async def sample_drift_report(
    test_db: AsyncSession,
    sample_device: Device,
    sample_snapshot: ConfigurationSnapshot,
) -> DriftReport:
    """Create a sample DriftReport in the test database."""
    report = DriftReport(
        device_id=sample_device.id,
        baseline_snapshot_id=sample_snapshot.id,
        current_snapshot_id=sample_snapshot.id,
        drift_details={"routes": {"iterable_item_removed": {"root[0]": {"network": "0.0.0.0"}}}},
        drift_summary="Default route 0.0.0.0/0 removed",
        severity=DriftSeverity.critical,
        status=DriftStatus.detected,
        rules_violated=["critical_route_missing"],
    )
    test_db.add(report)
    await test_db.commit()
    await test_db.refresh(report)
    return report


@pytest.mark.asyncio
async def test_list_drift_reports_empty(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/drift")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 0
    assert data["items"] == []


@pytest.mark.asyncio
async def test_list_drift_reports_filtered_by_severity(
    client: AsyncClient, sample_drift_report: DriftReport
) -> None:
    resp = await client.get("/api/v1/drift?severity=critical")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 1
    assert data["items"][0]["severity"] == "critical"

    resp_low = await client.get("/api/v1/drift?severity=low")
    assert resp_low.status_code == 200
    assert resp_low.json()["total"] == 0


@pytest.mark.asyncio
async def test_get_drift_by_id(
    client: AsyncClient, sample_drift_report: DriftReport
) -> None:
    resp = await client.get(f"/api/v1/drift/{sample_drift_report.id}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == sample_drift_report.id
    assert data["drift_summary"] == "Default route 0.0.0.0/0 removed"


@pytest.mark.asyncio
async def test_get_drift_not_found(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/drift/99999")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_acknowledge_drift(
    client: AsyncClient, sample_drift_report: DriftReport
) -> None:
    resp = await client.put(
        f"/api/v1/drift/{sample_drift_report.id}/acknowledge",
        json={"comment": "Planned maintenance", "acknowledged_by": "netops-lead"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "acknowledged"
    assert data["acknowledged_by"] == "netops-lead"
    assert data["acknowledged_at"] is not None


@pytest.mark.asyncio
async def test_ignore_drift(
    client: AsyncClient, sample_drift_report: DriftReport
) -> None:
    resp = await client.put(
        f"/api/v1/drift/{sample_drift_report.id}/ignore",
        json={"reason": "Temporary lab change", "ignored_by": "netops-eng"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ignored"


@pytest.mark.asyncio
async def test_drift_stats_summary(
    client: AsyncClient, sample_drift_report: DriftReport
) -> None:
    resp = await client.get("/api/v1/drift/stats/summary")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_reports"] == 1
    assert data["by_severity"]["critical"] == 1
    assert data["by_status"]["detected"] == 1
    assert len(data["by_device"]) == 1
    assert data["by_device"][0]["hostname"] == "core-router-01"
