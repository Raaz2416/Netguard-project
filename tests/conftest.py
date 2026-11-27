"""
Pytest fixtures for NetGuard tests.

Uses an in-memory SQLite async database with JSONB compilation support
for fast, isolated unit and API integration tests.
"""

import asyncio
from typing import AsyncGenerator, Generator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.ext.compiler import compiles

from src.db.session import Base, get_db
from src.main import create_app
from src.models.configuration import ConfigurationSnapshot
from src.models.device import Device
from src.utils.checksum import compute_config_checksum
from src.utils.crypto import encrypt_credential


@compiles(JSONB, "sqlite")
def _compile_jsonb_sqlite(type_: JSONB, compiler: object, **kw: object) -> str:
    """Allow PostgreSQL JSONB columns to compile as JSON in SQLite tests."""
    return "JSON"


TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"


@pytest.fixture(scope="session")
def event_loop() -> Generator[asyncio.AbstractEventLoop, None, None]:
    """Create a session-scoped event loop for async tests."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest_asyncio.fixture
async def test_engine():
    """Create an in-memory SQLite async engine and initialize schema."""
    import src.models  # noqa: F401

    engine = create_async_engine(TEST_DATABASE_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def test_db(test_engine) -> AsyncGenerator[AsyncSession, None]:
    """Provide an isolated async database session per test."""
    session_factory = async_sessionmaker(
        test_engine, class_=AsyncSession, expire_on_commit=False
    )
    async with session_factory() as session:
        yield session


@pytest_asyncio.fixture
async def client(test_db: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    """Provide an httpx AsyncClient with get_db overridden to use test_db."""
    app = create_app()

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        try:
            yield test_db
            await test_db.commit()
        except Exception:
            await test_db.rollback()
            raise

    app.dependency_overrides[get_db] = override_get_db

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as ac:
        yield ac

    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def sample_device(test_db: AsyncSession) -> Device:
    """Create and persist a sample network device."""
    device = Device(
        hostname="core-router-01",
        ip_address="192.168.1.1",
        device_type="cisco_ios",
        vendor="cisco",
        platform="ios",
        ssh_port=22,
        username="admin",
        password_encrypted=encrypt_credential("secret123"),
        status="reachable",
        is_active=True,
    )
    test_db.add(device)
    await test_db.commit()
    await test_db.refresh(device)
    return device


@pytest_asyncio.fixture
async def sample_snapshot(test_db: AsyncSession, sample_device: Device) -> ConfigurationSnapshot:
    """Create and persist a baseline configuration snapshot."""
    raw = (
        "hostname core-router-01\n"
        "interface GigabitEthernet0/0\n"
        " description WAN Uplink Primary\n"
        " ip address 10.0.0.1 255.255.255.0\n"
        " no shutdown\n"
        "ip route 0.0.0.0 0.0.0.0 10.0.0.254\n"
    )
    snapshot = ConfigurationSnapshot(
        device_id=sample_device.id,
        snapshot_data={
            "hostname": "core-router-01",
            "version": "15.2(4)M",
            "collection_timestamp": "2026-01-01T00:00:00+00:00",
            "interfaces": {
                "GigabitEthernet0/0": {
                    "status": "up",
                    "line_protocol": "up",
                    "ip_address": "10.0.0.1",
                    "mask": "255.255.255.0",
                    "prefix_len": 24,
                    "description": "WAN Uplink Primary",
                }
            },
            "routes": [
                {
                    "network": "0.0.0.0",
                    "prefix_len": 0,
                    "next_hop": "10.0.0.254",
                    "protocol": "static",
                    "metric": 0,
                }
            ],
            "vlans": {
                "1": {"name": "default", "status": "active", "interfaces": []},
                "100": {"name": "management", "status": "active", "interfaces": []},
            },
            "acls": {
                "MANAGEMENT-ACCESS": {
                    "type": "extended",
                    "entries": [
                        {
                            "sequence": 10,
                            "action": "permit",
                            "protocol": "tcp",
                            "src": "10.100.0.0/24",
                            "dst": "any",
                            "extra": "eq 22",
                        }
                    ],
                }
            },
        },
        raw_config=raw,
        is_baseline=True,
        checksum=compute_config_checksum(raw),
        collection_method="netmiko",
    )
    test_db.add(snapshot)
    await test_db.commit()
    await test_db.refresh(snapshot)
    return snapshot


@pytest.fixture
def mock_netmiko_response() -> str:
    """Return realistic Cisco IOS 'show running-config' output."""
    return (
        "Building configuration...\n"
        "Current configuration : 1420 bytes\n"
        "!\n"
        "version 15.2\n"
        "hostname core-router-01\n"
        "!\n"
        "interface Loopback0\n"
        " description Management Loopback\n"
        " ip address 10.255.0.1 255.255.255.255\n"
        "!\n"
        "interface GigabitEthernet0/0\n"
        " description WAN Uplink Primary\n"
        " ip address 10.0.0.1 255.255.255.0\n"
        " no shutdown\n"
        "!\n"
        "ip route 0.0.0.0 0.0.0.0 10.0.0.254\n"
        "ip route 10.0.0.0 255.0.0.0 10.0.0.254\n"
        "!\n"
        "ip access-list extended MANAGEMENT-ACCESS\n"
        " permit tcp 10.100.0.0 0.0.0.255 any eq 22\n"
        "!\n"
        "end\n"
    )
