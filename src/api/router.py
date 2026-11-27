"""API router aggregator — includes all sub-routers."""

from fastapi import APIRouter

from src.api import audit, devices, drift, remediation, snapshots

api_router = APIRouter()

api_router.include_router(devices.router, prefix="/devices", tags=["Devices"])
api_router.include_router(snapshots.router, prefix="/snapshots", tags=["Snapshots"])
api_router.include_router(drift.router, prefix="/drift", tags=["Drift"])
api_router.include_router(remediation.router, prefix="/remediation", tags=["Remediation"])
api_router.include_router(audit.router, prefix="/audit", tags=["Audit"])
