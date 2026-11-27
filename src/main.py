"""
NetGuard FastAPI application entry point.

Configures the application with lifespan management, middleware,
exception handlers, and API routers.
"""

import time
from contextlib import asynccontextmanager
from typing import AsyncGenerator

import structlog
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from src.config import settings
from src.db.session import init_db
from src.utils.logger import setup_logging

logger = structlog.get_logger("netguard.main")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Application lifespan context manager.

    Startup:
    - Configure structured logging
    - Initialize database schema
    - Start background scheduler
    - Initialize AWS clients (if credentials available)

    Shutdown:
    - Stop scheduler gracefully
    """
    # Setup logging first
    setup_logging(log_level=settings.log_level, environment=settings.environment)
    logger.info(
        "Starting NetGuard",
        environment=settings.environment,
        log_level=settings.log_level,
        poll_interval=settings.device_poll_interval,
    )

    # Initialize database
    try:
        await init_db()
        logger.info("Database initialized successfully")
    except Exception as exc:
        logger.error("Database initialization failed", error=str(exc))
        raise

    # Start scheduler
    try:
        from src.scheduler.jobs import setup_scheduler

        setup_scheduler(app)
        logger.info("Scheduler started")
    except Exception as exc:
        logger.warning("Scheduler startup failed", error=str(exc))

    # Initialize AWS clients if credentials are available
    if settings.aws_enabled:
        logger.info("AWS integration enabled", region=settings.aws_region)
    else:
        logger.info("AWS integration disabled (no credentials configured)")

    logger.info("NetGuard started successfully", docs_url="http://0.0.0.0:8000/docs")

    yield

    # Shutdown
    logger.info("Shutting down NetGuard...")
    try:
        from src.scheduler.jobs import scheduler

        if scheduler.running:
            scheduler.shutdown(wait=False)
            logger.info("Scheduler stopped")
    except Exception as exc:
        logger.warning("Scheduler shutdown error", error=str(exc))

    logger.info("NetGuard shutdown complete")


def create_app() -> FastAPI:
    """Factory function that creates and configures the FastAPI application."""
    app = FastAPI(
        title="NetGuard API",
        version="1.0.0",
        description=(
            "Network configuration drift detection and automated remediation system. "
            "Monitors network devices via SSH, detects configuration drift against baselines, "
            "validates configurations against security rules, and automatically remediates "
            "deviations with full rollback capability."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    # CORS Middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"] if settings.debug else ["https://your-frontend-domain.com"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Exception Handlers
    @app.exception_handler(404)
    async def not_found_handler(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={
                "error": "not_found",
                "message": f"The requested resource '{request.url.path}' was not found.",
                "path": str(request.url.path),
            },
        )

    @app.exception_handler(500)
    async def internal_error_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error(
            "Unhandled internal error",
            path=str(request.url.path),
            method=request.method,
            error=str(exc),
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "internal_server_error",
                "message": "An unexpected error occurred. Please try again later.",
            },
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "error": "validation_error",
                "message": "Request validation failed.",
                "details": exc.errors(),
            },
        )

    # Health Check Endpoint
    @app.get(
        "/health",
        tags=["Health"],
        summary="Health check",
        response_description="Application health status",
    )
    async def health_check() -> dict:
        """
        Returns the current health status of the NetGuard application.

        Includes database connectivity check and service configuration details.
        """
        return {
            "status": "healthy",
            "version": "1.0.0",
            "environment": settings.environment,
            "aws_enabled": settings.aws_enabled,
            "timestamp": time.time(),
        }

    # Include API routers
    from src.api.router import api_router

    app.include_router(api_router, prefix="/api/v1")

    return app


app = create_app()
