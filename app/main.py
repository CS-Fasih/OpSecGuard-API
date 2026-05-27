"""
OpSecGuard API - FastAPI Application Entry Point

Assembles the application with all routes, middleware, and lifecycle hooks.

Production Deployment:
    uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4

    Multi-worker mode gives true process-level parallelism for CPU-bound
    regex scanning, bypassing the GIL limitation entirely.
"""

import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.models import HealthResponse
from app.routes.batch import router as batch_router
from app.routes.stream import router as stream_router


# ---------------------------------------------------------------------------
# Logging Configuration
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("opsecguard")


# ---------------------------------------------------------------------------
# Application Lifespan
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan handler.

    Startup:
        - Validates configuration
        - Logs startup info (entropy flag, max batch size)

    Shutdown:
        - Logs clean shutdown
    """
    settings = get_settings()
    logger.info("=" * 60)
    logger.info("OpSecGuard API v1.0.0 starting...")
    logger.info("  Entropy detector: %s", "ENABLED" if settings.ENABLE_ENTROPY else "DISABLED")
    logger.info("  Max batch size:   %d", settings.MAX_BATCH_SIZE)
    logger.info("  Workers:          %d", settings.WORKERS)
    logger.info("=" * 60)
    yield
    logger.info("OpSecGuard API shutting down.")


# ---------------------------------------------------------------------------
# FastAPI Application
# ---------------------------------------------------------------------------
app = FastAPI(
    title="OpSecGuard API",
    description=(
        "A lightweight, production-ready microservice that scans real-time "
        "application logs for sensitive data leaks (API keys, secrets, "
        "credentials) and redacts them instantly."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def timing_middleware(request: Request, call_next):
    """
    Injects X-Process-Time header into every response for latency monitoring.
    """
    start = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.3f}"
    return response


# ---------------------------------------------------------------------------
# Route Registration
# ---------------------------------------------------------------------------
app.include_router(batch_router)
app.include_router(stream_router)


# ---------------------------------------------------------------------------
# Health Check
# ---------------------------------------------------------------------------
@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["health"],
    summary="Service health check",
)
async def health_check() -> HealthResponse:
    """Returns service health status."""
    return HealthResponse()


# ---------------------------------------------------------------------------
# Global Exception Handler
# ---------------------------------------------------------------------------
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Catch-all handler that prevents stack traces from leaking to clients."""
    logger.error("Unhandled exception on %s %s: %s", request.method, request.url, str(exc))
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error. Check server logs for details."},
    )
