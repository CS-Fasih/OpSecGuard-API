"""
OpSecGuard API - Batch Scan Route

POST /v1/scan/batch endpoint for scanning a JSON array of log lines
and returning redacted output with leak analysis.
"""

import time

from fastapi import APIRouter, HTTPException

from app.config import get_settings
from app.models import ScanRequest, ScanResponse
from app.scanner.engine import scan_batch

router = APIRouter(prefix="/v1/scan", tags=["scanning"])


@router.post(
    "/batch",
    response_model=ScanResponse,
    summary="Scan a batch of log lines for sensitive data",
    description=(
        "Accepts a JSON array of raw log strings, scans each line "
        "against all secret detectors, and returns sanitized output "
        "with details of any leaks found."
    ),
    responses={
        200: {"description": "Scan completed successfully."},
        400: {"description": "Invalid request (empty logs or batch too large)."},
        422: {"description": "Validation error in request payload."},
    },
)
def scan_batch_endpoint(request: ScanRequest) -> ScanResponse:
    """
    Batch log scanning endpoint.

    Declared as a standard synchronous `def` (NOT `async def`) so that
    FastAPI automatically runs it in an external thread pool. This is
    critical because scan_batch() is a CPU-bound synchronous operation
    (regex loops with no await points). If declared as `async def`, the
    CPU-heavy work would block the main event loop, freezing all
    concurrent requests, WebSocket streams, and health checks.

    For extremely large batches (> MAX_BATCH_SIZE), a 400 error is returned
    to protect server resources.
    """
    settings = get_settings()

    # Guard: reject oversized batches
    if len(request.logs) > settings.MAX_BATCH_SIZE:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Batch size {len(request.logs)} exceeds maximum "
                f"allowed {settings.MAX_BATCH_SIZE}. Split into smaller batches."
            ),
        )

    # Time the scan for performance monitoring
    start_time = time.perf_counter()

    # Run synchronous sequential scan (no threads — see engine.py for rationale)
    all_leaks, sanitized_logs = scan_batch(request.logs)

    elapsed_ms = (time.perf_counter() - start_time) * 1000.0

    return ScanResponse(
        leak_detected=len(all_leaks) > 0,
        leaks_found=all_leaks,
        sanitized_logs=sanitized_logs,
        scan_time_ms=round(elapsed_ms, 3),
    )
