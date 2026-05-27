"""
OpSecGuard API - Pydantic Request/Response Schemas

Defines the strict data contracts for all API endpoints.
Pydantic v2 is used for fast validation with compiled validators.
"""

from pydantic import BaseModel, Field
from typing import Optional


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    """
    Batch scan request payload.

    Attributes:
        logs: List of raw log line strings to scan for sensitive data.
    """
    logs: list[str] = Field(
        ...,
        min_length=1,
        description="Array of raw log strings to scan for sensitive data leaks.",
    )


# ---------------------------------------------------------------------------
# Response Models
# ---------------------------------------------------------------------------

class LeakInfo(BaseModel):
    """
    Details about a single detected secret leak.

    Attributes:
        type:       Human-readable category of the detected secret.
        line_index: Zero-based index of the log line where the leak was found.
    """
    type: str = Field(..., description="Category of the detected secret (e.g. 'OpenAI API Key').")
    line_index: int = Field(..., description="Zero-based index of the log line containing the leak.")


class ScanResponse(BaseModel):
    """
    Batch scan response payload.

    Attributes:
        leak_detected:  Boolean flag indicating if any leaks were found.
        leaks_found:    List of detected leak details.
        sanitized_logs: The input logs with all detected secrets redacted.
        scan_time_ms:   Wall-clock time taken to scan the batch (milliseconds).
    """
    leak_detected: bool = Field(..., description="True if at least one secret was detected.")
    leaks_found: list[LeakInfo] = Field(default_factory=list, description="Details of each detected leak.")
    sanitized_logs: list[str] = Field(default_factory=list, description="Logs with secrets replaced by redaction tags.")
    scan_time_ms: float = Field(..., description="Processing time in milliseconds.")


class HealthResponse(BaseModel):
    """Health check response."""
    status: str = "healthy"
    service: str = "OpSecGuard API"
    version: str = "1.0.0"


class StreamScanResult(BaseModel):
    """
    Response for a single log line in WebSocket stream mode.

    Attributes:
        line_index:     Index of the line within the stream session.
        leak_detected:  Whether a leak was found in this line.
        leaks:          List of leak details for this line.
        sanitized_line: The redacted version of the log line.
    """
    line_index: int
    leak_detected: bool
    leaks: list[LeakInfo] = Field(default_factory=list)
    sanitized_line: str


class ErrorResponse(BaseModel):
    """Standard error response."""
    detail: str
