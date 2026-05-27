"""
OpSecGuard API - Configuration Module

Centralized settings management using pydantic-settings.
All configuration is driven by environment variables with safe defaults.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.

    Environment Variables:
        HOST:               Server bind address (default: 0.0.0.0)
        PORT:               Server bind port (default: 8000)
        LOG_LEVEL:          Logging verbosity (default: info)
        MAX_BATCH_SIZE:     Maximum number of log lines per batch request (default: 50000)
        ENABLE_ENTROPY:     Toggle Shannon entropy detector (default: False).
                            Disabled by default to avoid CPU overhead from
                            per-token math.log2 computation on every log line.
        ENTROPY_THRESHOLD:  Minimum Shannon entropy to flag a token (default: 4.5)
        ENTROPY_MIN_LENGTH: Minimum token length for entropy analysis (default: 20)
        WORKERS:            Number of Uvicorn worker processes (default: 4)
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
    )

    # --- Server ---
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    LOG_LEVEL: str = "info"

    # --- Scanner ---
    MAX_BATCH_SIZE: int = 50_000
    ENABLE_ENTROPY: bool = False
    ENTROPY_THRESHOLD: float = 4.5
    ENTROPY_MIN_LENGTH: int = 20

    # --- Deployment ---
    WORKERS: int = 4


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Cached settings singleton.
    Parsed once on first access, reused for the lifetime of the process.
    """
    return Settings()
