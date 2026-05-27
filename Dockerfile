# ============================================================================
# OpSecGuard API - Production Dockerfile
#
# Multi-stage build optimized for minimal image size and fast startup.
# Includes google-re2 for linear-time regex guarantees in production.
#
# Build:  docker build -t opsecguard-api .
# Run:    docker run -p 8000:8000 opsecguard-api
# ============================================================================

# ---------------------------------------------------------------------------
# Stage 1: Builder — install dependencies with build tools
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS builder

# Install build dependencies for google-re2 (requires C++ compiler + libre2)
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        build-essential \
        libre2-dev \
        pkg-config && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy and install Python dependencies
COPY requirements.txt requirements-docker.txt ./
RUN pip install --no-cache-dir --prefix=/install \
    -r requirements.txt \
    -r requirements-docker.txt

# ---------------------------------------------------------------------------
# Stage 2: Runtime — minimal production image
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS runtime

# Install only the runtime shared library for re2
RUN apt-get update && \
    apt-get install -y --no-install-recommends libre2-9 && \
    rm -rf /var/lib/apt/lists/*

# Copy installed Python packages from builder
COPY --from=builder /install /usr/local

# Create non-root user for security
RUN useradd --create-home --shell /bin/bash opsecguard
USER opsecguard

WORKDIR /home/opsecguard/app

# Copy application code
COPY --chown=opsecguard:opsecguard app/ ./app/

# Expose port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

# Environment defaults
ENV HOST=0.0.0.0 \
    PORT=8000 \
    WORKERS=4 \
    LOG_LEVEL=info \
    ENABLE_ENTROPY=false \
    MAX_BATCH_SIZE=50000

# Run with multi-worker Uvicorn for true process-level parallelism
CMD ["python", "-m", "uvicorn", "app.main:app", \
     "--host", "0.0.0.0", \
     "--port", "8000", \
     "--workers", "4", \
     "--log-level", "info", \
     "--access-log"]
