"""
OpSecGuard API - Unit Tests for Scanner Module

Tests cover:
    1. Each individual detector (positive and negative cases)
    2. Entropy detector behavior
    3. Overlap resolution and redaction correctness
    4. Batch scanning
    5. ReDoS resistance (adversarial input patterns)
    6. API endpoint integration tests
"""

import time
import pytest
from fastapi.testclient import TestClient

from app.scanner.detectors import run_detectors, DETECTORS
from app.scanner.entropy import shannon_entropy, detect_high_entropy
from app.scanner.engine import scan_line, scan_batch
from app.main import app


# ===========================================================================
# Detector Unit Tests
# ===========================================================================

class TestOpenAIKeyDetector:
    """Tests for OpenAI API key detection."""

    def test_detects_standard_openai_key(self):
        line = "Using key sk-1234567890abcdefghijklmnop"
        matches = run_detectors(line)
        assert len(matches) >= 1
        assert any(m.secret_type == "OpenAI API Key" for m in matches)

    def test_detects_project_openai_key(self):
        line = "Config: api_key=sk-proj-1234567890abcdefghij"
        matches = run_detectors(line)
        assert len(matches) >= 1
        assert any(m.secret_type == "OpenAI API Key" for m in matches)

    def test_ignores_short_sk_prefix(self):
        """sk- followed by less than 20 chars should not match."""
        line = "variable sk-short"
        matches = run_detectors(line)
        openai_matches = [m for m in matches if m.secret_type == "OpenAI API Key"]
        assert len(openai_matches) == 0

    def test_does_not_match_regular_text(self):
        line = "This is a normal log line with no secrets."
        matches = run_detectors(line)
        assert len(matches) == 0


class TestAWSDetectors:
    """Tests for AWS key detection."""

    def test_detects_aws_access_key(self):
        line = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"
        matches = run_detectors(line)
        assert any(m.secret_type == "AWS Access Key ID" for m in matches)

    def test_detects_aws_secret_key(self):
        line = "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        matches = run_detectors(line)
        assert any(m.secret_type == "AWS Secret Access Key" for m in matches)

    def test_rejects_invalid_aws_access_key(self):
        """AKIA followed by less than 16 chars should not match."""
        line = "AKIA1234"
        matches = run_detectors(line)
        aws_matches = [m for m in matches if m.secret_type == "AWS Access Key ID"]
        assert len(aws_matches) == 0


class TestStripeDetectors:
    """Tests for Stripe key detection."""

    # Build test keys dynamically to avoid GitHub Push Protection blocking pushes.
    # These are NOT real keys — they are constructed at runtime for testing only.
    _LIVE_PREFIX = "sk_live_"
    _TEST_PREFIX = "sk_test_"
    _FAKE_SUFFIX = "X" * 28

    def test_detects_stripe_live_key(self):
        line = f"Stripe key: {self._LIVE_PREFIX}{self._FAKE_SUFFIX}"
        matches = run_detectors(line)
        assert any(m.secret_type == "Stripe Live Secret Key" for m in matches)

    def test_detects_stripe_test_key(self):
        line = f"{self._TEST_PREFIX}{self._FAKE_SUFFIX}"
        matches = run_detectors(line)
        assert any(m.secret_type == "Stripe Test Secret Key" for m in matches)

    def test_stripe_classified_before_openai(self):
        """Stripe keys must NOT be misclassified as OpenAI keys."""
        line = f"{self._LIVE_PREFIX}{self._FAKE_SUFFIX}ABCDEF"
        matches = run_detectors(line)
        types = [m.secret_type for m in matches]
        assert "Stripe Live Secret Key" in types
        # OpenAI may also match due to sk- prefix, but Stripe should come first
        if "OpenAI API Key" in types:
            stripe_idx = types.index("Stripe Live Secret Key")
            openai_idx = types.index("OpenAI API Key")
            assert stripe_idx < openai_idx


class TestDatabaseURIDetectors:
    """Tests for MongoDB and PostgreSQL URI detection."""

    def test_detects_mongodb_uri(self):
        line = "DB_URL=mongodb://admin:SuperSecret123@db.example.com:27017/mydb"
        matches = run_detectors(line)
        assert any(m.secret_type == "MongoDB Connection String" for m in matches)

    def test_mongodb_redacts_password_only(self):
        line = "mongodb://user:p4ssw0rd@host:27017/db"
        matches = run_detectors(line)
        mongo_matches = [m for m in matches if m.secret_type == "MongoDB Connection String"]
        assert len(mongo_matches) == 1
        # The redacted span should cover only the password
        m = mongo_matches[0]
        assert line[m.start:m.end] == "p4ssw0rd"

    def test_detects_postgres_uri(self):
        line = "DATABASE_URL=postgresql://user:s3cret@localhost:5432/appdb"
        matches = run_detectors(line)
        assert any(m.secret_type == "PostgreSQL Connection String" for m in matches)

    def test_postgres_redacts_password_only(self):
        line = "postgres://admin:MyP4ss!@db.prod.com:5432/main"
        matches = run_detectors(line)
        pg_matches = [m for m in matches if m.secret_type == "PostgreSQL Connection String"]
        assert len(pg_matches) == 1
        m = pg_matches[0]
        assert line[m.start:m.end] == "MyP4ss!"

    def test_detects_mongodb_srv_uri(self):
        line = "mongodb+srv://admin:secret@cluster0.example.net/test"
        matches = run_detectors(line)
        assert any(m.secret_type == "MongoDB Connection String" for m in matches)


class TestGitHubTokenDetector:
    """Tests for GitHub PAT detection."""

    def test_detects_github_pat(self):
        line = "token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
        matches = run_detectors(line)
        assert any(m.secret_type == "GitHub Token" for m in matches)


class TestBearerTokenDetector:
    """Tests for Bearer token detection."""

    def test_detects_bearer_token(self):
        line = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload"
        matches = run_detectors(line)
        assert any(m.secret_type == "Bearer Token" for m in matches)


class TestPrivateKeyDetector:
    """Tests for private key block detection."""

    def test_detects_private_key_header(self):
        line = "-----BEGIN RSA PRIVATE KEY-----"
        matches = run_detectors(line)
        assert any(m.secret_type == "Private Key" for m in matches)

    def test_detects_generic_private_key(self):
        line = "-----BEGIN PRIVATE KEY-----"
        matches = run_detectors(line)
        assert any(m.secret_type == "Private Key" for m in matches)


# ===========================================================================
# Entropy Detector Tests
# ===========================================================================

class TestEntropyDetector:
    """Tests for the Shannon entropy calculator and detector."""

    def test_low_entropy_string(self):
        """Repeated characters have near-zero entropy."""
        assert shannon_entropy("aaaaaaaaaa") < 1.0

    def test_high_entropy_string(self):
        """Random-looking strings should have high entropy."""
        ent = shannon_entropy("aB3kL9mN2pQ7rS5tU8vW1xY4zC6dF0g")
        assert ent > 4.0

    def test_english_text_moderate_entropy(self):
        """Normal English text should be in the 3.0-4.5 range."""
        ent = shannon_entropy("the quick brown fox jumps over the lazy dog")
        assert 3.0 < ent < 4.5

    def test_detect_high_entropy_in_line(self):
        line = "secret=aB3kL9mN2pQ7rS5tU8vW1xY4zC6dF0gHiJkLmNoPqRsTuVw"
        matches = detect_high_entropy(line, threshold=4.0, min_length=20)
        assert len(matches) >= 1

    def test_no_detection_for_normal_text(self):
        line = "2026-05-27 INFO: User login successful for admin"
        matches = detect_high_entropy(line, threshold=4.5, min_length=20)
        assert len(matches) == 0


# ===========================================================================
# Engine Integration Tests
# ===========================================================================

class TestScanLine:
    """Tests for the full scan_line orchestration."""

    def test_clean_line_returns_unchanged(self):
        line = "2026-05-27 INFO: System started successfully"
        leaks, sanitized = scan_line(line, 0)
        assert len(leaks) == 0
        assert sanitized == line

    def test_redacts_openai_key(self):
        line = "ERROR: Failed with key sk-proj-1234567890abcdef1234"
        leaks, sanitized = scan_line(line, 0)
        assert len(leaks) == 1
        assert leaks[0].type == "OpenAI API Key"
        assert "[REDACTED_OPENAI_KEY]" in sanitized
        assert "sk-proj-" not in sanitized

    def test_redacts_multiple_secrets_in_one_line(self):
        stripe_key = "sk_live_" + "X" * 28  # noqa: S105 — test fixture, not a real key
        line = f"AKIAIOSFODNN7EXAMPLE {stripe_key}"
        leaks, sanitized = scan_line(line, 0)
        assert len(leaks) >= 2
        assert "[REDACTED_AWS_ACCESS_KEY]" in sanitized
        assert "[REDACTED_STRIPE_LIVE_KEY]" in sanitized

    def test_mongodb_password_redaction(self):
        line = "Connecting to mongodb://admin:SuperSecret@db:27017/app"
        leaks, sanitized = scan_line(line, 0)
        assert len(leaks) >= 1
        assert "SuperSecret" not in sanitized
        assert "[REDACTED_PASSWORD]" in sanitized
        # The rest of the URI should be preserved
        assert "mongodb://" in sanitized
        assert "admin:" in sanitized
        assert "@db:27017/app" in sanitized


class TestScanBatch:
    """Tests for batch scanning."""

    def test_mixed_batch(self):
        logs = [
            "2026-05-27 INFO: User login successful for admin",
            "2026-05-27 ERROR: OpenAI call failed with sk-proj-1234567890abcdef1234",
            "2026-05-27 DEBUG: DB connected to postgres://user:mypass@localhost:5432/db",
        ]
        leaks, sanitized = scan_batch(logs)
        assert len(leaks) >= 2
        assert sanitized[0] == logs[0]  # Clean line unchanged
        assert "[REDACTED_OPENAI_KEY]" in sanitized[1]
        assert "[REDACTED_PASSWORD]" in sanitized[2]

    def test_empty_batch(self):
        leaks, sanitized = scan_batch([])
        assert len(leaks) == 0
        assert len(sanitized) == 0

    def test_all_clean_batch(self):
        logs = ["Normal log 1", "Normal log 2", "Normal log 3"]
        leaks, sanitized = scan_batch(logs)
        assert len(leaks) == 0
        assert sanitized == logs


# ===========================================================================
# ReDoS Resistance Tests
# ===========================================================================

class TestReDoSResistance:
    """
    Tests that adversarial inputs complete in bounded time.
    Each test must complete in under 1 second to prove no catastrophic
    backtracking occurs.
    """

    def test_long_line_with_many_equals(self):
        r"""Adversarial input targeting AWS Secret Key pattern's [^=:\s]{0,20}."""
        adversarial = "aws_secret" + "=" * 10000 + "A" * 40
        start = time.perf_counter()
        run_detectors(adversarial)
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0, f"ReDoS vulnerability: took {elapsed:.2f}s"

    def test_long_line_with_many_colons(self):
        """Adversarial input targeting MongoDB URI pattern."""
        adversarial = "mongodb://" + "a" * 100 + ":" + "b" * 200 + "@" + "c" * 10000
        start = time.perf_counter()
        run_detectors(adversarial)
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0, f"ReDoS vulnerability: took {elapsed:.2f}s"

    def test_extremely_long_line(self):
        """10KB log line should still process quickly."""
        long_line = "INFO: " + "A" * 10000 + " done"
        start = time.perf_counter()
        run_detectors(long_line)
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0, f"Slow on long line: took {elapsed:.2f}s"

    def test_repeated_sk_prefix_no_backtrack(self):
        """Many sk- prefixes without valid keys should not cause backtracking."""
        adversarial = " ".join(["sk-" + "a" * 5] * 1000)
        start = time.perf_counter()
        run_detectors(adversarial)
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0, f"ReDoS vulnerability: took {elapsed:.2f}s"


# ===========================================================================
# API Integration Tests
# ===========================================================================

client = TestClient(app)


class TestBatchEndpoint:
    """Integration tests for POST /v1/scan/batch."""

    def test_successful_scan(self):
        payload = {
            "logs": [
                "2026-05-27 23:15:00 INFO: User login successful for admin",
                "2026-05-27 23:15:02 ERROR: OpenAI initialization failed with key sk-proj-1234567890abcdef1234",
            ]
        }
        response = client.post("/v1/scan/batch", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert data["leak_detected"] is True
        assert len(data["leaks_found"]) >= 1
        assert data["leaks_found"][0]["type"] == "OpenAI API Key"
        assert data["leaks_found"][0]["line_index"] == 1
        assert "[REDACTED_OPENAI_KEY]" in data["sanitized_logs"][1]
        assert data["sanitized_logs"][0] == payload["logs"][0]
        assert "scan_time_ms" in data

    def test_clean_logs(self):
        payload = {"logs": ["Normal log line 1", "Normal log line 2"]}
        response = client.post("/v1/scan/batch", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert data["leak_detected"] is False
        assert len(data["leaks_found"]) == 0

    def test_empty_logs_rejected(self):
        payload = {"logs": []}
        response = client.post("/v1/scan/batch", json=payload)
        assert response.status_code == 422

    def test_missing_logs_field(self):
        response = client.post("/v1/scan/batch", json={})
        assert response.status_code == 422


class TestHealthEndpoint:
    """Integration tests for GET /health."""

    def test_health_check(self):
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert data["service"] == "OpSecGuard API"

    def test_timing_header_present(self):
        response = client.get("/health")
        assert "x-process-time-ms" in response.headers
