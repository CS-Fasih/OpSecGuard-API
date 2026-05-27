"""
OpSecGuard API - Secret Detectors

Pre-compiled, ReDoS-safe regex patterns for detecting sensitive data in log lines.

Architecture Decisions:
    1. ALL patterns are compiled at module import time (once per process).
    2. Every pattern uses bounded character classes — no nested quantifiers,
       no overlapping alternations, no unbounded wildcards.
    3. Database URI patterns isolate the password portion only, redacting
       credentials while preserving the rest of the URI structure.
    4. Stripe patterns are matched BEFORE the generic OpenAI pattern to
       avoid false classification (both start with 'sk_'/'sk-').

ReDoS Safety:
    - No pattern contains (a+)+, (a|a)*, or similar catastrophic constructs.
    - All quantifiers operate on disjoint character classes.
    - Worst-case matching is O(n) where n is the line length.
"""

import re
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True, slots=True)
class DetectorMatch:
    """
    Immutable result from a single detector match.

    Attributes:
        secret_type:    Human-readable category name.
        start:          Start index of the match in the original string.
        end:            End index of the match in the original string.
        redaction_tag:  Replacement string for the matched secret.
    """
    secret_type: str
    start: int
    end: int
    redaction_tag: str


@dataclass(frozen=True, slots=True)
class Detector:
    """
    A compiled regex detector with its metadata.

    Attributes:
        name:           Human-readable name (e.g. "OpenAI API Key").
        pattern:        Pre-compiled regex pattern object.
        redaction_tag:  String to replace matched content with.
        group:          Optional regex group index for partial redaction
                        (e.g. redacting only the password in a URI).
    """
    name: str
    pattern: re.Pattern
    redaction_tag: str
    group: Optional[int] = None


# ---------------------------------------------------------------------------
# Detector Definitions
# ---------------------------------------------------------------------------
# ORDERING MATTERS: More specific patterns (Stripe) must precede more
# general ones (OpenAI) to prevent misclassification.

DETECTORS: tuple[Detector, ...] = (

    # --- Stripe Keys (must come before OpenAI to avoid sk_ overlap) ---
    Detector(
        name="Stripe Live Secret Key",
        pattern=re.compile(r"sk_live_[A-Za-z0-9]{24,100}"),
        redaction_tag="[REDACTED_STRIPE_LIVE_KEY]",
    ),
    Detector(
        name="Stripe Test Secret Key",
        pattern=re.compile(r"sk_test_[A-Za-z0-9]{24,100}"),
        redaction_tag="[REDACTED_STRIPE_TEST_KEY]",
    ),

    # --- OpenAI API Key ---
    # Matches sk-proj-..., sk-... with minimum 20 alphanumeric chars.
    # Stripe patterns above will match first for sk_live_/sk_test_ prefixes.
    Detector(
        name="OpenAI API Key",
        pattern=re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,200}"),
        redaction_tag="[REDACTED_OPENAI_KEY]",
    ),

    # --- AWS Access Key ID ---
    # Exactly 20 chars: AKIA followed by 16 uppercase alphanumerics.
    Detector(
        name="AWS Access Key ID",
        pattern=re.compile(r"AKIA[0-9A-Z]{16}"),
        redaction_tag="[REDACTED_AWS_ACCESS_KEY]",
    ),

    # --- AWS Secret Access Key ---
    # Bounded wildcard [^=:\s]{0,20} prevents runaway scanning on long lines.
    Detector(
        name="AWS Secret Access Key",
        pattern=re.compile(
            r"(?:aws_secret_access_key|aws_secret|secret_access_key)"
            r"[^=:\s]{0,20}[=:]\s*[A-Za-z0-9/+=]{40}"
        ),
        redaction_tag="[REDACTED_AWS_SECRET_KEY]",
    ),

    # --- GitHub Personal Access Token ---
    Detector(
        name="GitHub Token",
        pattern=re.compile(r"gh[ps]_[A-Za-z0-9]{36,255}"),
        redaction_tag="[REDACTED_GITHUB_TOKEN]",
    ),

    # --- Generic Bearer/Authorization Token ---
    Detector(
        name="Bearer Token",
        pattern=re.compile(r"[Bb]earer\s+[A-Za-z0-9\-._~+/]{20,500}"),
        redaction_tag="[REDACTED_BEARER_TOKEN]",
    ),

    # --- MongoDB Connection String ---
    # Captures the full URI: mongodb(+srv)://user:pass@host/db?options
    # The password portion (between : and @) is isolated for redaction.
    Detector(
        name="MongoDB Connection String",
        pattern=re.compile(
            r"mongodb(?:\+srv)?://"
            r"[A-Za-z0-9._~%!$&'()*+,;=-]{1,100}"  # username (bounded)
            r":"
            r"([A-Za-z0-9._~%!$&'()*+,;=-]{1,200})"  # password (group 1, bounded)
            r"@"
            r"[^\s]{1,500}"  # host + remainder (bounded)
        ),
        redaction_tag="[REDACTED_PASSWORD]",
        group=1,  # Only redact the password portion
    ),

    # --- PostgreSQL Connection String ---
    # Same strategy: isolate the password between : and @ for redaction.
    Detector(
        name="PostgreSQL Connection String",
        pattern=re.compile(
            r"postgres(?:ql)?://"
            r"[A-Za-z0-9._~%!$&'()*+,;=-]{1,100}"  # username (bounded)
            r":"
            r"([A-Za-z0-9._~%!$&'()*+,;=-]{1,200})"  # password (group 1, bounded)
            r"@"
            r"[^\s]{1,500}"  # host + remainder (bounded)
        ),
        redaction_tag="[REDACTED_PASSWORD]",
        group=1,  # Only redact the password portion
    ),

    # --- Private Key Block ---
    Detector(
        name="Private Key",
        pattern=re.compile(r"-----BEGIN\s(?:RSA\s)?PRIVATE\sKEY-----"),
        redaction_tag="[REDACTED_PRIVATE_KEY]",
    ),
)


def run_detectors(line: str) -> list[DetectorMatch]:
    """
    Run all compiled detectors against a single log line.

    This is a tight synchronous loop — no threads, no async overhead.
    Each detector's compiled pattern runs in O(n) time against the line.

    Args:
        line: A single raw log line string.

    Returns:
        List of DetectorMatch objects for all secrets found in the line.
        If a detector uses group-based partial redaction (e.g. DB URIs),
        only the group span is reported as the match region.
    """
    matches: list[DetectorMatch] = []

    for detector in DETECTORS:
        for m in detector.pattern.finditer(line):
            if detector.group is not None:
                # Partial redaction: only the captured group (e.g. password)
                start = m.start(detector.group)
                end = m.end(detector.group)
            else:
                # Full match redaction
                start = m.start()
                end = m.end()

            matches.append(
                DetectorMatch(
                    secret_type=detector.name,
                    start=start,
                    end=end,
                    redaction_tag=detector.redaction_tag,
                )
            )

    return matches
