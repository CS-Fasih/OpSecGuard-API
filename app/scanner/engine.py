"""
OpSecGuard API - Core Scanning & Redaction Engine

Orchestrates all detectors (regex + optional entropy) against log lines
and applies non-overlapping redaction in a single pass.

Performance Architecture:
    - SYNCHRONOUS SEQUENTIAL processing. No threads, no asyncio.to_thread.
    - The GIL makes threading counterproductive for pure CPU-bound regex work.
    - Multi-core scaling is handled at the PROCESS level via Uvicorn --workers N.
    - All regex patterns are pre-compiled at import time (zero per-request cost).
    - Redaction uses a sorted merge + single-pass string rebuild.
"""

from app.scanner.detectors import run_detectors, DetectorMatch
from app.scanner.entropy import detect_high_entropy
from app.config import get_settings
from app.models import LeakInfo


def scan_line(line: str, line_index: int) -> tuple[list[LeakInfo], str]:
    """
    Scan a single log line for secrets and produce the redacted output.

    Steps:
        1. Run all pre-compiled regex detectors (tight loop, no overhead).
        2. If ENABLE_ENTROPY is True, run the Shannon entropy detector.
        3. Merge all matches, resolve overlaps (longest match wins).
        4. Build the redacted string in a single left-to-right pass.

    Args:
        line:       Raw log line string.
        line_index: Position of this line in the batch (for reporting).

    Returns:
        Tuple of (leaks: list[LeakInfo], sanitized_line: str).
    """
    settings = get_settings()

    # ------------------------------------------------------------------
    # Step 1: Collect all detector matches
    # ------------------------------------------------------------------
    detector_matches: list[DetectorMatch] = run_detectors(line)

    # Step 2: Optional entropy detection (completely skipped if disabled)
    if settings.ENABLE_ENTROPY:
        entropy_matches = detect_high_entropy(
            line,
            threshold=settings.ENTROPY_THRESHOLD,
            min_length=settings.ENTROPY_MIN_LENGTH,
        )
        for em in entropy_matches:
            # Avoid double-flagging regions already caught by regex detectors
            already_covered = any(
                dm.start <= em.start and dm.end >= em.end
                for dm in detector_matches
            )
            if not already_covered:
                detector_matches.append(
                    DetectorMatch(
                        secret_type="High-Entropy String",
                        start=em.start,
                        end=em.end,
                        redaction_tag="[REDACTED_HIGH_ENTROPY]",
                    )
                )

    # ------------------------------------------------------------------
    # Step 3: No matches → fast path (no string rebuild needed)
    # ------------------------------------------------------------------
    if not detector_matches:
        return [], line

    # ------------------------------------------------------------------
    # Step 4: Sort matches by start position, resolve overlaps
    # ------------------------------------------------------------------
    # Sort by start position ascending, then by span length descending
    # (longest match wins when overlapping).
    detector_matches.sort(key=lambda m: (m.start, -(m.end - m.start)))

    # Merge overlapping matches: keep the longest / first match
    merged: list[DetectorMatch] = []
    for match in detector_matches:
        if merged and match.start < merged[-1].end:
            # This match overlaps with the previous one — skip it
            # (the previous, longer match takes precedence)
            continue
        merged.append(match)

    # ------------------------------------------------------------------
    # Step 5: Build redacted string in a single left-to-right pass
    # ------------------------------------------------------------------
    parts: list[str] = []
    leaks: list[LeakInfo] = []
    cursor = 0

    for match in merged:
        # Append the clean text before this match
        parts.append(line[cursor:match.start])
        # Append the redaction tag
        parts.append(match.redaction_tag)
        # Record the leak
        leaks.append(
            LeakInfo(
                type=match.secret_type,
                line_index=line_index,
            )
        )
        cursor = match.end

    # Append any remaining text after the last match
    parts.append(line[cursor:])

    sanitized_line = "".join(parts)
    return leaks, sanitized_line


def scan_batch(logs: list[str]) -> tuple[list[LeakInfo], list[str]]:
    """
    Scan a batch of log lines synchronously and sequentially.

    WHY SYNCHRONOUS:
        Python's GIL prevents true parallel execution of CPU-bound code
        across threads. Using asyncio.to_thread or ThreadPoolExecutor for
        regex matching creates thread-context-switching overhead that
        SLOWS DOWN processing compared to a simple sequential loop.
        Multi-core parallelism is achieved at the PROCESS level via
        Uvicorn's --workers flag.

    Args:
        logs: List of raw log line strings.

    Returns:
        Tuple of (all_leaks: list[LeakInfo], sanitized_logs: list[str]).
    """
    all_leaks: list[LeakInfo] = []
    sanitized_logs: list[str] = []

    for idx, line in enumerate(logs):
        leaks, sanitized = scan_line(line, idx)
        if leaks:
            all_leaks.extend(leaks)
        sanitized_logs.append(sanitized)

    return all_leaks, sanitized_logs
