"""
OpSecGuard API - Shannon Entropy Calculator

Detects high-entropy strings that may be raw secrets, passwords,
or private key material not caught by deterministic regex patterns.

Performance Note:
    This module is GATED by the ENABLE_ENTROPY config flag (default: False).
    When disabled, the engine completely bypasses this module — zero CPU cost.
    When enabled, it adds ~0.1ms per log line for tokenization + entropy math.
"""

import math
import re
from collections import Counter
from dataclasses import dataclass


# Pre-compiled token splitter: splits on whitespace and common delimiters.
# Bounded character class, no backtracking risk.
_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9/+=_\-.]{1,1000}")


@dataclass(frozen=True, slots=True)
class EntropyMatch:
    """
    Result from the entropy detector.

    Attributes:
        token:   The high-entropy token found in the log line.
        entropy: The calculated Shannon entropy value.
        start:   Start index of the token in the original string.
        end:     End index of the token in the original string.
    """
    token: str
    entropy: float
    start: int
    end: int


def shannon_entropy(data: str) -> float:
    """
    Calculate the Shannon entropy of a string.

    Shannon entropy measures the information density / randomness of a string.
    High values (> 4.0) suggest random data — potential secrets.
    English text typically scores 3.0-4.0.

    Args:
        data: Input string to measure.

    Returns:
        Entropy value in bits. Range: [0.0, log2(charset_size)].
    """
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0

    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


def detect_high_entropy(
    line: str,
    threshold: float = 4.5,
    min_length: int = 20,
) -> list[EntropyMatch]:
    """
    Scan a log line for high-entropy tokens that may be secrets.

    Tokenizes the line using a simple regex splitter, then computes
    Shannon entropy for tokens exceeding the minimum length threshold.

    Args:
        line:       A single raw log line string.
        threshold:  Minimum entropy to flag as suspicious (default: 4.5).
        min_length: Minimum token length to analyze (default: 20).

    Returns:
        List of EntropyMatch objects for tokens exceeding the threshold.
    """
    results: list[EntropyMatch] = []

    for m in _TOKEN_PATTERN.finditer(line):
        token = m.group()
        if len(token) < min_length:
            continue

        ent = shannon_entropy(token)
        if ent >= threshold:
            results.append(
                EntropyMatch(
                    token=token,
                    entropy=ent,
                    start=m.start(),
                    end=m.end(),
                )
            )

    return results
