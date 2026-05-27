#!/usr/bin/env python3
"""
OpSecGuard API - Benchmarking Script

Generates 10,000 realistic log lines (mix of clean + poisoned with secrets)
and sends them to POST /v1/scan/batch in configurable batch sizes to measure:

    1. Total Processing Time (ms)
    2. Throughput (Lines per second)
    3. P50, P95, P99 Latency per batch
    4. Leak detection count

Usage:
    # Start the server first:
    uvicorn app.main:app --host 0.0.0.0 --port 8000

    # Then run the benchmark:
    python benchmark.py
    python benchmark.py --lines 50000 --batch-size 500 --url http://localhost:8000
"""

import argparse
import random
import string
import time
import statistics
import sys

import requests

# ---------------------------------------------------------------------------
# Log Line Generators
# ---------------------------------------------------------------------------

CLEAN_LOG_TEMPLATES = [
    "2026-05-27 {time} INFO: User {user} logged in from {ip}",
    "2026-05-27 {time} DEBUG: Request processed in {ms}ms",
    "2026-05-27 {time} INFO: Health check passed - all systems operational",
    "2026-05-27 {time} WARN: Slow query detected: {ms}ms for SELECT * FROM users",
    "2026-05-27 {time} INFO: Cache hit ratio: {ratio}%",
    "2026-05-27 {time} DEBUG: Connection pool size: {pool}/50 active",
    "2026-05-27 {time} INFO: Scheduled job 'cleanup' completed in {ms}ms",
    "2026-05-27 {time} ERROR: Request timeout after 30000ms for /api/v2/data",
    "2026-05-27 {time} INFO: File uploaded: report_{id}.pdf ({size}KB)",
    "2026-05-27 {time} DEBUG: Memory usage: {mem}MB / 4096MB ({ratio}%)",
]

POISONED_LOG_TEMPLATES = [
    "2026-05-27 {time} ERROR: OpenAI init failed with key sk-proj-{secret}",
    "2026-05-27 {time} ERROR: AWS auth failure, key=AKIA{aws_key_suffix}",
    "2026-05-27 {time} DEBUG: Stripe payment error, key=sk_live_{stripe_secret}",
    "2026-05-27 {time} ERROR: DB connection failed: mongodb://admin:{password}@db.prod.com:27017/app",
    "2026-05-27 {time} ERROR: DB connection failed: postgresql://user:{password}@db.prod.com:5432/main",
    "2026-05-27 {time} DEBUG: sk_test_{stripe_secret} used for test payment",
    "2026-05-27 {time} ERROR: Auth header: Bearer {bearer_token}",
    "2026-05-27 {time} DEBUG: GitHub sync with token ghp_{github_token}",
]


def _rand_time() -> str:
    return f"{random.randint(0, 23):02d}:{random.randint(0, 59):02d}:{random.randint(0, 59):02d}"


def _rand_secret(length: int = 40) -> str:
    return "".join(random.choices(string.ascii_letters + string.digits, k=length))


def generate_clean_line() -> str:
    template = random.choice(CLEAN_LOG_TEMPLATES)
    return template.format(
        time=_rand_time(),
        user=random.choice(["admin", "john", "api-service", "worker-3"]),
        ip=f"{random.randint(1, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
        ms=random.randint(1, 5000),
        ratio=random.randint(50, 99),
        pool=random.randint(1, 50),
        id=random.randint(1000, 9999),
        size=random.randint(10, 50000),
        mem=random.randint(256, 3500),
    )


def generate_poisoned_line() -> str:
    template = random.choice(POISONED_LOG_TEMPLATES)
    return template.format(
        time=_rand_time(),
        secret=_rand_secret(40),
        aws_key_suffix="".join(random.choices(string.ascii_uppercase + string.digits, k=16)),
        stripe_secret=_rand_secret(28),
        password=_rand_secret(16),
        bearer_token=_rand_secret(80),
        github_token=_rand_secret(40),
    )


def generate_log_lines(total: int, poison_ratio: float = 0.15) -> list[str]:
    """
    Generate a mix of clean and poisoned log lines.

    Args:
        total:        Total number of log lines to generate.
        poison_ratio: Fraction of lines that contain embedded secrets (default: 15%).

    Returns:
        List of log line strings.
    """
    lines = []
    for _ in range(total):
        if random.random() < poison_ratio:
            lines.append(generate_poisoned_line())
        else:
            lines.append(generate_clean_line())
    return lines


# ---------------------------------------------------------------------------
# Benchmark Runner
# ---------------------------------------------------------------------------

def run_benchmark(
    base_url: str,
    total_lines: int,
    batch_size: int,
    poison_ratio: float,
):
    """
    Run the benchmark against the OpSecGuard API.

    Sends log lines in batches and measures throughput and latency.
    """
    endpoint = f"{base_url.rstrip('/')}/v1/scan/batch"

    print("=" * 70)
    print("  OpSecGuard API — Benchmark Suite")
    print("=" * 70)
    print(f"  Target:        {endpoint}")
    print(f"  Total Lines:   {total_lines:,}")
    print(f"  Batch Size:    {batch_size:,}")
    print(f"  Poison Ratio:  {poison_ratio:.0%}")
    print(f"  Batches:       {(total_lines + batch_size - 1) // batch_size}")
    print("=" * 70)

    # Step 1: Health check
    print("\n[1/3] Health check...", end=" ")
    try:
        r = requests.get(f"{base_url.rstrip('/')}/health", timeout=5)
        r.raise_for_status()
        print(f"✓ ({r.json()['service']} v{r.json()['version']})")
    except Exception as e:
        print(f"✗ Failed: {e}")
        print("\n  Make sure the server is running:")
        print("  uvicorn app.main:app --host 0.0.0.0 --port 8000\n")
        sys.exit(1)

    # Step 2: Generate test data
    print("[2/3] Generating test data...", end=" ")
    all_lines = generate_log_lines(total_lines, poison_ratio)
    print(f"✓ ({total_lines:,} lines)")

    # Step 3: Run benchmark
    print("[3/3] Running benchmark...\n")

    batch_latencies_ms = []
    total_leaks = 0
    total_lines_processed = 0

    overall_start = time.perf_counter()

    for i in range(0, total_lines, batch_size):
        batch = all_lines[i : i + batch_size]
        payload = {"logs": batch}

        batch_start = time.perf_counter()
        try:
            response = requests.post(endpoint, json=payload, timeout=60)
            response.raise_for_status()
        except Exception as e:
            print(f"  ✗ Batch {i // batch_size + 1} failed: {e}")
            continue

        batch_elapsed_ms = (time.perf_counter() - batch_start) * 1000.0
        batch_latencies_ms.append(batch_elapsed_ms)

        data = response.json()
        total_leaks += len(data.get("leaks_found", []))
        total_lines_processed += len(batch)

        # Progress indicator every 10 batches
        batch_num = i // batch_size + 1
        total_batches = (total_lines + batch_size - 1) // batch_size
        if batch_num % 10 == 0 or batch_num == total_batches:
            print(
                f"  Batch {batch_num:>4}/{total_batches} | "
                f"Latency: {batch_elapsed_ms:>8.2f}ms | "
                f"Server scan: {data.get('scan_time_ms', 0):>6.2f}ms | "
                f"Leaks: {len(data.get('leaks_found', []))}"
            )

    overall_elapsed_s = time.perf_counter() - overall_start

    # ---------------------------------------------------------------------------
    # Results
    # ---------------------------------------------------------------------------
    if not batch_latencies_ms:
        print("\n  No successful batches. Benchmark aborted.")
        sys.exit(1)

    sorted_latencies = sorted(batch_latencies_ms)
    p50 = sorted_latencies[int(len(sorted_latencies) * 0.50)]
    p95 = sorted_latencies[int(min(len(sorted_latencies) * 0.95, len(sorted_latencies) - 1))]
    p99 = sorted_latencies[int(min(len(sorted_latencies) * 0.99, len(sorted_latencies) - 1))]

    throughput = total_lines_processed / overall_elapsed_s if overall_elapsed_s > 0 else 0

    print("\n" + "=" * 70)
    print("  BENCHMARK RESULTS")
    print("=" * 70)
    print(f"  Total Lines Processed:  {total_lines_processed:>10,}")
    print(f"  Total Leaks Found:      {total_leaks:>10,}")
    print(f"  Total Time:             {overall_elapsed_s:>10.2f}s")
    print(f"  Throughput:             {throughput:>10,.0f} lines/sec")
    print(f"  Mean Batch Latency:     {statistics.mean(batch_latencies_ms):>10.2f}ms")
    print(f"  P50  Batch Latency:     {p50:>10.2f}ms")
    print(f"  P95  Batch Latency:     {p95:>10.2f}ms")
    print(f"  P99  Batch Latency:     {p99:>10.2f}ms")
    print(f"  Min  Batch Latency:     {min(batch_latencies_ms):>10.2f}ms")
    print(f"  Max  Batch Latency:     {max(batch_latencies_ms):>10.2f}ms")
    print("=" * 70)


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="OpSecGuard API Benchmark - Measures throughput and latency.",
    )
    parser.add_argument(
        "--url", default="http://localhost:8000",
        help="Base URL of the OpSecGuard API (default: http://localhost:8000)",
    )
    parser.add_argument(
        "--lines", type=int, default=10000,
        help="Total number of log lines to generate (default: 10000)",
    )
    parser.add_argument(
        "--batch-size", type=int, default=100,
        help="Number of lines per batch request (default: 100)",
    )
    parser.add_argument(
        "--poison-ratio", type=float, default=0.15,
        help="Fraction of lines containing embedded secrets (default: 0.15)",
    )

    args = parser.parse_args()
    run_benchmark(args.url, args.lines, args.batch_size, args.poison_ratio)
