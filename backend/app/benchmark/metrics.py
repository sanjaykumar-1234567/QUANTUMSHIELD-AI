"""Timing, process RSS, Python heap, and throughput statistics helpers for cryptographic benchmarks."""

from dataclasses import dataclass
import os
import statistics
import time
import tracemalloc
from typing import Callable

import psutil


@dataclass(frozen=True)
class OperationStats:
    mean_ms: float
    median_ms: float
    std_ms: float
    min_ms: float
    max_ms: float
    ops_per_sec: float
    peak_memory_kb: float
    process_rss_kb: float


def measure_operation(
    fn: Callable[[], object],
    repetitions: int,
    warmup_iterations: int = 1,
) -> OperationStats:
    """Execute `fn` after `warmup_iterations`, recording timing, ops/sec, Python heap peak, and process RSS."""
    for _ in range(max(0, warmup_iterations)):
        fn()

    proc = psutil.Process(os.getpid())
    timings_ms: list[float] = []
    peak_bytes_max = 0
    rss_kb_max = proc.memory_info().rss / 1024.0

    for _ in range(repetitions):
        tracemalloc.start()
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        timings_ms.append((t1 - t0) / 1_000_000.0)
        if peak > peak_bytes_max:
            peak_bytes_max = peak
        rss_now = proc.memory_info().rss / 1024.0
        if rss_now > rss_kb_max:
            rss_kb_max = rss_now

    mean_val = statistics.mean(timings_ms)
    ops_sec = (1000.0 / mean_val) if mean_val > 0 else 0.0

    return OperationStats(
        mean_ms=round(mean_val, 6),
        median_ms=round(statistics.median(timings_ms), 6),
        std_ms=round(statistics.stdev(timings_ms), 6) if len(timings_ms) > 1 else 0.0,
        min_ms=round(min(timings_ms), 6),
        max_ms=round(max(timings_ms), 6),
        ops_per_sec=round(ops_sec, 2),
        peak_memory_kb=round(peak_bytes_max / 1024.0, 3),
        process_rss_kb=round(rss_kb_max, 2),
    )
