from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from qorvex.signal_spqr import SignalSpqrReference

SECRET = bytes.fromhex("5a" * 32)


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int((len(ordered) - 1) * fraction + 0.999999)))
    return ordered[index]


def summarize(values: list[float]) -> dict[str, float]:
    return {
        "count": len(values),
        "median_ms": round(statistics.median(values) * 1000, 3),
        "p95_ms": round(percentile(values, 0.95) * 1000, 3),
        "min_ms": round(min(values) * 1000, 3),
        "max_ms": round(max(values) * 1000, 3),
        "throughput_ops_s": round(len(values) / sum(values), 2),
    }


def sequential(persistent: bool, count: int, warmup: int) -> dict:
    engine = SignalSpqrReference(persistent=persistent, timeout=30.0)
    try:
        state = engine.initialize(SECRET, "A2B")
        for _ in range(warmup):
            _, key, state = engine.send(state)
            if key is None:
                raise RuntimeError("SPQR produced no message key during warmup")
        timings: list[float] = []
        start_pid = engine.process_id
        for _ in range(count):
            started = time.perf_counter()
            _, key, state = engine.send(state)
            timings.append(time.perf_counter() - started)
            if key is None:
                raise RuntimeError("SPQR produced no message key")
        return {
            "operations": summarize(timings),
            "worker_pid_reused": bool(persistent and start_pid is not None and engine.process_id == start_pid),
        }
    finally:
        engine.close()


def concurrent_run(persistent: bool, concurrency: int) -> dict:
    engine = SignalSpqrReference(persistent=persistent, timeout=30.0)
    try:
        states = [engine.initialize(SECRET, "A2B") for _ in range(concurrency)]

        def send_one(state: str) -> float:
            started = time.perf_counter()
            _, key, _ = engine.send(state)
            elapsed = time.perf_counter() - started
            if key is None:
                raise RuntimeError("SPQR produced no message key in concurrent test")
            return elapsed

        started = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            latencies = list(pool.map(send_one, states))
        wall = time.perf_counter() - started
        return {
            "individual_operations": summarize(latencies),
            "wall_time_ms": round(wall * 1000, 3),
            "aggregate_throughput_ops_s": round(concurrency / wall, 2),
            "workers": 1 if persistent else concurrency,
        }
    finally:
        engine.close()


def crash_recovery() -> dict:
    engine = SignalSpqrReference(persistent=True, timeout=30.0)
    try:
        state = engine.initialize(SECRET, "A2B")
        previous_pid = engine.process_id
        if previous_pid is None or engine._worker is None:
            raise RuntimeError("persistent worker did not start")
        engine._worker.kill()
        engine._worker.wait(timeout=5)
        started = time.perf_counter()
        message, key, next_state = engine.send(state)
        elapsed = time.perf_counter() - started
        new_pid = engine.process_id
        if not message or key is None or not next_state or new_pid is None or new_pid == previous_pid:
            raise RuntimeError("worker did not recover with the supplied ratchet state")
        return {
            "old_pid": previous_pid,
            "new_pid": new_pid,
            "recovered": True,
            "recovery_operation_ms": round(elapsed * 1000, 3),
        }
    finally:
        engine.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare QORVEX SPQR one-shot and persistent worker modes.")
    parser.add_argument("--count", type=int, default=40)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 10 <= args.count <= 256 or not 0 <= args.warmup <= 20:
        parser.error("--count must be 10-256 and --warmup 0-20")
    if not 2 <= args.concurrency <= 32:
        parser.error("--concurrency must be 2-32")

    result = {
        "schema": "QORVEX-SPQR-WORKER-BENCHMARK-1",
        "created_at": datetime.now(UTC).isoformat(),
        "version": "0.15.0",
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "count": args.count,
            "warmup": args.warmup,
            "concurrency": args.concurrency,
        },
        "sequential": {
            "one_shot": sequential(False, args.count, args.warmup),
            "persistent": sequential(True, args.count, args.warmup),
        },
        "concurrent": {
            "one_shot": concurrent_run(False, args.concurrency),
            "persistent_single_worker": concurrent_run(True, args.concurrency),
        },
        "crash_recovery": crash_recovery(),
    }
    base = result["sequential"]["one_shot"]["operations"]["median_ms"]
    fast = result["sequential"]["persistent"]["operations"]["median_ms"]
    result["comparison"] = {
        "median_speedup_ratio": round(base / fast, 3) if fast else None,
        "median_latency_reduction_percent": round((1 - fast / base) * 100, 2) if base else None,
        "interpretation": "Local benchmark only; not a security or cross-platform performance claim.",
    }
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(f"Report: {args.output}")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
