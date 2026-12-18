from __future__ import annotations
from pathlib import Path

root = Path(r"D:\QORVEX")

benchmark = r'''from __future__ import annotations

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
'''

(root / "tools" / "signal_spqr_lab" / "benchmark_worker.py").write_text(benchmark, encoding="utf-8")

tests = root / "tests" / "test_signal_spqr_persistent_worker.py"
old = tests.read_text(encoding="utf-8-sig")
if "test_persistent_worker_recovers_after_unexpected_native_exit" not in old:
    old += r'''


def test_persistent_worker_recovers_after_unexpected_native_exit() -> None:
    engine = SignalSpqrReference()
    try:
        state = engine.initialize(bytes([0x35]) * 32, "A2B")
        old_pid = engine.process_id
        assert old_pid is not None
        assert engine._worker is not None

        engine._worker.kill()
        engine._worker.wait(timeout=5)

        message, key, next_state = engine.send(state)
        assert message
        assert key is not None and len(key) == 32
        assert next_state
        assert engine.process_id is not None
        assert engine.process_id != old_pid
    finally:
        engine.close()


def test_persistent_worker_serializes_concurrent_sessions() -> None:
    import concurrent.futures

    engine = SignalSpqrReference()
    try:
        secrets = [bytes([index + 1]) * 32 for index in range(12)]
        states = [engine.initialize(secret, "A2B") for secret in secrets]
        first_pid = engine.process_id
        assert first_pid is not None

        def send_one(state: str) -> tuple[bytes, bytes | None]:
            message, key, _ = engine.send(state)
            return message, key

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(send_one, states))

        assert len(results) == len(states)
        assert all(message and key is not None and len(key) == 32 for message, key in results)
        assert engine.process_id == first_pid
    finally:
        engine.close()
'''
    tests.write_text(old, encoding="utf-8")

changelog = root / "CHANGELOG.md"
old = changelog.read_text(encoding="utf-8-sig")
if "## 0.15.0" not in old:
    changelog.write_text(
        "## 0.15.0 - 2026-12-17\n\n"
        "- Added comparative SPQR worker benchmark for one-shot versus persistent execution, including sequential latency, concurrent load, and forced native-worker crash recovery.\n"
        "- Added regression tests for automatic worker restart and concurrent independent sessions sharing a worker.\n"
        "- Added reproducible JSON benchmark output and explicitly scoped performance findings to the local test environment.\n\n" + old,
        encoding="utf-8",
    )

for rel in ("pyproject.toml", "qorvex/__init__.py"):
    p = root / rel
    s = p.read_text(encoding="utf-8-sig").replace("0.14.0", "0.15.0")
    p.write_text(s, encoding="utf-8")

notes = {
    "README.md": "\n### Worker comparison and stress test (0.15.0)\n\nRun python tools/signal_spqr_lab/benchmark_worker.py --count 40 --warmup 5 --concurrency 8 --output benchmarks/results/worker-comparison-0.15.0.json to compare one-shot and persistent SPQR worker execution on the current machine. The report includes sequential latency, concurrent independent-session load, and automatic recovery after forcibly terminating the native worker. Results are local diagnostics, not portable performance guarantees.\n",
    "SIGNAL_SPQR_REFERENCE.md": "\n## Worker comparison and recovery test (QORVEX 0.15.0)\n\nThe worker benchmark compares persistent=False with the default persistent mode under the same local native binary. It reports median/P95 latency, throughput, concurrency behavior, PID reuse, and recovery after an unexpected native process exit. The stress regression tests use independent serialized ratchet states and verify that one worker can safely serve concurrent callers by serializing requests. No cryptographic state is held only in the worker.\n",
    "SECURITY.md": "\n### Persistent worker stress coverage\n\nRegression coverage now includes concurrent independent session states sharing one worker and restart after forced native-process termination. Recovery succeeds because the caller re-submits the serialized ratchet state; it is not recovered from volatile worker memory. Benchmark timing is diagnostic only and provides no security assurance.\n",
}
for rel, note in notes.items():
    p = root / rel
    s = p.read_text(encoding="utf-8-sig")
    if note.strip() not in s:
        p.write_text(s + note, encoding="utf-8")

print("QORVEX 0.15.0 benchmark and stress tests added")
