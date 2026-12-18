from __future__ import annotations

import concurrent.futures
import json
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from qorvex.signal_spqr_pool import SignalSpqrPool

SECRET = bytes.fromhex("6b" * 32)


def summarize(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    p95 = ordered[min(len(ordered) - 1, int((len(ordered) - 1) * 0.95 + 0.999999))]
    return {
        "count": len(values),
        "median_ms": round(statistics.median(values) * 1000, 3),
        "p95_ms": round(p95 * 1000, 3),
        "throughput_ops_s": round(len(values) / sum(values), 2),
    }


def run_pool(workers: int, operations: int, concurrency: int) -> dict:
    with SignalSpqrPool(
        max_workers=workers, timeout=60.0, max_pending=operations
    ) as pool:
        states = [pool.initialize(SECRET, "A2B") for _ in range(operations)]

        def one(state: str) -> float:
            started = time.perf_counter()
            message, key, next_state = pool.send(state)
            elapsed = time.perf_counter() - started
            if not message or key is None or not next_state:
                raise RuntimeError("invalid SPQR send result")
            return elapsed

        started = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
            latencies = list(executor.map(one, states))
        elapsed = time.perf_counter() - started
        stats = pool.stats
        return {
            "workers_configured": workers,
            "workers_started": len([pid for pid in pool.worker_pids if pid is not None]),
            "worker_pids": list(pool.worker_pids),
            "latency": summarize(latencies),
            "wall_time_ms": round(elapsed * 1000, 3),
            "aggregate_throughput_ops_s": round(operations / elapsed, 2),
            "worker_stats": stats["workers"],
        }


def main() -> int:
    operations = 32
    concurrency = 16
    results = {
        "schema": "QORVEX-SPQR-WORKER-POOL-BENCHMARK-1",
        "version": "0.16.0",
        "created_at": datetime.now(UTC).isoformat(),
        "configuration": {
            "operations": operations,
            "concurrency": concurrency,
            "pool_sizes": [1, 2, 4, 8],
        },
        "results": {
            str(size): run_pool(size, operations, concurrency)
            for size in (1, 2, 4, 8)
        },
    }
    rendered = json.dumps(results, indent=2, sort_keys=True)
    output = ROOT / "benchmarks" / "results" / "worker-pool-0.16.0.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rendered + "\n", encoding="utf-8")
    print(f"Report: {output}")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
