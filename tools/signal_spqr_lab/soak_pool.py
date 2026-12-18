from __future__ import annotations

import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from qorvex.signal_spqr_pool import SignalSpqrPool

COUNT = 2000


def main() -> int:
    samples = []
    with SignalSpqrPool(max_workers=2, max_pending=128) as pool:
        state = pool.initialize(bytes([0x76]) * 32, "A2B")
        started = time.perf_counter()
        for index in range(1, COUNT + 1):
            message, key, state = pool.send(state)
            if not message or key is None or len(key) != 32:
                raise RuntimeError(f"invalid SPQR output at iteration {index}")
            if index % 100 == 0:
                samples.append(
                    {
                        "operations": index,
                        "elapsed_seconds": round(time.perf_counter() - started, 3),
                        "pool": pool.stats,
                    }
                )
        elapsed = time.perf_counter() - started
        final_stats = pool.stats

    result = {
        "schema": "QORVEX-SPQR-WORKER-SOAK-1",
        "version": "0.18.0",
        "created_at": datetime.now(UTC).isoformat(),
        "operations": COUNT,
        "workers": 2,
        "elapsed_seconds": round(elapsed, 3),
        "throughput_ops_s": round(COUNT / elapsed, 2),
        "resource_samples": samples,
        "final_pool_stats": final_stats,
        "interpretation": (
            "Local soak diagnostic. CPU and RSS availability depends on OS process APIs; "
            "this is not a security certification."
        ),
    }
    output = ROOT / "benchmarks" / "results" / "worker-soak-0.18.0.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Report: {output}")
    print(json.dumps(
        {
            "operations": COUNT,
            "elapsed_seconds": result["elapsed_seconds"],
            "throughput_ops_s": result["throughput_ops_s"],
            "final_workers": final_stats["workers"],
        },
        indent=2,
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
