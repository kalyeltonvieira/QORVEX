from __future__ import annotations

import json
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    started = time.perf_counter()
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "tests/test_signal_spqr_fuzz.py",
    ]
    completed = subprocess.run(command, check=False, cwd=ROOT, capture_output=True, text=True)
    elapsed = time.perf_counter() - started
    report = {
        "schema": "QORVEX-SPQR-FUZZ-REPORT-1",
        "version": "0.19.0",
        "created_at": datetime.now(UTC).isoformat(),
        "exit_code": completed.returncode,
        "elapsed_seconds": round(elapsed, 3),
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "scope": [
            "512 seeded mutated application envelopes",
            "71 malformed JSON and schema requests followed by a valid native request",
            "injected SQLite persistence failure",
            "128 randomized payload round-trips across two sessions with shuffled delivery",
        ],
        "interpretation": "Reproducible local robustness tests, not a cryptographic audit.",
    }
    output = ROOT / "benchmarks" / "results" / "fuzz-0.19.0.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Fuzz report: {output}")
    print(completed.stdout)
    if completed.stderr:
        print(completed.stderr, file=sys.stderr)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
