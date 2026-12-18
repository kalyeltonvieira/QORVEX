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
        "tests/test_signal_spqr_differential.py",
    ]
    completed = subprocess.run(
        command,
        check=False,
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    report = {
        "schema": "QORVEX-SPQR-DIFFERENTIAL-REPORT-1",
        "version": "0.20.0",
        "created_at": datetime.now(UTC).isoformat(),
        "exit_code": completed.returncode,
        "elapsed_seconds": round(time.perf_counter() - started, 3),
        "execution_modes": [
            "one-shot process per operation",
            "persistent native process",
            "bounded persistent worker pool",
        ],
        "coverage": {
            "cross_mode_pairs": 9,
            "bidirectional_ratchet_rounds_per_pair": 6,
            "malformed_messages": 132,
            "state_recovery_after_rejection": True,
        },
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "scope_note": (
            "All execution modes call the same pinned upstream Signal SPQR crate. "
            "This checks adapter/execution-path equivalence, not independent "
            "cryptographic implementations."
        ),
    }
    output = ROOT / "benchmarks" / "results" / "differential-0.20.0.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Differential report: {output}")
    print(completed.stdout)
    if completed.stderr:
        print(completed.stderr, file=sys.stderr)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
