"""Repeatable benchmark for the isolated Signal SPQR reference session manager.

This is a local diagnostic, not a security certification or public performance claim.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
ENDPOINT = ROOT / "tools" / "signal_spqr_lab" / "endpoint.py"
PASSWORD = "qorvex-benchmark-only-local-db-password"
SECRET = hashlib.sha256(b"QORVEX 0.12.0 SPQR performance benchmark seed").digest()
SESSION_ID = "spqr-benchmark-01"
AAD = b"QORVEX/perf-benchmark/v1"


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class Endpoint:
    def __init__(self, database: Path) -> None:
        env = os.environ.copy()
        env["QORVEX_SIGNAL_SPQR_LAB_PASSWORD"] = PASSWORD
        self.process = subprocess.Popen(
            [sys.executable, str(ENDPOINT), "--database", str(database)],
            cwd=ROOT,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

    @property
    def pid(self) -> int:
        return self.process.pid

    def call(self, **request: Any) -> dict[str, Any]:
        if self.process.poll() is not None:
            detail = self.process.stderr.read() if self.process.stderr else ""
            raise RuntimeError(f"benchmark endpoint exited: {detail[-2000:]}")
        if self.process.stdin is None or self.process.stdout is None:
            raise RuntimeError("benchmark endpoint pipes are unavailable")
        self.process.stdin.write(json.dumps(request, separators=(",", ":")) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            detail = self.process.stderr.read() if self.process.stderr else ""
            raise RuntimeError(f"benchmark endpoint returned EOF: {detail[-2000:]}")
        response = json.loads(line)
        if not isinstance(response, dict) or not response.get("ok", False):
            raise RuntimeError(f"benchmark endpoint rejected request: {response!r}")
        return response

    def stop(self, abrupt: bool = False) -> None:
        if self.process.poll() is None:
            if abrupt:
                self.process.kill()
            else:
                self.call(op="shutdown")
            self.process.wait(timeout=15)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            if stream is not None:
                stream.close()


def _rss_bytes(pid: int) -> int | None:
    """Current working set sampled at benchmark checkpoints."""
    if os.name == "nt":
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        handle = kernel32.OpenProcess(0x0400 | 0x0010, False, pid)
        if not handle:
            return None
        try:
            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            ok = psapi.GetProcessMemoryInfo(
                ctypes.c_void_p(handle), ctypes.byref(counters), counters.cb
            )
            return int(counters.WorkingSetSize) if ok else None
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))

    status = Path(f"/proc/{pid}/status")
    if status.exists():
        for line in status.read_text(encoding="ascii").splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    return None


def _percentile(values: list[float], percentile: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction


def _summary(values: list[float]) -> dict[str, float]:
    return {
        "min_ms": round(min(values), 4),
        "mean_ms": round(statistics.fmean(values), 4),
        "p50_ms": round(_percentile(values, 0.50), 4),
        "p95_ms": round(_percentile(values, 0.95), 4),
        "p99_ms": round(_percentile(values, 0.99), 4),
        "max_ms": round(max(values), 4),
    }


def _payload(size: int, index: int) -> bytes:
    seed = hashlib.sha256(f"QORVEX-benchmark-{size}-{index}".encode()).digest()
    return (seed * ((size + len(seed) - 1) // len(seed)))[:size]


def run_benchmark(count: int, warmup: int, sizes: list[int], workers: int) -> dict[str, Any]:
    measurements: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="qorvex-spqr-bench-") as directory:
        root = Path(directory)
        alice = Endpoint(root / "alice.sqlite3")
        bob = Endpoint(root / "bob.sqlite3")
        try:
            initialized_at = time.perf_counter_ns()
            alice.call(op="init", session_id=SESSION_ID, secret=_b64(SECRET), role="A2B")
            bob.call(op="init", session_id=SESSION_ID, secret=_b64(SECRET), role="B2A")
            initialize_ms = (time.perf_counter_ns() - initialized_at) / 1_000_000

            for size in sizes:
                send_ms: list[float] = []
                receive_ms: list[float] = []
                ack_ms: list[float] = []
                roundtrip_ms: list[float] = []
                rss_peak = 0

                for index in range(warmup + count):
                    payload = _payload(size, index)
                    start = time.perf_counter_ns()
                    send_start = time.perf_counter_ns()
                    outbound = alice.call(
                        op="send",
                        session_id=SESSION_ID,
                        plaintext=_b64(payload),
                        associated_data=_b64(AAD),
                    )
                    send_elapsed = (time.perf_counter_ns() - send_start) / 1_000_000

                    receive_start = time.perf_counter_ns()
                    received = bob.call(
                        op="receive",
                        session_id=SESSION_ID,
                        wire=outbound["wire"],
                        associated_data=_b64(AAD),
                    )
                    receive_elapsed = (time.perf_counter_ns() - receive_start) / 1_000_000
                    if _decode(received["plaintext"]) != payload:
                        raise AssertionError("benchmark round trip changed the plaintext")

                    ack_start = time.perf_counter_ns()
                    alice.call(op="ack", session_id=SESSION_ID, id=outbound["id"])
                    ack_elapsed = (time.perf_counter_ns() - ack_start) / 1_000_000
                    elapsed = (time.perf_counter_ns() - start) / 1_000_000

                    rss_values = [_rss_bytes(alice.pid), _rss_bytes(bob.pid)]
                    rss_peak = max(rss_peak, *(value or 0 for value in rss_values))
                    if index >= warmup:
                        send_ms.append(send_elapsed)
                        receive_ms.append(receive_elapsed)
                        ack_ms.append(ack_elapsed)
                        roundtrip_ms.append(elapsed)

                total_seconds = sum(roundtrip_ms) / 1000.0
                measurements.append({
                    "payload_bytes": size,
                    "samples": count,
                    "send_persist": _summary(send_ms),
                    "receive_persist": _summary(receive_ms),
                    "ack_persist": _summary(ack_ms),
                    "roundtrip": _summary(roundtrip_ms),
                    "messages_per_second": round(count / total_seconds, 3),
                    "payload_mib_per_second": round(
                        (size * count / (1024 * 1024)) / total_seconds, 4
                    ),
                    "max_sampled_endpoint_working_set_mib": round(
                        rss_peak / (1024 * 1024), 3
                    ) if rss_peak else None,
                })

            concurrent_payloads = [
                _payload(1024, 100_000 + index) for index in range(workers * 4)
            ]
            concurrent_start = time.perf_counter_ns()
            concurrent = alice.call(
                op="send_concurrent",
                session_id=SESSION_ID,
                messages=[_b64(item) for item in concurrent_payloads],
                associated_data=_b64(AAD),
                workers=workers,
            )
            concurrent_send_ms = (time.perf_counter_ns() - concurrent_start) / 1_000_000
            by_id = {
                item["id"]: payload
                for item, payload in zip(concurrent["messages"], concurrent_payloads)
            }
            concurrent_receive_start = time.perf_counter_ns()
            for item in reversed(concurrent["messages"]):
                received = bob.call(
                    op="receive",
                    session_id=SESSION_ID,
                    wire=item["wire"],
                    associated_data=_b64(AAD),
                )
                if _decode(received["plaintext"]) != by_id[item["id"]]:
                    raise AssertionError("concurrent send changed message association")
                alice.call(op="ack", session_id=SESSION_ID, id=item["id"])
            concurrent_total_ms = (
                time.perf_counter_ns() - concurrent_receive_start
            ) / 1_000_000

            recovery_payload = b"QORVEX-SPQR-persistence-recovery-probe"
            pending = alice.call(
                op="send",
                session_id=SESSION_ID,
                plaintext=_b64(recovery_payload),
                associated_data=_b64(AAD),
            )
            alice.stop(abrupt=True)
            recovery_start = time.perf_counter_ns()
            alice = Endpoint(root / "alice.sqlite3")
            restored = alice.call(op="pending", session_id=SESSION_ID)
            if not restored["messages"] or restored["messages"][-1]["id"] != pending["id"]:
                raise AssertionError("pending outbox record was not restored after restart")
            replay = alice.call(op="retransmit", session_id=SESSION_ID, id=pending["id"])
            if replay["wire"] != pending["wire"]:
                raise AssertionError("retransmission changed the serialized envelope")
            recovered = bob.call(
                op="receive", session_id=SESSION_ID,
                wire=replay["wire"], associated_data=_b64(AAD)
            )
            if _decode(recovered["plaintext"]) != recovery_payload:
                raise AssertionError("recovered message did not decrypt exactly")
            alice.call(op="ack", session_id=SESSION_ID, id=pending["id"])
            recovery_ms = (time.perf_counter_ns() - recovery_start) / 1_000_000

            return {
                "schema": "QORVEX-SPQR-PERFORMANCE-REPORT-1",
                "version": "0.12.0",
                "profile": "SIGNAL-SPQR-REFERENCE-1",
                "upstream_version": "1.7.0",
                "upstream_commit": "3a69df8f01179fce970693f072b710a8ab8dc6c2",
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "environment": {
                    "platform": platform.platform(),
                    "python": sys.version,
                    "processor": platform.processor() or "unknown",
                    "logical_cpus": os.cpu_count(),
                    "endpoint_processes": 2,
                    "sqlite": "encrypted EncryptedSessionStore; separate DB per peer",
                },
                "configuration": {
                    "samples_per_payload_size": count,
                    "warmup_per_payload_size": warmup,
                    "payload_sizes_bytes": sizes,
                    "concurrent_worker_threads": workers,
                },
                "session_initialization_ms": round(initialize_ms, 4),
                "measurements": measurements,
                "concurrency": {
                    "worker_threads": workers,
                    "messages": len(concurrent_payloads),
                    "send_batch_ms": round(concurrent_send_ms, 4),
                    "reverse_receive_and_ack_ms": round(concurrent_total_ms, 4),
                    "total_elapsed_ms": round(concurrent_send_ms + concurrent_total_ms, 4),
                },
                "abrupt_restart_and_outbox_recovery_ms": round(recovery_ms, 4),
                "memory_sampling_note": (
                    "Maximum working set observed at per-roundtrip checkpoints; "
                    "not a continuous peak-memory profiler."
                ),
                "measurement_scope": (
                    "Includes JSON-lines IPC, Python wrapper, native SPQR process, "
                    "AES-GCM envelope and encrypted SQLite persistence; excludes "
                    "real network latency, TLS handshake and external scheduling."
                ),
            }
        finally:
            alice.stop()
            bob.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=12)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--sizes", default="64,1024,16384,65536")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        sizes = [int(value.strip()) for value in args.sizes.split(",")]
    except ValueError:
        parser.error("--sizes must be a comma-separated list of byte sizes")
    if not 1 <= args.count <= 256 or not 0 <= args.warmup <= 20:
        parser.error("--count must be 1-256 and --warmup 0-20")
    if not sizes or any(not 1 <= size <= 1024 * 1024 for size in sizes):
        parser.error("each payload size must be between 1 byte and 1 MiB")
    if not 1 <= args.workers <= 16:
        parser.error("--workers must be 1-16")

    result = run_benchmark(args.count, args.warmup, sizes, args.workers)
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(f"Report: {args.output}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
