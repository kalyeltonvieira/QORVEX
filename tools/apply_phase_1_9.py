from __future__ import annotations

from pathlib import Path
import re

root = Path(r"D:\QORVEX")

# --- Native worker: bounded exponential restart backoff and counters. ---
p = root / "qorvex" / "signal_spqr.py"
s = p.read_text(encoding="utf-8-sig")
if "self._restart_failures = 0" not in s:
    s = s.replace("import subprocess\nimport threading\n", "import subprocess\nimport threading\nimport time\n", 1)
    s = s.replace(
        "        self._reader: threading.Thread | None = None\n        atexit.register(self.close)\n",
        "        self._reader: threading.Thread | None = None\n"
        "        self._restart_failures = 0\n"
        "        self._restart_total = 0\n"
        "        self._restart_after = 0.0\n"
        "        self._restart_backoff_base = 0.05\n"
        "        self._restart_backoff_cap = 2.0\n"
        "        atexit.register(self.close)\n",
        1,
    )
    marker = "    def _start_worker(self) -> subprocess.Popen[bytes]:\n"
    helpers = '''    def _record_worker_failure(self) -> None:
        self._restart_failures += 1
        self._restart_total += 1
        exponent = min(self._restart_failures - 1, 8)
        delay = min(
            self._restart_backoff_cap,
            self._restart_backoff_base * (2**exponent),
        )
        self._restart_after = time.monotonic() + delay

    @property
    def restart_stats(self) -> dict[str, int | float]:
        remaining = max(0.0, self._restart_after - time.monotonic())
        return {
            "consecutive_failures": self._restart_failures,
            "total_restarts": self._restart_total,
            "backoff_remaining_ms": round(remaining * 1000, 2),
        }

'''
    if marker not in s:
        raise SystemExit("Native worker insertion point not found")
    s = s.replace(marker, helpers + marker, 1)

    old = '''    def _start_worker(self) -> subprocess.Popen[bytes]:
        if self._worker is not None and self._worker.poll() is None:
            return self._worker
        self._stop_worker()
        try:
'''
    new = '''    def _start_worker(self) -> subprocess.Popen[bytes]:
        if self._worker is not None:
            if self._worker.poll() is None:
                return self._worker
            self._record_worker_failure()
            self._stop_worker()
        delay = self._restart_after - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        try:
'''
    if old not in s:
        raise SystemExit("Native worker start block not found")
    s = s.replace(old, new, 1)

    # Record failures on broken pipe, timeout, unexpected EOF or reader error.
    s = s.replace(
        "            except (BrokenPipeError, OSError) as exc:\n                self._stop_worker()\n",
        "            except (BrokenPipeError, OSError) as exc:\n                self._record_worker_failure()\n                self._stop_worker()\n",
        1,
    )
    s = s.replace(
        "            except queue.Empty as exc:\n                self._stop_worker()\n",
        "            except queue.Empty as exc:\n                self._record_worker_failure()\n                self._stop_worker()\n",
        1,
    )
    s = s.replace(
        "            if raw is None:\n                self._stop_worker()\n",
        "            if raw is None:\n                self._record_worker_failure()\n                self._stop_worker()\n",
        1,
    )
    s = s.replace(
        "            if isinstance(raw, BaseException):\n                self._stop_worker()\n",
        "            if isinstance(raw, BaseException):\n                self._record_worker_failure()\n                self._stop_worker()\n",
        1,
    )
    s = s.replace(
        "            return self._decode_response(raw)\n\n    def _call(self, request: dict[str, Any])",
        "            response = self._decode_response(raw)\n"
        "            self._restart_failures = 0\n"
        "            self._restart_after = 0.0\n"
        "            return response\n\n    def _call(self, request: dict[str, Any])",
        1,
    )
p.write_text(s, encoding="utf-8")

# --- Pool: resource monitoring, AIMD queue backpressure, safe draining. ---
pool_path = root / "qorvex" / "signal_spqr_pool.py"
pool = pool_path.read_text(encoding="utf-8-sig")
if "adaptive_queue" not in pool:
    pool = pool.replace(
        "import atexit\nimport threading\nimport time\n",
        "import atexit\nimport os\nimport threading\nimport time\n",
        1,
    )
    pool = pool.replace(
        "        max_pending: int = 64,\n",
        "        max_pending: int = 64,\n"
        "        adaptive_queue: bool = True,\n"
        "        target_latency_ms: float = 25.0,\n",
        1,
    )
    pool = pool.replace(
        "        if type(max_pending) is not int or not 0 <= max_pending <= 1024:\n"
        "            raise ValueError(\"max_pending must be between 0 and 1024\")\n",
        "        if type(max_pending) is not int or not 0 <= max_pending <= 1024:\n"
        "            raise ValueError(\"max_pending must be between 0 and 1024\")\n"
        "        if type(adaptive_queue) is not bool:\n"
        "            raise TypeError(\"adaptive_queue must be a bool\")\n"
        "        if target_latency_ms <= 0:\n"
        "            raise ValueError(\"target_latency_ms must be positive\")\n",
        1,
    )
    pool = pool.replace(
        "        self.max_pending = max_pending\n",
        "        self.max_pending = max_pending\n"
        "        self.adaptive_queue = adaptive_queue\n"
        "        self.target_latency_ms = target_latency_ms\n"
        "        self._queue_limit = max_pending\n"
        "        self._fast_streak = 0\n"
        "        self._latency_ewma_ms: float | None = None\n"
        "        self._resource_samples: list[tuple[float, float] | None] = [\n"
        "            None\n"
        "            for _ in range(max_workers)\n"
        "        ]\n",
        1,
    )
    pool = pool.replace(
        "                if self._waiting >= self.max_pending:\n",
        "                if self._waiting >= self._queue_limit:\n",
        1,
    )
    old_release = '''    def _release(self, index: int, failed: bool) -> None:
        with self._condition:
            self._in_flight[index] -= 1
            if failed:
                self._errors[index] += 1
            else:
                self._calls[index] += 1
            self._condition.notify_all()
'''
    new_release = '''    def _release(self, index: int, failed: bool, elapsed: float) -> None:
        with self._condition:
            self._in_flight[index] -= 1
            if failed:
                self._errors[index] += 1
            else:
                self._calls[index] += 1

            latency_ms = elapsed * 1000
            if self._latency_ewma_ms is None:
                self._latency_ewma_ms = latency_ms
            else:
                self._latency_ewma_ms = (
                    0.2 * latency_ms + 0.8 * self._latency_ewma_ms
                )

            if self.adaptive_queue and self.max_pending:
                congested = (
                    failed
                    or latency_ms > self.target_latency_ms
                    or self._latency_ewma_ms > self.target_latency_ms
                )
                if congested:
                    self._queue_limit = max(0, self._queue_limit // 2)
                    self._fast_streak = 0
                else:
                    self._fast_streak += 1
                    if self._fast_streak >= 16:
                        self._queue_limit = min(
                            self.max_pending, self._queue_limit + 1
                        )
                        self._fast_streak = 0
            self._condition.notify_all()
'''
    if old_release not in pool:
        raise SystemExit("Pool release method not found")
    pool = pool.replace(old_release, new_release, 1)

    old_execute = '''    def _execute(self, operation: str, *args: Any) -> Any:
        index = self._acquire()
        try:
            result = getattr(self._engines[index], operation)(*args)
        except Exception:
            self._release(index, True)
            raise
        self._release(index, False)
        return result
'''
    new_execute = '''    def _execute(self, operation: str, *args: Any) -> Any:
        index = self._acquire()
        started = time.monotonic()
        try:
            result = getattr(self._engines[index], operation)(*args)
        except Exception:
            self._release(index, True, time.monotonic() - started)
            raise
        self._release(index, False, time.monotonic() - started)
        return result
'''
    if old_execute not in pool:
        raise SystemExit("Pool execute method not found")
    pool = pool.replace(old_execute, new_execute, 1)

    # Resource sampling is optional off Windows; Windows uses kernel32/psapi directly.
    marker = "class SignalSpqrPoolError(RuntimeError):\n"
    helper = '''def _process_resources(pid: int | None) -> dict[str, float | int | None]:
    result: dict[str, float | int | None] = {
        "cpu_seconds": None,
        "rss_bytes": None,
    }
    if pid is None:
        return result

    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class FileTime(ctypes.Structure):
            _fields_ = [
                ("low", wintypes.DWORD),
                ("high", wintypes.DWORD),
            ]

        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        open_process = kernel32.OpenProcess
        open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        open_process.restype = wintypes.HANDLE
        handle = open_process(0x0400 | 0x0010, False, pid)
        if not handle:
            return result
        try:
            creation = FileTime()
            exit_time = FileTime()
            kernel_time = FileTime()
            user_time = FileTime()
            get_times = kernel32.GetProcessTimes
            get_times.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(FileTime),
                ctypes.POINTER(FileTime),
                ctypes.POINTER(FileTime),
                ctypes.POINTER(FileTime),
            ]
            get_times.restype = wintypes.BOOL
            if get_times(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exit_time),
                ctypes.byref(kernel_time),
                ctypes.byref(user_time),
            ):
                kernel_ticks = (kernel_time.high << 32) | kernel_time.low
                user_ticks = (user_time.high << 32) | user_time.low
                result["cpu_seconds"] = (kernel_ticks + user_ticks) / 10_000_000

            counters = ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            get_memory = psapi.GetProcessMemoryInfo
            get_memory.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(ProcessMemoryCounters),
                wintypes.DWORD,
            ]
            get_memory.restype = wintypes.BOOL
            if get_memory(handle, ctypes.byref(counters), counters.cb):
                result["rss_bytes"] = int(counters.WorkingSetSize)
        finally:
            kernel32.CloseHandle(handle)
        return result

    try:
        import psutil
    except ImportError:
        return result
    try:
        process = psutil.Process(pid)
        result["cpu_seconds"] = sum(process.cpu_times()[:2])
        result["rss_bytes"] = int(process.memory_info().rss)
    except psutil.Error:
        pass
    return result


'''
    if marker not in pool:
        raise SystemExit("Pool error class marker not found")
    pool = pool.replace(marker, helper + marker, 1)

    # Add per-worker health and CPU/RSS sampling to stats.
    old_stats = '''    @property
    def stats(self) -> dict[str, Any]:
        with self._condition:
            return {
                "max_workers": self.max_workers,
                "active": sum(self._in_flight),
                "waiting": self._waiting,
                "closed": self._closed or self._closing,
                "workers": [
                    {
                        "index": index,
                        "pid": engine.process_id,
                        "active": self._in_flight[index],
                        "completed": self._calls[index],
                        "errors": self._errors[index],
                    }
                    for index, engine in enumerate(self._engines)
                ],
            }
'''
    new_stats = '''    @property
    def stats(self) -> dict[str, Any]:
        with self._condition:
            now = time.monotonic()
            workers = []
            for index, engine in enumerate(self._engines):
                pid = engine.process_id
                resources = _process_resources(pid)
                cpu_seconds = resources["cpu_seconds"]
                cpu_percent = None
                previous = self._resource_samples[index]
                if cpu_seconds is not None and previous is not None:
                    elapsed = now - previous[0]
                    if elapsed > 0:
                        cpu_percent = round(
                            max(0.0, float(cpu_seconds) - previous[1])
                            / elapsed
                            * 100,
                            2,
                        )
                if cpu_seconds is not None:
                    self._resource_samples[index] = (now, float(cpu_seconds))
                restart = engine.restart_stats
                workers.append(
                    {
                        "index": index,
                        "pid": pid,
                        "alive": pid is not None,
                        "active": self._in_flight[index],
                        "completed": self._calls[index],
                        "errors": self._errors[index],
                        "cpu_percent": cpu_percent,
                        "cpu_seconds": resources["cpu_seconds"],
                        "rss_bytes": resources["rss_bytes"],
                        "restart_count": restart["total_restarts"],
                        "consecutive_failures": restart["consecutive_failures"],
                        "backoff_remaining_ms": restart["backoff_remaining_ms"],
                    }
                )
            return {
                "max_workers": self.max_workers,
                "active": sum(self._in_flight),
                "waiting": self._waiting,
                "max_pending": self.max_pending,
                "queue_limit": self._queue_limit,
                "adaptive_queue": self.adaptive_queue,
                "latency_ewma_ms": self._latency_ewma_ms,
                "closed": self._closed or self._closing,
                "workers": workers,
            }
'''
    if old_stats not in pool:
        raise SystemExit("Pool stats property not found")
    pool = pool.replace(old_stats, new_stats, 1)

    # A timed-out graceful shutdown must not terminate active operations.
    old_close = '''            if wait:
                self._condition.wait_for(
                    lambda: not any(self._in_flight),
                    timeout=self.timeout if timeout is None else timeout,
                )
            self._closed = True
'''
    new_close = '''            if wait:
                drained = self._condition.wait_for(
                    lambda: not any(self._in_flight),
                    timeout=self.timeout if timeout is None else timeout,
                )
                if not drained:
                    raise TimeoutError(
                        "timed out draining SPQR worker pool; workers remain alive"
                    )
            self._closed = True
'''
    if old_close not in pool:
        raise SystemExit("Pool graceful close block not found")
    pool = pool.replace(old_close, new_close, 1)

pool_path.write_text(pool, encoding="utf-8")

# --- Resilience regression tests. ---
test_path = root / "tests" / "test_signal_spqr_resilience.py"
tests = r'''from __future__ import annotations

import concurrent.futures
import time

import pytest

from qorvex.signal_spqr_pool import SignalSpqrPool


def test_worker_restart_backoff_grows_and_is_bounded() -> None:
    with SignalSpqrPool(max_workers=1) as pool:
        worker = pool._engines[0]
        worker._record_worker_failure()
        first = worker.restart_stats["backoff_remaining_ms"]
        worker._record_worker_failure()
        second = worker.restart_stats["backoff_remaining_ms"]
        assert first > 0
        assert second > first
        for _ in range(20):
            worker._record_worker_failure()
        assert worker.restart_stats["backoff_remaining_ms"] <= 2000


def test_pool_resource_stats_expose_cpu_and_memory_fields() -> None:
    with SignalSpqrPool(max_workers=1) as pool:
        state = pool.initialize(bytes([0x71]) * 32, "A2B")
        pool.send(state)
        first = pool.stats
        time.sleep(0.03)
        second = pool.stats
        worker = second["workers"][0]
        assert worker["alive"]
        assert worker["pid"] is not None
        assert "cpu_percent" in worker
        assert "cpu_seconds" in worker
        assert "rss_bytes" in worker
        assert worker["rss_bytes"] is None or worker["rss_bytes"] > 0
        assert "restart_count" in worker
        assert second["active"] == 0
        assert first["queue_limit"] <= first["max_pending"]


def test_adaptive_queue_reduces_capacity_after_slow_operation() -> None:
    with SignalSpqrPool(
        max_workers=1,
        max_pending=16,
        adaptive_queue=True,
        target_latency_ms=1,
    ) as pool:
        state = pool.initialize(bytes([0x72]) * 32, "A2B")
        before = pool.stats["queue_limit"]
        pool.send(state)
        after = pool.stats["queue_limit"]
        assert before == 16
        assert after < before


def test_queue_can_be_fixed_for_deterministic_deployments() -> None:
    with SignalSpqrPool(
        max_workers=1,
        max_pending=12,
        adaptive_queue=False,
        target_latency_ms=1,
    ) as pool:
        state = pool.initialize(bytes([0x73]) * 32, "A2B")
        pool.send(state)
        assert pool.stats["queue_limit"] == 12


def test_graceful_close_timeout_leaves_active_worker_untouched() -> None:
    import threading

    pool = SignalSpqrPool(max_workers=1)
    worker = pool._engines[0]
    original = worker.initialize
    entered = threading.Event()
    release = threading.Event()

    def blocked_initialize(secret: bytes, role: str) -> str:
        entered.set()
        release.wait(5)
        return original(secret, role)

    worker.initialize = blocked_initialize
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            pool.initialize, bytes([0x74]) * 32, "A2B"
        )
        assert entered.wait(2)
        pid_before = worker.process_id
        with pytest.raises(TimeoutError, match="workers remain alive"):
            pool.close(timeout=0.01)
        assert worker.process_id == pid_before
        release.set()
        assert future.result(timeout=10)
    pool.close(timeout=5)
    assert pool.stats["closed"]
    assert all(pid is None for pid in pool.worker_pids)


def test_pool_sustains_one_thousand_sequential_ratchet_operations() -> None:
    with SignalSpqrPool(max_workers=2) as pool:
        state = pool.initialize(bytes([0x75]) * 32, "A2B")
        for index in range(1000):
            message, key, state = pool.send(state)
            assert message
            assert key is not None and len(key) == 32
            assert state
        stats = pool.stats
        assert sum(worker["completed"] for worker in stats["workers"]) == 1001
        assert stats["active"] == 0
'''
test_path.write_text(tests, encoding="utf-8")

# --- Reproducible soak report with resource snapshots. ---
soak = r'''from __future__ import annotations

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
'''
(root / "tools" / "signal_spqr_lab" / "soak_pool.py").write_text(soak, encoding="utf-8")

# Versioning and docs.
for rel in ("pyproject.toml", "qorvex/__init__.py"):
    p = root / rel
    p.write_text(p.read_text(encoding="utf-8-sig").replace("0.17.0", "0.18.0"), encoding="utf-8")

changelog = root / "CHANGELOG.md"
old = changelog.read_text(encoding="utf-8-sig")
if "## 0.18.0" not in old:
    changelog.write_text(
        "## 0.18.0 - 2026-12-17\n\n"
        "- Added bounded exponential restart backoff and restart counters to persistent native workers.\n"
        "- Added per-worker process health telemetry, CPU time and resident-memory sampling where supported by the host OS.\n"
        "- Added adaptive additive-increase/multiplicative-decrease queue admission, with a fixed-queue option for deterministic deployments.\n"
        "- Made graceful pool shutdown drain active operations and raise on timeout without terminating in-flight workers.\n"
        "- Added 1,000-operation soak regression and a 2,000-operation resource-monitoring report tool.\n\n"
        + old,
        encoding="utf-8",
    )

notes = {
    "README.md": "\n### Worker resilience and soak diagnostics (0.18.0)\n\nPersistent workers now use bounded exponential restart backoff. The pool exposes per-worker CPU and resident-memory telemetry when supported, adaptive queue backpressure, and graceful draining on shutdown. Set adaptive_queue=False for a fixed admission limit. Run python tools/signal_spqr_lab/soak_pool.py for a 2,000-operation local soak report.\n",
    "SIGNAL_SPQR_REFERENCE.md": "\n## Worker resilience (QORVEX 0.18.0)\n\nUnexpected native worker exits are tracked and subsequent starts use exponential backoff from 50 ms up to 2 seconds. Pool statistics include PID, alive state, operation/error counts, restart counters, CPU time/percentage and RSS where available. Queue admission uses AIMD: slow/error operations reduce the pending limit, while sustained fast operations raise it gradually up to max_pending. Set adaptive_queue=False to disable adaptation. Graceful close stops admission and waits for active calls; a drain timeout leaves workers alive and can be retried. The soak tool performs 2,000 operations and records periodic resource samples.\n",
    "SECURITY.md": "\n### Resilience and resource telemetry\n\nRestart backoff limits rapid process respawn after repeated native failures. It is an availability control, not a cryptographic recovery protocol. A failed operation is not automatically replayed by the adapter; callers must retry from the same durable serialized ratchet state, and application-level idempotency still applies. Graceful shutdown drains in-flight calls; a timeout does not kill active workers. CPU and RSS metrics are observational and may be unavailable on unsupported platforms.\n",
}
for rel, note in notes.items():
    p = root / rel
    s = p.read_text(encoding="utf-8-sig")
    if note.strip() not in s:
        p.write_text(s + note, encoding="utf-8")

print("QORVEX 0.18.0 resilience, monitoring, adaptive backpressure and soak harness written")

