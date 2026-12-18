from pathlib import Path
root = Path(r"D:\QORVEX")
module = r'''from __future__ import annotations

import atexit
import threading
import time
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from .signal_spqr import PROFILE, UPSTREAM_COMMIT, UPSTREAM_VERSION, SignalSpqrReference


class SignalSpqrPoolError(RuntimeError):
    """The native SPQR worker pool cannot accept or complete an operation."""


class SignalSpqrPoolOverloaded(SignalSpqrPoolError):
    """All workers are busy and the bounded waiting queue is full."""


class SignalSpqrPool:
    """Bounded pool of stateless persistent native SPQR workers.

    The serialized ratchet state is passed to and returned from every call.
    A worker does not own a session, so any worker can process any state.
    """

    profile = PROFILE
    upstream_version = UPSTREAM_VERSION
    upstream_commit = UPSTREAM_COMMIT

    def __init__(
        self,
        max_workers: int = 4,
        *,
        binary_path: str | Path | None = None,
        timeout: float = 30.0,
        max_pending: int = 64,
    ) -> None:
        if type(max_workers) is not int or not 1 <= max_workers <= 8:
            raise ValueError("max_workers must be an integer between 1 and 8")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if type(max_pending) is not int or not 0 <= max_pending <= 1024:
            raise ValueError("max_pending must be between 0 and 1024")
        self.max_workers = max_workers
        self.timeout = timeout
        self.max_pending = max_pending
        self._condition = threading.Condition(threading.RLock())
        self._engines = [
            SignalSpqrReference(binary_path=binary_path, timeout=timeout)
            for _ in range(max_workers)
        ]
        self._in_flight = [0] * max_workers
        self._calls = [0] * max_workers
        self._errors = [0] * max_workers
        self._waiting = 0
        self._cursor = 0
        self._closing = False
        self._closed = False
        atexit.register(self.close)

    def _acquire(self) -> int:
        deadline = time.monotonic() + self.timeout
        with self._condition:
            if self._closing or self._closed:
                raise SignalSpqrPoolError("SPQR worker pool is closed")

            def idle_workers() -> list[int]:
                return [
                    index for index, active in enumerate(self._in_flight)
                    if active == 0
                ]

            candidates = idle_workers()
            if not candidates:
                if self._waiting >= self.max_pending:
                    raise SignalSpqrPoolOverloaded(
                        "SPQR worker pool waiting queue is full"
                    )
                self._waiting += 1
                try:
                    while not candidates:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise SignalSpqrPoolError(
                                "timed out waiting for an available SPQR worker"
                            )
                        self._condition.wait(remaining)
                        if self._closing or self._closed:
                            raise SignalSpqrPoolError("SPQR worker pool is closing")
                        candidates = idle_workers()
                finally:
                    self._waiting -= 1

            chosen = min(
                candidates,
                key=lambda index: (index - self._cursor) % self.max_workers,
            )
            self._cursor = (chosen + 1) % self.max_workers
            self._in_flight[chosen] += 1
            return chosen

    def _release(self, index: int, failed: bool) -> None:
        with self._condition:
            self._in_flight[index] -= 1
            if failed:
                self._errors[index] += 1
            else:
                self._calls[index] += 1
            self._condition.notify_all()

    def _execute(self, operation: str, *args: Any) -> Any:
        index = self._acquire()
        try:
            result = getattr(self._engines[index], operation)(*args)
        except Exception:
            self._release(index, True)
            raise
        self._release(index, False)
        return result

    def initialize(self, shared_secret: bytes, role: str) -> str:
        return self._execute("initialize", shared_secret, role)

    def send(self, state: str) -> tuple[bytes, bytes | None, str]:
        return self._execute("send", state)

    def receive(self, state: str, message: bytes) -> tuple[bytes | None, str]:
        return self._execute("receive", state, message)

    @property
    def worker_pids(self) -> tuple[int | None, ...]:
        return tuple(engine.process_id for engine in self._engines)

    @property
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

    def close(self, *, wait: bool = True, timeout: float | None = None) -> None:
        with self._condition:
            if self._closed:
                return
            self._closing = True
            self._condition.notify_all()
            if wait:
                self._condition.wait_for(
                    lambda: not any(self._in_flight),
                    timeout=self.timeout if timeout is None else timeout,
                )
            self._closed = True
            self._condition.notify_all()
        for engine in self._engines:
            engine.close()
        atexit.unregister(self.close)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
'''
(root / "qorvex" / "signal_spqr_pool.py").write_text(module, encoding="utf-8")

init = root / "qorvex" / "__init__.py"
s = init.read_text(encoding="utf-8-sig")
if "from .signal_spqr_pool import" not in s:
    s = s.replace(
        "from .signal_spqr import SignalSpqrReference, SignalSpqrReferenceError\n",
        "from .signal_spqr import SignalSpqrReference, SignalSpqrReferenceError\n"
        "from .signal_spqr_pool import (\n"
        "    SignalSpqrPool,\n"
        "    SignalSpqrPoolError,\n"
        "    SignalSpqrPoolOverloaded,\n"
        ")\n",
    )
    s = s.replace(
        '    "SignalSpqrReferenceError",\n',
        '    "SignalSpqrReferenceError",\n'
        '    "SignalSpqrPool",\n'
        '    "SignalSpqrPoolError",\n'
        '    "SignalSpqrPoolOverloaded",\n',
    )
init.write_text(s, encoding="utf-8")

tests = r'''from __future__ import annotations

import concurrent.futures
import threading

import pytest

from qorvex.signal_spqr_pool import (
    SignalSpqrPool,
    SignalSpqrPoolError,
    SignalSpqrPoolOverloaded,
)


def test_pool_routes_initialize_send_and_receive_across_workers() -> None:
    secret = bytes([0x41]) * 32
    with SignalSpqrPool(max_workers=2) as alice, SignalSpqrPool(max_workers=2) as bob:
        alice_state = alice.initialize(secret, "A2B")
        bob_state = bob.initialize(secret, "B2A")
        wire, alice_key, alice_next = alice.send(alice_state)
        bob_key, bob_next = bob.receive(bob_state, wire)
        assert alice_key == bob_key
        assert alice_next and bob_next
        assert len(set(pid for pid in alice.worker_pids if pid is not None)) <= 2


def test_pool_processes_concurrent_independent_ratchets() -> None:
    with SignalSpqrPool(max_workers=4) as pool:
        states = [
            pool.initialize(bytes([index + 1]) * 32, "A2B")
            for index in range(16)
        ]

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(pool.send, states))

        assert len(results) == len(states)
        assert all(
            message and key is not None and len(key) == 32 and next_state
            for message, key, next_state in results
        )
        stats = pool.stats
        assert sum(worker["completed"] for worker in stats["workers"]) >= 16
        assert len([pid for pid in pool.worker_pids if pid is not None]) == 4


def test_pool_recovers_worker_after_unexpected_exit() -> None:
    with SignalSpqrPool(max_workers=2) as pool:
        state = pool.initialize(bytes([0x52]) * 32, "A2B")
        worker = pool._engines[0]
        old_pid = worker.process_id
        assert old_pid is not None and worker._worker is not None
        worker._worker.kill()
        worker._worker.wait(timeout=5)
        pool._cursor = 0
        message, key, next_state = pool.send(state)
        assert message and key is not None and next_state
        assert worker.process_id is not None and worker.process_id != old_pid


def test_pool_rejects_invalid_size_and_closed_operations() -> None:
    with pytest.raises(ValueError):
        SignalSpqrPool(max_workers=0)
    pool = SignalSpqrPool(max_workers=1)
    pool.close()
    with pytest.raises(SignalSpqrPoolError, match="closed"):
        pool.initialize(bytes([0x11]) * 32, "A2B")


def test_pool_reports_bounded_queue_overload() -> None:
    pool = SignalSpqrPool(max_workers=1, max_pending=0)
    entered = threading.Event()
    release = threading.Event()
    original = pool._engines[0].initialize

    def blocked_initialize(secret: bytes, role: str) -> str:
        entered.set()
        release.wait(5)
        return original(secret, role)

    pool._engines[0].initialize = blocked_initialize
    first_error: list[BaseException] = []

    def first_call() -> None:
        try:
            pool.initialize(bytes([0x61]) * 32, "A2B")
        except BaseException as exc:
            first_error.append(exc)

    thread = threading.Thread(target=first_call)
    thread.start()
    assert entered.wait(2)
    try:
        with pytest.raises(SignalSpqrPoolOverloaded):
            pool.initialize(bytes([0x62]) * 32, "A2B")
    finally:
        release.set()
        thread.join(timeout=10)
        pool.close()
    assert not thread.is_alive()
    assert not first_error
'''
(root / "tests" / "test_signal_spqr_pool.py").write_text(tests, encoding="utf-8")

benchmark = r'''from __future__ import annotations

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
'''
(root / "tools" / "signal_spqr_lab" / "benchmark_pool.py").write_text(benchmark, encoding="utf-8")

changelog = root / "CHANGELOG.md"
old = changelog.read_text(encoding="utf-8-sig")
if "## 0.16.0" not in old:
    changelog.write_text(
        "## 0.16.0 - 2026-12-17\n\n"
        "- Added a bounded pool of persistent Signal SPQR reference workers, round-robin dispatch, per-worker in-flight limits, bounded waiting queue, lifecycle management, and worker statistics.\n"
        "- Exposed SignalSpqrPool as a compatible engine interface for SignalSpqrSession.\n"
        "- Added crash-recovery, overload, concurrency, and pool-size benchmark coverage for 1, 2, 4, and 8 workers.\n\n" + old,
        encoding="utf-8",
    )

for rel in ("pyproject.toml", "qorvex/__init__.py"):
    p = root / rel
    p.write_text(p.read_text(encoding="utf-8-sig").replace("0.15.0", "0.16.0"), encoding="utf-8")

notes = {
    "README.md": "\n### Native SPQR worker pool (0.16.0)\n\nSignalSpqrPool(max_workers=4) provides a bounded pool of persistent native SPQR workers. It implements the same initialize, send, and receive engine surface as SignalSpqrReference, so it can be supplied as the engine argument to SignalSpqrSession. Calls are distributed among idle workers; the waiting queue is bounded and overload is explicit. Use a context manager or call close().\n",
    "SIGNAL_SPQR_REFERENCE.md": "\n## Native worker pool (QORVEX 0.16.0)\n\nThe optional SignalSpqrPool accepts between 1 and 8 workers and a bounded pending queue. It implements the same stateless engine interface as SignalSpqrReference, so SignalSpqrSession can use it without changing the persisted session format. Every operation still supplies its serialized ratchet state. Run python tools/signal_spqr_lab/benchmark_pool.py to compare 1, 2, 4, and 8 workers using 32 independent sessions and up to 16 concurrent callers.\n",
    "SECURITY.md": "\n### Native worker pool boundary\n\nThe worker pool is a throughput optimization, not a new cryptographic protocol or isolation boundary. Each native worker runs with the parent process privileges. Ratchet state is passed to and returned from each operation, rather than stored only in worker memory. Per-worker calls are serialized; the pool bounds waiting work and raises an explicit overload error when full. Configure worker count conservatively for the host machine.\n",
}
for rel, note in notes.items():
    p = root / rel
    s = p.read_text(encoding="utf-8-sig")
    if note.strip() not in s:
        p.write_text(s + note, encoding="utf-8")

print("QORVEX 0.16.0 worker pool implementation and tests written")

