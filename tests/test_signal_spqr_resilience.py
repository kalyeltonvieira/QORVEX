from __future__ import annotations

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
        target_latency_ms=10000,
    ) as pool:
        state = pool.initialize(bytes([0x72]) * 32, "A2B")
        before = pool.stats["queue_limit"]
        pool.target_latency_ms = 1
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
