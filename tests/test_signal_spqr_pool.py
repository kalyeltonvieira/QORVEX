from __future__ import annotations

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
        assert len({pid for pid in alice.worker_pids if pid is not None}) <= 2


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
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(
                pool.initialize, bytes([0x61]) * 32, "A2B"
            )
            assert entered.wait(2)
            with pytest.raises(SignalSpqrPoolOverloaded):
                pool.initialize(bytes([0x62]) * 32, "A2B")
            release.set()
            assert future.result(timeout=10)
    finally:
        release.set()
        pool.close()


def test_pool_default_size_matches_local_baseline() -> None:
    pool = SignalSpqrPool()
    try:
        assert pool.max_workers == 2
    finally:
        pool.close()
