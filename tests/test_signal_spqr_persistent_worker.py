from __future__ import annotations

import pytest

from qorvex.signal_spqr import SignalSpqrReference, SignalSpqrReferenceError


def test_persistent_worker_reuses_process_for_sequential_ratchet_calls() -> None:
    with SignalSpqrReference() as engine:
        secret = bytes([0x51]) * 32
        state = engine.initialize(secret, "A2B")
        first_pid = engine.process_id
        assert first_pid is not None

        message, key, next_state = engine.send(state)
        assert message
        assert key is not None and len(key) == 32
        assert next_state
        assert engine.process_id == first_pid

        with pytest.raises(SignalSpqrReferenceError, match="unsupported operation"):
            engine._call({"operation": "not-a-real-operation"})
        second_state = engine.initialize(secret, "B2A")
        assert second_state
        assert engine.process_id == first_pid


def test_persistent_worker_can_be_closed_and_restarted() -> None:
    engine = SignalSpqrReference()
    try:
        first_state = engine.initialize(bytes([0x62]) * 32, "A2B")
        first_pid = engine.process_id
        assert first_state and first_pid is not None

        engine.close()
        assert engine.process_id is None

        second_state = engine.initialize(bytes([0x63]) * 32, "B2A")
        assert second_state
        assert engine.process_id is not None
    finally:
        engine.close()


def test_one_shot_mode_remains_available_for_compatibility() -> None:
    with SignalSpqrReference(persistent=False) as engine:
        state = engine.initialize(bytes([0x74]) * 32, "A2B")
        assert state
        assert engine.process_id is None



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
