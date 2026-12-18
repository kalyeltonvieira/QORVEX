from __future__ import annotations

import itertools
import random
from contextlib import ExitStack

import pytest

from qorvex.signal_spqr import SignalSpqrReference, SignalSpqrReferenceError
from qorvex.signal_spqr_pool import SignalSpqrPool

MODES = ("one-shot", "persistent", "pool")
SECRET = bytes.fromhex("4f525645582d444946462d544553542d53454352455400000000000000000000")


def build_engine(mode: str):
    if mode == "one-shot":
        return SignalSpqrReference(persistent=False)
    if mode == "persistent":
        return SignalSpqrReference(persistent=True)
    if mode == "pool":
        return SignalSpqrPool(max_workers=2)
    raise AssertionError(f"unknown mode: {mode}")


@pytest.mark.parametrize(
    ("sender_mode", "receiver_mode"),
    list(itertools.product(MODES, repeat=2)),
)
def test_cross_mode_bidirectional_ratchet_equivalence(sender_mode, receiver_mode):
    with ExitStack() as stack:
        sender = stack.enter_context(build_engine(sender_mode))
        receiver = stack.enter_context(build_engine(receiver_mode))
        state_a = sender.initialize(SECRET, "A2B")
        state_b = receiver.initialize(SECRET, "B2A")

        # Alternate directions to prove the returned states remain interoperable.
        for index in range(6):
            message, key_a, next_a = sender.send(state_a)
            key_b, next_b = receiver.receive(state_b, message)
            assert key_a is not None and key_a == key_b
            assert next_a and next_b
            state_a, state_b = next_a, next_b

            reply, reply_key_b, next_b = receiver.send(state_b)
            reply_key_a, next_a = sender.receive(state_a, reply)
            assert reply_key_b is not None and reply_key_b == reply_key_a
            assert next_a and next_b
            state_a, state_b = next_a, next_b


def test_malformed_message_acceptance_is_equivalent_across_execution_modes():
    rng = random.Random(0xD1FF2026)
    candidates = [b"\x01\xff", b"", b"\x00", b"\xff" * 32]
    candidates.extend(
        rng.randbytes(rng.randrange(1, 96))
        for _ in range(128)
    )

    outcomes = {}
    for mode in MODES:
        with build_engine(mode) as engine:
            state = engine.initialize(SECRET, "B2A")
            results = []
            for candidate in candidates:
                try:
                    key, next_state = engine.receive(state, candidate)
                except (SignalSpqrReferenceError, ValueError, TypeError):
                    results.append((False, None, None))
                else:
                    results.append((True, key, next_state))
            outcomes[mode] = results

    baseline = outcomes["one-shot"]
    assert outcomes["persistent"] == baseline
    assert outcomes["pool"] == baseline
    assert baseline[0][0] is False  # V1 prefix + truncated varint

    # Random byte strings that the upstream parser accepts must be accepted
    # identically by every execution path, with the same key and next state.
    assert len(baseline) == 132
    assert all(
        (not accepted) or isinstance(next_state, str)
        for accepted, _, next_state in baseline
    )


def test_cross_mode_recovery_after_rejected_message_keeps_original_state():
    with ExitStack() as stack:
        engines = {
            mode: stack.enter_context(build_engine(mode))
            for mode in MODES
        }
        states = {
            mode: engine.initialize(SECRET, "B2A")
            for mode, engine in engines.items()
        }

        for mode, engine in engines.items():
            with pytest.raises(SignalSpqrReferenceError):
                engine.receive(states[mode], b"\x01\xff")

        # A valid A2B message must still be accepted after the failed attempts.
        with build_engine("persistent") as alice:
            alice_state = alice.initialize(SECRET, "A2B")
            wire, expected_key, _ = alice.send(alice_state)

        accepted_keys = []
        for mode, engine in engines.items():
            key, next_state = engine.receive(states[mode], wire)
            assert next_state
            accepted_keys.append(key)
        assert all(key == expected_key for key in accepted_keys)
