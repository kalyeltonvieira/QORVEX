from __future__ import annotations

import os
from pathlib import Path

import pytest

from qorvex.signal_spqr import SignalSpqrReference


def _binary_available() -> bool:
    override = os.environ.get("QORVEX_SIGNAL_SPQR_BINARY")
    if override:
        return Path(override).is_file()
    root = Path(__file__).resolve().parents[1]
    name = "qorvex-signal-spqr-reference.exe" if os.name == "nt" else "qorvex-signal-spqr-reference"
    return (
        (root / "qorvex" / "bin" / name).is_file()
        or (root / "native" / "signal-spqr-reference" / "target" / "release" / name).is_file()
    )


@pytest.mark.skipif(not _binary_available(), reason="reference SPQR binary is not built")
def test_reference_spqr_two_endpoint_message_key_agreement() -> None:
    alice = SignalSpqrReference()
    bob = SignalSpqrReference()
    shared_secret = bytes(range(32))

    alice_state = alice.initialize(shared_secret, "A2B")
    bob_state = bob.initialize(shared_secret, "B2A")

    wire_a, key_a, alice_state = alice.send(alice_state)
    received_key_a, bob_state = bob.receive(bob_state, wire_a)
    assert key_a is not None and len(key_a) == 32
    assert key_a == received_key_a

    wire_b, key_b, bob_state = bob.send(bob_state)
    received_key_b, alice_state = alice.receive(alice_state, wire_b)
    assert key_b is not None and len(key_b) == 32
    assert key_b == received_key_b

    wire_a2, key_a2, alice_state = alice.send(alice_state)
    received_key_a2, bob_state = bob.receive(bob_state, wire_a2)
    assert key_a2 is not None and len(key_a2) == 32
    assert key_a2 == received_key_a2
    assert alice_state
    assert bob_state


def test_reference_spqr_adapter_rejects_invalid_local_arguments() -> None:
    if not _binary_available():
        pytest.skip("reference SPQR binary is not built")
    adapter = SignalSpqrReference()
    with pytest.raises(ValueError):
        adapter.initialize(b"short", "A2B")
    with pytest.raises(ValueError):
        adapter.initialize(bytes(32), "INVALID")
    with pytest.raises(TypeError):
        adapter.send({"not": "opaque state"})  # type: ignore[arg-type]

