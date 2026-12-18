from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor

from qorvex.forward import EncryptedSessionStore
from qorvex.spqr import QorvexSparseRatchet, SparseRatchetReplay


class NoopScka:
    """A deterministic test fixture for exercising SPQR storage concurrency only."""

    def initialize(self, shared_secret: bytes, role: str) -> dict:
        return {"epoch": 0}

    def send(self, state: dict):
        return None, state["epoch"], None, dict(state)

    def receive(self, state: dict, message):
        return state["epoch"], None, dict(state)


def _pair(tmp_path):
    password = b"concurrency-test-storage-password"
    secret = hashlib.sha256(b"concurrency deterministic shared secret").digest()
    session_id = "spqr-concurrent-session"
    store_a = EncryptedSessionStore(tmp_path / "alice.sqlite3", password)
    store_b = EncryptedSessionStore(tmp_path / "bob.sqlite3", password)
    alice = QorvexSparseRatchet(store_a, NoopScka())
    bob = QorvexSparseRatchet(store_b, NoopScka())
    alice.create(session_id, secret, "A2B")
    bob.create(session_id, secret, "B2A")
    return alice, bob, session_id, store_a, store_b


def test_concurrent_encryptions_are_serialized_and_all_messages_decrypt(tmp_path):
    alice, bob, session_id, store_a, _ = _pair(tmp_path)
    payloads = [f"concurrent-{index}".encode() for index in range(48)]

    with ThreadPoolExecutor(max_workers=12) as pool:
        wires = list(pool.map(lambda payload: alice.encrypt(session_id, payload), payloads))

    parsed = [json.loads(wire.decode("utf-8")) for wire in wires]
    counters = sorted(item["n"] for item in parsed)
    assert counters == list(range(1, len(payloads) + 1))
    assert store_a.get(session_id)["chains"]["0"]["send"]["n"] == len(payloads)

    # Reverse delivery exercises the maximum saved-key path after concurrent sends.
    received = [
        bob.decrypt(session_id, wire).plaintext
        for wire in sorted(wires, key=lambda value: json.loads(value)["n"], reverse=True)
    ]
    assert set(received) == set(payloads)


def test_racing_replay_is_accepted_exactly_once(tmp_path):
    alice, bob, session_id, _, store_b = _pair(tmp_path)
    wire = alice.encrypt(session_id, b"single-use message")

    def receive_once():
        try:
            result = bob.decrypt(session_id, wire)
            return ("ok", result.plaintext)
        except SparseRatchetReplay:
            return ("replay", None)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: receive_once(), range(2)))

    assert sorted(status for status, _ in results) == ["ok", "replay"]
    assert [value for status, value in results if status == "ok"] == [
        b"single-use message"
    ]
    state = store_b.get(session_id)
    assert state["chains"]["0"]["receive"]["n"] == 1
