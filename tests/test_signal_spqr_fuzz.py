from __future__ import annotations

import base64
import hashlib
import json
import random
import subprocess

import pytest

from qorvex.forward import EncryptedSessionStore
from qorvex.signal_spqr import SignalSpqrReference, SignalSpqrReferenceError
from qorvex.signal_spqr_pool import SignalSpqrPool
from qorvex.signal_spqr_session import (
    SignalSpqrSession,
    SignalSpqrSessionError,
)

PASSWORD = b"qorvex-fuzz-test-database-password"
SESSION_ID = "fuzz-envelope-01"
SECRET = hashlib.sha256(b"QORVEX phase 1.10 deterministic fuzz seed").digest()
AAD = b"QORVEX/fuzz/1.10"


def make_pair(tmp_path, engine):
    alice_store = EncryptedSessionStore(tmp_path / "fuzz-alice.sqlite3", PASSWORD)
    bob_store = EncryptedSessionStore(tmp_path / "fuzz-bob.sqlite3", PASSWORD)
    alice = SignalSpqrSession(alice_store, engine=engine)
    bob = SignalSpqrSession(bob_store, engine=engine)
    alice.create(SESSION_ID, SECRET, "A2B")
    bob.create(SESSION_ID, SECRET, "B2A")
    return alice, bob, bob_store


def mutate_wire(rng: random.Random, original: bytes, index: int) -> bytes:
    mode = index % 5
    if mode == 0:
        cut = rng.randrange(0, len(original))
        return original[:cut]
    if mode == 1:
        position = rng.randrange(len(original))
        changed = bytearray(original)
        changed[position] ^= rng.randrange(1, 256)
        return bytes(changed)
    if mode == 2:
        return original + rng.randbytes(rng.randrange(1, 12))
    if mode == 3:
        # Insert a duplicate JSON member or corrupt a structural separator.
        return original.replace(b',"v":', b',"v":1,"v":', 1)
    position = rng.randrange(len(original))
    return original[:position] + bytes([rng.randrange(0, 32)]) + original[position + 1:]


def test_seeded_envelope_mutation_fuzz_never_mutates_receiver_state(tmp_path):
    with SignalSpqrPool(max_workers=2) as engine:
        alice, bob, bob_store = make_pair(tmp_path, engine)
        outbound = alice.send(SESSION_ID, b"fuzz target envelope", AAD)
        storage_id = "@SIGNAL-SPQR-REFERENCE@:" + SESSION_ID
        pristine = bob_store.get(storage_id)
        rng = random.Random(0x514F5256)

        failures = 0
        for index in range(512):
            candidate = mutate_wire(rng, outbound.wire, index)
            try:
                bob.receive(SESSION_ID, candidate, AAD)
            except (SignalSpqrSessionError, SignalSpqrReferenceError):
                failures += 1
            else:
                pytest.fail(f"mutated envelope unexpectedly accepted at case {index}")
            assert bob_store.get(storage_id) == pristine, (
                f"receiver state changed after malformed input case {index}"
            )

        assert failures == 512
        accepted = bob.receive(SESSION_ID, outbound.wire, AAD)
        assert accepted.plaintext == b"fuzz target envelope"


def test_native_line_protocol_survives_malformed_json_and_schema_fuzz():
    engine = SignalSpqrReference()
    process = subprocess.Popen(
        [str(engine.binary_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
    )
    assert process.stdin is not None
    assert process.stdout is not None
    rng = random.Random(0x53505152)
    try:
        malformed = [
            b"{",
            b"[]",
            b"null",
            b'{"operation":',
            b'{"operation":"initialize","unknown":true}',
            b'{"operation":17}',
            b'{"operation":"send","state":[]}',
        ]
        malformed.extend(
            b'{"invalid":' + bytes(
                byte if byte not in (10, 13) else 0x7F
                for byte in rng.randbytes(rng.randrange(1, 48))
            ) + b"}"
            for _ in range(64)
        )

        for index, line in enumerate(malformed):
            process.stdin.write(line + b"\n")
            process.stdin.flush()
            response_line = process.stdout.readline()
            assert response_line, f"native worker exited at malformed case {index}"
            response = json.loads(response_line)
            assert isinstance(response, dict) and "error" in response

        encoded_secret = base64.urlsafe_b64encode(SECRET).rstrip(b"=").decode("ascii")
        valid_request = json.dumps(
            {
                "operation": "initialize",
                "shared_secret": encoded_secret,
                "role": "A2B",
            },
            separators=(",", ":"),
        ).encode("utf-8")
        process.stdin.write(valid_request + b"\n")
        process.stdin.flush()
        valid_response = json.loads(process.stdout.readline())
        assert valid_response["profile"] == SignalSpqrReference.profile
        assert valid_response["upstream_version"] == SignalSpqrReference.upstream_version
        assert valid_response["state"]
    finally:
        process.stdin.close()
        process.terminate()
        process.wait(timeout=5)
        engine.close()


def test_failed_sqlite_mutation_keeps_ratchet_state_unchanged(tmp_path, monkeypatch):
    store = EncryptedSessionStore(tmp_path / "fuzz-write-failure.sqlite3", PASSWORD)
    alice = SignalSpqrSession(store)
    alice.create(SESSION_ID, SECRET, "A2B")
    storage_id = "@SIGNAL-SPQR-REFERENCE@:" + SESSION_ID
    before = store.get(storage_id)

    def fail_mutation(*args, **kwargs):
        raise OSError("injected SQLite persistence failure")

    monkeypatch.setattr(store, "mutate", fail_mutation)
    with pytest.raises(OSError, match="injected SQLite"):
        alice.send(SESSION_ID, b"must not advance on write failure", AAD)
    monkeypatch.undo()

    assert store.get(storage_id) == before
    outbound = alice.send(SESSION_ID, b"state still usable", AAD)
    assert outbound.wire


def test_seeded_random_payload_roundtrips_across_two_sessions(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    with SignalSpqrPool(max_workers=2) as engine:
        alice_store = EncryptedSessionStore(tmp_path / "random-alice.sqlite3", PASSWORD)
        bob_store = EncryptedSessionStore(tmp_path / "random-bob.sqlite3", PASSWORD)
        alice = SignalSpqrSession(alice_store, engine=engine)
        bob = SignalSpqrSession(bob_store, engine=engine)
        session_ids = ("fuzz-session-alpha", "fuzz-session-beta")
        for session_id in session_ids:
            secret = hashlib.sha256(session_id.encode()).digest()
            alice.create(session_id, secret, "A2B")
            bob.create(session_id, secret, "B2A")

        rng = random.Random(0xA11CE)
        expected = {}
        queues = {session_id: [] for session_id in session_ids}
        for session_id in session_ids:
            for _ in range(64):
                payload = rng.randbytes(rng.randrange(1, 2049))
                message = alice.send(session_id, payload, AAD)
                expected[message.message_id] = (session_id, payload)
                queues[session_id].append(message)

        # Interleave sessions randomly while preserving each session's ratchet order.
        delivery = []
        while any(queues.values()):
            available = [key for key, items in queues.items() if items]
            selected = rng.choice(available)
            delivery.append(queues[selected].pop(0))

        def receive_session(session_id):
            accepted = []
            for message in delivery:
                expected_session, payload = expected[message.message_id]
                if expected_session != session_id:
                    continue
                result = bob.receive(session_id, message.wire, AAD)
                assert result.plaintext == payload
                accepted.append(result.message_id)
            return accepted

        with ThreadPoolExecutor(max_workers=2) as executor:
            received = list(executor.map(receive_session, session_ids))
        received_ids = [message_id for group in received for message_id in group]
        assert set(received_ids) == set(expected)
