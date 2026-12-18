"""Controlled compromise-snapshot regression test; not a formal PCS proof."""
from __future__ import annotations

import hashlib
import json
import shutil

from qorvex.braid import BraidSckaProvider
from qorvex.forward import EncryptedSessionStore
from qorvex.spqr import QorvexSparseRatchet


def test_stale_compromised_replica_cannot_follow_a_fresh_ratchet_epoch(tmp_path):
    secret = hashlib.sha256(b"controlled-pcs-test-shared-secret").digest()
    password = b"pcs-local-storage-password-32bytes"
    session_id = "qorvex-pcs-snapshot-test"
    alice_path = tmp_path / "alice.sqlite3"
    bob_path = tmp_path / "bob.sqlite3"

    alice_store = EncryptedSessionStore(alice_path, password)
    bob_store = EncryptedSessionStore(bob_path, password)
    alice = QorvexSparseRatchet(alice_store, BraidSckaProvider())
    bob = QorvexSparseRatchet(bob_store, BraidSckaProvider())
    alice.create(session_id, secret, "A2B")
    bob.create(session_id, secret, "B2A")

    # Reach an established, bidirectional ratchet state before taking a snapshot.
    for index in range(240):
        wire_a = alice.encrypt(session_id, f"setup-a-{index}".encode())
        bob.decrypt(session_id, wire_a)
        wire_b = bob.encrypt(session_id, f"setup-b-{index}".encode())
        alice.decrypt(session_id, wire_b)
        if alice_store.get(session_id)["epoch"] >= 2 and bob_store.get(session_id)["epoch"] >= 2:
            break
    else:
        raise AssertionError("could not establish multiple SPQR epochs")

    compromised_epoch = bob_store.get(session_id)["epoch"]
    attacker_path = tmp_path / "attacker-snapshot.sqlite3"
    shutil.copy2(bob_path, attacker_path)
    attacker_store = EncryptedSessionStore(attacker_path, password)
    attacker = QorvexSparseRatchet(attacker_store, BraidSckaProvider())

    # The copied state must first demonstrate that it really was compromised.
    first_wire = alice.encrypt(session_id, b"post-compromise control")
    assert attacker.decrypt(session_id, first_wire).plaintext == b"post-compromise control"
    assert bob.decrypt(session_id, first_wire).plaintext == b"post-compromise control"

    recovered = False
    attacker_successes = 1

    # The passive replica sees Alice->Bob traffic but does not observe Bob's
    # private post-snapshot entropy or local state changes.
    for index in range(240):
        wire_a = alice.encrypt(session_id, f"healing-a-{index}".encode())
        attacker_error = None
        try:
            attacker.decrypt(session_id, wire_a)
            attacker_successes += 1
        except Exception as exc:  # noqa: BLE001 - record stale-replica failure for the assertion
            attacker_error = exc

        # A genuine peer must still accept the exact same network message.
        received = bob.decrypt(session_id, wire_a)
        assert received.plaintext == f"healing-a-{index}".encode()

        if attacker_error is not None:
            wire_epoch = json.loads(wire_a.decode("utf-8"))["epoch"]
            stale_epoch = attacker_store.get(session_id)["epoch"]
            if wire_epoch > stale_epoch and bob_store.get(session_id)["epoch"] > compromised_epoch:
                recovered = True
                break
            raise AssertionError(
                "the replica failed before a newer outer ratchet epoch was observed"
            ) from attacker_error

        wire_b = bob.encrypt(session_id, f"healing-b-{index}".encode())
        alice.decrypt(session_id, wire_b)

    assert attacker_successes >= 1
    assert recovered, "the compromised snapshot continued following the fresh ratchet"

