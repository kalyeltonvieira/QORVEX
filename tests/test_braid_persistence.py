from __future__ import annotations

import hashlib
import json

from qorvex.braid import BraidSckaProvider
from qorvex.forward import EncryptedSessionStore
from qorvex.spqr import QorvexSparseRatchet, SparseRatchetError


def test_real_braid_session_survives_receiver_restart(tmp_path):
    secret = hashlib.sha256(b"braid restart shared secret").digest()
    password = b"braid-restart-storage-password-32"
    session_id = "braid-restart-session"
    alice_store = EncryptedSessionStore(tmp_path / "alice.sqlite3", password)
    bob_path = tmp_path / "bob.sqlite3"
    bob_store = EncryptedSessionStore(bob_path, password)
    alice = QorvexSparseRatchet(alice_store, BraidSckaProvider())
    bob = QorvexSparseRatchet(bob_store, BraidSckaProvider())
    alice.create(session_id, secret, "A2B")
    bob.create(session_id, secret, "B2A")

    first = alice.encrypt(session_id, b"before restart")
    assert bob.decrypt(session_id, first).plaintext == b"before restart"

    restarted_store = EncryptedSessionStore(bob_path, password)
    restarted_bob = QorvexSparseRatchet(restarted_store, BraidSckaProvider())
    second = alice.encrypt(session_id, b"after restart")
    assert restarted_bob.decrypt(session_id, second).plaintext == b"after restart"


def test_real_braid_tampered_aead_rolls_back_scka_state_and_can_retry(tmp_path):
    secret = hashlib.sha256(b"braid rollback shared secret").digest()
    password = b"braid-rollback-storage-password-32"
    session_id = "braid-rollback-session"
    alice_store = EncryptedSessionStore(tmp_path / "alice.sqlite3", password)
    bob_store = EncryptedSessionStore(tmp_path / "bob.sqlite3", password)
    alice = QorvexSparseRatchet(alice_store, BraidSckaProvider())
    bob = QorvexSparseRatchet(bob_store, BraidSckaProvider())
    alice.create(session_id, secret, "A2B")
    bob.create(session_id, secret, "B2A")

    wire = alice.encrypt(session_id, b"auth rollback")
    original = json.loads(wire.decode("utf-8"))
    tampered = dict(original)
    tampered["ct"] = ("A" if tampered["ct"][0] != "A" else "B") + tampered["ct"][1:]
    bad_wire = json.dumps(
        tampered, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    before = bob_store.get(session_id)

    try:
        bob.decrypt(session_id, bad_wire)
    except SparseRatchetError as exc:
        assert "authentication" in str(exc)
    else:
        raise AssertionError("tampered ciphertext was accepted")

    assert bob_store.get(session_id) == before
    assert bob.decrypt(session_id, wire).plaintext == b"auth rollback"
