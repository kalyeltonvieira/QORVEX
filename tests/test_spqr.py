import base64
import hashlib
import hmac
import json

import pytest

from qorvex.forward import EncryptedSessionStore
from qorvex.spqr import (
    QorvexSparseRatchet,
    SparseRatchetError,
    SparseRatchetMessage,
    SparseRatchetReplay,
)


class TestOnlyScka:
    """Non-cryptographic fixture; never use this as a real SCKA provider."""

    def initialize(self, shared_secret, role):
        return {
            "seed": base64.urlsafe_b64encode(shared_secret).decode("ascii"),
            "epoch": 0,
            "can_rotate": True,
        }

    @staticmethod
    def _epoch_key(state, epoch):
        seed = base64.urlsafe_b64decode(state["seed"].encode("ascii"))
        return hmac.new(
            seed, b"test-only-epoch" + epoch.to_bytes(8, "big"), hashlib.sha256
        ).digest()

    def send(self, state):
        if not state["can_rotate"]:
            return None, state["epoch"], None, state
        epoch = state["epoch"] + 1
        key = self._epoch_key(state, epoch)
        state["epoch"] = epoch
        state["can_rotate"] = False
        return {"epoch": epoch}, epoch, (epoch, key), state

    def receive(self, state, message):
        if message is None:
            return state["epoch"], None, state
        epoch = message.get("epoch")
        if type(epoch) is not int or epoch != state["epoch"] + 1:
            raise SparseRatchetError("test SCKA epoch out of order")
        key = self._epoch_key(state, epoch)
        state["epoch"] = epoch
        state["can_rotate"] = True
        return epoch, (epoch, key), state


def _pair(tmp_path):
    password = b"qorvex-spqr-test-password-012345"
    initial_secret = hashlib.sha256(b"shared test session secret").digest()
    alice_store = EncryptedSessionStore(tmp_path / "alice-spqr.sqlite3", password)
    bob_store = EncryptedSessionStore(tmp_path / "bob-spqr.sqlite3", password)
    alice = QorvexSparseRatchet(alice_store, TestOnlyScka())
    bob = QorvexSparseRatchet(bob_store, TestOnlyScka())
    session_id = "spqr-test-session"
    alice.create(session_id, initial_secret, "A2B")
    bob.create(session_id, initial_secret, "B2A")
    return alice, bob, session_id, password, tmp_path


def test_spqr_epoch_update_and_bidirectional_directional_chains(tmp_path):
    alice, bob, session_id, _, _ = _pair(tmp_path)
    first_wire = alice.encrypt(session_id, b"epoch one from Alice")
    first = bob.decrypt(session_id, first_wire)
    assert first == SparseRatchetMessage(session_id, 1, 1, b"epoch one from Alice")

    reply_wire = bob.encrypt(session_id, b"epoch two from Bob")
    reply = alice.decrypt(session_id, reply_wire)
    assert reply.epoch == 2
    assert reply.message_number == 1
    assert reply.plaintext == b"epoch two from Bob"

    followup = alice.encrypt(session_id, b"reply in epoch two")
    assert bob.decrypt(session_id, followup).plaintext == b"reply in epoch two"


def test_spqr_out_of_order_delivery_within_an_epoch(tmp_path):
    alice, bob, session_id, _, _ = _pair(tmp_path)
    first = alice.encrypt(session_id, b"epoch setup")
    bob.decrypt(session_id, first)

    wires = [
        alice.encrypt(session_id, f"message-{i}".encode())
        for i in range(1, 4)
    ]
    assert bob.decrypt(session_id, wires[2]).plaintext == b"message-3"
    assert bob.decrypt(session_id, wires[0]).plaintext == b"message-1"
    assert bob.decrypt(session_id, wires[1]).plaintext == b"message-2"


def test_spqr_replay_is_rejected(tmp_path):
    alice, bob, session_id, _, _ = _pair(tmp_path)
    wire = alice.encrypt(session_id, b"single use")
    bob.decrypt(session_id, wire)
    with pytest.raises(SparseRatchetReplay, match="consumed"):
        bob.decrypt(session_id, wire)


def test_spqr_authentication_failure_rolls_back_provider_and_chain_state(tmp_path):
    alice, bob, session_id, _, _ = _pair(tmp_path)
    wire = alice.encrypt(session_id, b"authenticated payload")
    message = json.loads(wire)
    message["ct"] = ("A" if message["ct"][0] != "A" else "B") + message["ct"][1:]
    tampered = json.dumps(message, sort_keys=True, separators=(",", ":")).encode()

    with pytest.raises(SparseRatchetError, match="authentication"):
        bob.decrypt(session_id, tampered)
    assert bob.decrypt(session_id, wire).plaintext == b"authenticated payload"


def test_spqr_associated_data_is_authenticated_and_failure_is_retryable(tmp_path):
    alice, bob, session_id, _, _ = _pair(tmp_path)
    wire = alice.encrypt(session_id, b"bound", associated_data=b"channel-A")
    with pytest.raises(SparseRatchetError, match="authentication"):
        bob.decrypt(session_id, wire, associated_data=b"channel-B")
    assert bob.decrypt(
        session_id, wire, associated_data=b"channel-A"
    ).plaintext == b"bound"


def test_spqr_encrypted_state_survives_restart(tmp_path):
    alice, _bob, session_id, password, root = _pair(tmp_path)
    wire = alice.encrypt(session_id, b"survives process restart")
    restarted_store = EncryptedSessionStore(root / "bob-spqr.sqlite3", password)
    restarted_bob = QorvexSparseRatchet(restarted_store, TestOnlyScka())
    assert restarted_bob.decrypt(session_id, wire).plaintext == b"survives process restart"


def test_spqr_wrong_storage_password_fails_closed(tmp_path):
    alice, _bob, session_id, _, root = _pair(tmp_path)
    wire = alice.encrypt(session_id, b"secret")
    wrong_store = EncryptedSessionStore(
        root / "bob-spqr.sqlite3", b"wrong-spqr-storage-password"
    )
    wrong_bob = QorvexSparseRatchet(wrong_store, TestOnlyScka())
    with pytest.raises(RuntimeError, match="authentication"):
        wrong_bob.decrypt(session_id, wire)


def test_spqr_rejects_skip_gap_above_limit(tmp_path):
    alice, bob, session_id, _, _ = _pair(tmp_path)
    setup = alice.encrypt(session_id, b"setup")
    bob.decrypt(session_id, setup)
    wire = None
    for index in range(130):
        wire = alice.encrypt(session_id, f"gap-{index}".encode())
    with pytest.raises(SparseRatchetReplay, match="window"):
        bob.decrypt(session_id, wire)


def test_spqr_rejects_wrong_session_and_noncanonical_wire(tmp_path):
    alice, bob, session_id, _, _ = _pair(tmp_path)
    wire = alice.encrypt(session_id, b"correct session")
    with pytest.raises(SparseRatchetError, match="another session"):
        bob.decrypt("different-session", wire)
    with pytest.raises(SparseRatchetError, match="canonical"):
        bob.decrypt(session_id, wire + b" ")


def test_spqr_rejects_duplicate_json_fields(tmp_path):
    alice, bob, session_id, _, _ = _pair(tmp_path)
    wire = alice.encrypt(session_id, b"duplicate field")
    duplicate = wire[:-1] + b',"n":1}'
    with pytest.raises(SparseRatchetError, match="duplicate"):
        bob.decrypt(session_id, duplicate)


def test_spqr_refuses_invalid_initial_parameters(tmp_path):
    password = b"qorvex-spqr-test-password-012345"
    store = EncryptedSessionStore(tmp_path / "invalid.sqlite3", password)
    ratchet = QorvexSparseRatchet(store, TestOnlyScka())
    with pytest.raises(ValueError, match="32 bytes"):
        ratchet.create("spqr-invalid-session", b"short", "A2B")
    with pytest.raises(ValueError, match="role"):
        ratchet.create("spqr-invalid-session", b"x" * 32, "UNKNOWN")


def test_spqr_provider_epoch_must_advance_in_order(tmp_path):
    alice, bob, session_id, _, _ = _pair(tmp_path)
    epoch_one = alice.encrypt(session_id, b"epoch one")
    bob.decrypt(session_id, epoch_one)

    # The provider has advanced to epoch 1, so epoch 2 is the only valid next event.
    epoch_two = bob.encrypt(session_id, b"epoch two")
    assert alice.decrypt(session_id, epoch_two).epoch == 2
