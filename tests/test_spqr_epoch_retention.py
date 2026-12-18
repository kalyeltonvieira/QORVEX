from __future__ import annotations

import base64
import hashlib
import hmac

from qorvex.forward import EncryptedSessionStore
from qorvex.spqr import QorvexSparseRatchet


class EpochAwareScka:
    """Deterministic contract fixture for delayed outer-epoch message testing."""

    @staticmethod
    def _key(state: dict, epoch: int) -> bytes:
        secret = base64.urlsafe_b64decode(state["secret"].encode("ascii"))
        return hmac.new(
            secret, b"QORVEX/test-epoch-key/" + epoch.to_bytes(8, "big"),
            hashlib.sha256
        ).digest()

    def initialize(self, shared_secret: bytes, role: str) -> dict:
        return {
            "secret": base64.urlsafe_b64encode(shared_secret).decode("ascii"),
            "epoch": 0,
            "can_send": True,
        }

    def send(self, state: dict):
        updated = dict(state)
        if updated["can_send"]:
            epoch = updated["epoch"] + 1
            updated["epoch"] = epoch
            updated["can_send"] = False
            return {"epoch": epoch}, epoch, (epoch, self._key(updated, epoch)), updated
        return {"epoch": updated["epoch"]}, updated["epoch"], None, updated

    def receive(self, state: dict, message: dict | None):
        if not isinstance(message, dict) or type(message.get("epoch")) is not int:
            raise ValueError("invalid test SCKA message")
        epoch = message["epoch"]
        if epoch < state["epoch"]:
            return epoch, None, dict(state)
        if epoch == state["epoch"]:
            return epoch, None, dict(state)
        if epoch != state["epoch"] + 1:
            raise ValueError("unexpected test SCKA epoch")
        updated = dict(state)
        updated["epoch"] = epoch
        updated["can_send"] = True
        return epoch, (epoch, self._key(updated, epoch)), updated


def test_delayed_message_from_previous_epoch_uses_retained_receive_chain(tmp_path):
    secret = hashlib.sha256(b"spqr-delayed-retention-secret").digest()
    password = b"spqr-delayed-storage-password-32"
    session_id = "spqr-delayed-retention"

    alice_store = EncryptedSessionStore(tmp_path / "alice.sqlite3", password)
    bob_store = EncryptedSessionStore(tmp_path / "bob.sqlite3", password)
    alice = QorvexSparseRatchet(alice_store, EpochAwareScka())
    bob = QorvexSparseRatchet(bob_store, EpochAwareScka())
    alice.create(session_id, secret, "A2B")
    bob.create(session_id, secret, "B2A")

    # Establish epoch 1, then epoch 2 in the reverse direction.
    first = alice.encrypt(session_id, b"epoch one")
    assert bob.decrypt(session_id, first).plaintext == b"epoch one"
    second = bob.encrypt(session_id, b"epoch two")
    assert alice.decrypt(session_id, second).plaintext == b"epoch two"

    # Advance both endpoints into epoch 3, then hold a normal epoch-3 message.
    third = alice.encrypt(session_id, b"epoch three")
    assert bob.decrypt(session_id, third).plaintext == b"epoch three"
    delayed = alice.encrypt(session_id, b"delayed but still retained")

    # The peer advances both local states to epoch 4 before the delayed
    # epoch-3 message arrives. Epoch 3 is still inside the two-epoch retention.
    fourth = bob.encrypt(session_id, b"epoch four")
    assert alice.decrypt(session_id, fourth).plaintext == b"epoch four"
    assert bob_store.get(session_id)["epoch"] == 4
    assert "3" in bob_store.get(session_id)["chains"]

    result = bob.decrypt(session_id, delayed)
    assert result.epoch == 3
    assert result.plaintext == b"delayed but still retained"
