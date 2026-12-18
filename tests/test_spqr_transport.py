from __future__ import annotations

import hashlib
import threading

from qorvex.braid import BraidSckaProvider
from qorvex.forward import EncryptedSessionStore
from qorvex.spqr import QorvexSparseRatchet
from qorvex.spqr_transport import accept_spqr, connect_spqr
from qorvex.tcp import create_listener


def test_spqr_bidirectional_message_exchange_over_tcp(tmp_path):
    secret = hashlib.sha256(b"network-test-shared-secret").digest()
    password = b"local-session-store-password-32b"
    session_id = "spqr-network-test"

    alice_store = EncryptedSessionStore(tmp_path / "alice.sqlite3", password)
    bob_store = EncryptedSessionStore(tmp_path / "bob.sqlite3", password)
    alice = QorvexSparseRatchet(alice_store, BraidSckaProvider())
    bob = QorvexSparseRatchet(bob_store, BraidSckaProvider())
    alice.create(session_id, secret, "A2B")
    bob.create(session_id, secret, "B2A")

    listener = create_listener("127.0.0.1", 0)
    host, port = listener.getsockname()
    errors = []
    received = []

    def server():
        try:
            with accept_spqr(
                listener, bob, session_id,
                associated_data=b"network-test-context", timeout=15
            ) as channel:
                request = channel.receive()
                received.append(request.plaintext)
                channel.send(b"ack:" + request.plaintext)
        except Exception as exc:  # noqa: BLE001 - relay worker failure to the test thread
            errors.append(exc)

    worker = threading.Thread(target=server, daemon=True)
    worker.start()
    try:
        with connect_spqr(
            host, port, alice, session_id,
            associated_data=b"network-test-context", timeout=15
        ) as channel:
            channel.send(b"hello from device A")
            response = channel.receive()
            assert response.plaintext == b"ack:hello from device A"
    finally:
        worker.join(timeout=20)
        listener.close()

    assert not worker.is_alive()
    assert not errors
    assert received == [b"hello from device A"]

