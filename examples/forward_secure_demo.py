"""Two-device QORVEX-FS-1 demo using the TCP byte transport.

The example runs both endpoints on loopback to demonstrate the protocol.
A real deployment must exchange and compare identity fingerprints over an
independent authenticated channel before trusting peer public keys.
"""
from __future__ import annotations

import queue
import tempfile
import threading
from pathlib import Path

from qorvex.forward import (
    EncryptedSessionStore,
    OneTimePreKeyStore,
    QorvexForwardSecure,
    SessionReplay,
)
from qorvex.key_manager import KeyManager
from qorvex.tcp import create_listener, receive_bytes_once, send_once
from qorvex.trust import TrustStore


def exchange(wire: bytes) -> bytes:
    listener = create_listener("127.0.0.1", 0)
    port = listener.getsockname()[1]
    result = queue.Queue()

    def receiver():
        try:
            result.put((True, receive_bytes_once(listener, timeout=15)))
        except Exception as exc:  # noqa: BLE001 - pass worker error to main thread
            result.put((False, exc))

    worker = threading.Thread(target=receiver, daemon=True)
    worker.start()
    sent = send_once("127.0.0.1", port, wire, timeout=15)
    worker.join(timeout=20)
    listener.close()
    if worker.is_alive():
        raise TimeoutError("TCP receiver did not finish")
    ok, value = result.get_nowait()
    if not ok:
        raise value
    if sent != len(wire):
        raise RuntimeError("TCP transport reported a partial message")
    return value


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="qorvex-fs-demo-") as temp:
        root = Path(temp)
        password = b"demo-only-password-change-this-value"
        alice_keys = KeyManager(root / "alice-vault", password)
        bob_keys = KeyManager(root / "bob-vault", password)
        alice_identity = alice_keys.create_identity()
        bob_identity = bob_keys.create_identity()

        alice_public = alice_keys.public_identity(alice_identity["key_id"])
        bob_public = bob_keys.public_identity(bob_identity["key_id"])
        alice_trust = TrustStore(root / "alice-trust.sqlite3")
        bob_trust = TrustStore(root / "bob-trust.sqlite3")
        # Demo only: same-process fingerprint confirmation. Real devices must
        # compare the fingerprint separately (in person or a verified call).
        alice_trust.trust_peer(bob_public, TrustStore.fingerprint(bob_public))
        bob_trust.trust_peer(alice_public, TrustStore.fingerprint(alice_public))

        alice_prekeys = OneTimePreKeyStore(root / "alice-prekeys", alice_keys, password)
        bob_prekeys = OneTimePreKeyStore(root / "bob-prekeys", bob_keys, password)
        alice_sessions = EncryptedSessionStore(root / "alice-sessions.sqlite3", password)
        bob_sessions = EncryptedSessionStore(root / "bob-sessions.sqlite3", password)
        alice = QorvexForwardSecure(alice_keys, alice_trust, alice_prekeys, alice_sessions)
        bob = QorvexForwardSecure(bob_keys, bob_trust, bob_prekeys, bob_sessions)

        prekey_bundle = bob.publish_prekeys(count=5)[0]
        context = b"qorvex-demo/secure-chat"
        session_id, initial_wire = alice.initiate(
            prekey_bundle, b"Initial PQ session established.", context
        )
        accepted = bob.accept_initial(exchange(initial_wire), context)
        print("Initial message:", accepted.plaintext.decode())
        private_prekey = (
            root / "bob-prekeys" / "private" / f"{prekey_bundle['prekey_id']}.pem"
        )
        print("One-time prekey private file deleted:", not private_prekey.exists())

        wires = [
            alice.send(session_id, f"Ratchet message {index}".encode())
            for index in range(3)
        ]
        # Deliver newest first, then older messages: skipped keys permit
        # bounded out-of-order delivery without reusing a message key.
        for index in (2, 0, 1):
            received = bob.receive(exchange(wires[index]), context)
            print(f"Received #{received.message_number}:", received.plaintext.decode())

        reply = bob.send(session_id, b"Forward-secure reply from Bob.")
        response = alice.receive(exchange(reply), context)
        print("Reply:", response.plaintext.decode())

        try:
            bob.receive(exchange(wires[0]), context)
        except SessionReplay:
            print("Replay protection: duplicate correctly rejected")


if __name__ == "__main__":
    main()
