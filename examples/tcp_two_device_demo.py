"""Loopback TCP test of QORVEX signed/encrypted transport.

For a real LAN, run a receiver with its identity/trust database on one device,
publish its public identity, compare fingerprints out-of-band, then bind a
listener on the intended network interface. This demo binds only loopback.
"""
from __future__ import annotations

import tempfile
import threading
from pathlib import Path

from qorvex.key_manager import KeyManager
from qorvex.messaging import QorvexMessenger
from qorvex.replay import ReplayStore
from qorvex.session import new_session_context
from qorvex.tcp import create_listener, receive_once, send_once
from qorvex.trust import TrustStore


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="qorvex-tcp-demo-") as temp:
        root = Path(temp)
        password = b"demo-only-password-change-this-value"
        alice_keys = KeyManager(root / "alice-vault", password)
        bob_keys = KeyManager(root / "bob-vault", password)
        alice_id = alice_keys.create_identity()
        bob_id = bob_keys.create_identity()
        alice_public = alice_keys.public_identity(alice_id["key_id"])
        bob_public = bob_keys.public_identity(bob_id["key_id"])

        alice_trust = TrustStore(root / "alice-trust.sqlite3")
        bob_trust = TrustStore(root / "bob-trust.sqlite3")
        # Demo only: same-process confirmation. Real devices must compare the
        # printed fingerprints through an independent authenticated channel.
        alice_trust.trust_peer(bob_public, TrustStore.fingerprint(bob_public))
        bob_trust.trust_peer(alice_public, TrustStore.fingerprint(alice_public))

        alice = QorvexMessenger(alice_keys, alice_trust, ReplayStore(root / "alice-replay.sqlite3"))
        bob = QorvexMessenger(bob_keys, bob_trust, ReplayStore(root / "bob-replay.sqlite3"))
        context = new_session_context(b"qorvex-tcp-demo")

        listener = create_listener("127.0.0.1", 0)
        host, port = listener.getsockname()
        received = {}
        failed = {}

        def server():
            try:
                received["message"] = receive_once(
                    listener, bob, bob_id["key_id"], context, timeout=15
                )
            except Exception as exc:  # noqa: BLE001 - forward any worker-thread failure to main thread
                failed["error"] = exc

        worker = threading.Thread(target=server, daemon=True)
        worker.start()
        wire = alice.create_message(
            bob_id["key_id"],
            b"Hello over TCP: encrypted with ML-KEM-768 and signed with ML-DSA-65.",
            context,
        )
        print("TCP bytes sent:", send_once(host, port, wire))
        worker.join(timeout=20)
        listener.close()
        if worker.is_alive():
            raise TimeoutError("receiver thread did not finish")
        if "error" in failed:
            raise failed["error"]
        print("Received:", received["message"].plaintext.decode("utf-8"))
        print("Replay cache and signature checks: applied by QORVEX receiver")


if __name__ == "__main__":
    main()
