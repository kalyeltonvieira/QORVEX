"""Two-party QORVEX SPQR + incremental ML-KEM Braid demonstration.

The initial shared secret is generated in-process only for this local demo.
Real deployments must obtain it from an authenticated, independently verified
session-establishment protocol.
"""
from __future__ import annotations

import secrets
import tempfile
from pathlib import Path

from qorvex.braid import BraidSckaProvider
from qorvex.forward import EncryptedSessionStore
from qorvex.spqr import QorvexSparseRatchet


def main() -> None:
    password = secrets.token_bytes(32)
    initial_secret = secrets.token_bytes(32)
    session_id = "qorvex-braid-demo-session"

    with tempfile.TemporaryDirectory(prefix="qorvex-braid-") as temporary:
        root = Path(temporary)
        alice_store = EncryptedSessionStore(root / "alice.sqlite3", password)
        bob_store = EncryptedSessionStore(root / "bob.sqlite3", password)

        alice = QorvexSparseRatchet(alice_store, BraidSckaProvider())
        bob = QorvexSparseRatchet(bob_store, BraidSckaProvider())

        alice.create(session_id, initial_secret, "A2B")
        bob.create(session_id, initial_secret, "B2A")

        completed_updates = 0
        for index in range(240):
            alice_plaintext = f"Confidential message from Alice #{index}".encode()
            alice_wire = alice.encrypt(session_id, alice_plaintext)
            alice_received = bob.decrypt(session_id, alice_wire)
            assert alice_received.plaintext == alice_plaintext

            bob_plaintext = f"Confidential reply from Bob #{index}".encode()
            bob_wire = bob.encrypt(session_id, bob_plaintext)
            bob_received = alice.decrypt(session_id, bob_wire)
            assert bob_received.plaintext == bob_plaintext

            alice_epoch = alice_store.get(session_id)["epoch"]
            bob_epoch = bob_store.get(session_id)["epoch"]
            completed_updates = min(alice_epoch, bob_epoch)
            if completed_updates >= 3:
                break
        else:
            raise RuntimeError("The session did not complete three Braid key updates")

        print("QORVEX SPQR + Braid: two-party exchange completed")
        print(f"Matching outer ratchet epochs: {completed_updates}")
        print("Bidirectional AES-256-GCM message exchange: OK")
        print("Session state: encrypted SQLite storage")
        print("Native provider: incremental ML-KEM-768")


if __name__ == "__main__":
    main()
