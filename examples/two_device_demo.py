"""Local two-device QORVEX demonstration.

This creates two independent local identities and simulates exchanging their
public fingerprints. Real devices must compare fingerprints over a separate,
authenticated channel before calling trust_peer().
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from qorvex.key_manager import KeyManager
from qorvex.messaging import QorvexMessenger, ReplayDetected
from qorvex.replay import ReplayStore
from qorvex.session import new_session_context
from qorvex.trust import TrustStore


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="qorvex-demo-") as temp:
        root = Path(temp)
        vault_password = b"demo-only-password-change-this-value"
        alice_keys = KeyManager(root / "alice-vault", vault_password)
        bob_keys = KeyManager(root / "bob-vault", vault_password)
        alice_identity = alice_keys.create_identity()
        bob_identity = bob_keys.create_identity()

        alice_public = alice_keys.public_identity(alice_identity["key_id"])
        bob_public = bob_keys.public_identity(bob_identity["key_id"])

        alice_trust = TrustStore(root / "alice-trust.sqlite3")
        bob_trust = TrustStore(root / "bob-trust.sqlite3")
        # Demo only: the same process computes and confirms fingerprints.
        # On real devices, compare these fingerprints through a separate
        # authenticated channel (in person or another verified channel).
        alice_trust.trust_peer(bob_public, TrustStore.fingerprint(bob_public))
        bob_trust.trust_peer(alice_public, TrustStore.fingerprint(alice_public))

        alice = QorvexMessenger(alice_keys, alice_trust, ReplayStore(root / "alice-replay.sqlite3"))
        bob = QorvexMessenger(bob_keys, bob_trust, ReplayStore(root / "bob-replay.sqlite3"))
        context = new_session_context(b"qorvex-demo-chat")
        wire = alice.create_message(
            recipient_key_id=bob_identity["key_id"],
            plaintext=b"Hello from Alice. This message is post-quantum encrypted and ML-DSA signed.",
            context=context,
        )
        received = bob.receive_message(
            wire,
            recipient_key_id=bob_identity["key_id"],
            expected_context=context,
        )
        print("Message delivered:", received.plaintext.decode("utf-8"))
        print("Sender identity:", received.sender_key_id)
        print("Recipient identity:", received.recipient_key_id)
        print("Wire bytes:", len(wire))

        try:
            bob.receive_message(
                wire,
                recipient_key_id=bob_identity["key_id"],
                expected_context=context,
            )
        except ReplayDetected:
            print("Replay protection: duplicate correctly rejected")


if __name__ == "__main__":
    main()
