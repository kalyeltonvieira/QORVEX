"""Local QORVEX-AUTH-1 bootstrap with a real SPQR+Braid session."""
from __future__ import annotations

import tempfile
from pathlib import Path

from qorvex.bootstrap import AuthenticatedBootstrap
from qorvex.braid import BraidSckaProvider
from qorvex.forward import EncryptedSessionStore, OneTimePreKeyStore
from qorvex.key_manager import KeyManager
from qorvex.spqr import QorvexSparseRatchet
from qorvex.trust import TrustStore


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="qorvex-auth-bootstrap-") as temp:
        root = Path(temp)
        # Demo-only convenience: production devices must use unique passwords.
        password = b"local-demo-only-vault-password-32"
        alice_keys = KeyManager(root / "alice-vault", password)
        bob_keys = KeyManager(root / "bob-vault", password)
        alice_identity = alice_keys.create_identity()
        bob_identity = bob_keys.create_identity()

        alice_trust = TrustStore(root / "alice-trust.sqlite3")
        bob_trust = TrustStore(root / "bob-trust.sqlite3")
        # Production: compare these fingerprints through an independent channel.
        alice_trust.trust_peer(
            bob_identity, TrustStore.fingerprint(bob_identity)
        )
        bob_trust.trust_peer(
            alice_identity, TrustStore.fingerprint(alice_identity)
        )

        alice_sessions = EncryptedSessionStore(
            root / "alice-sessions.sqlite3", password
        )
        bob_sessions = EncryptedSessionStore(
            root / "bob-sessions.sqlite3", password
        )
        alice_prekeys = OneTimePreKeyStore(
            root / "alice-prekeys", alice_keys, password
        )
        bob_prekeys = OneTimePreKeyStore(
            root / "bob-prekeys", bob_keys, password
        )

        alice_ratchet = QorvexSparseRatchet(
            alice_sessions, BraidSckaProvider()
        )
        bob_ratchet = QorvexSparseRatchet(
            bob_sessions, BraidSckaProvider()
        )
        alice = AuthenticatedBootstrap(
            alice_keys, alice_trust, alice_prekeys, alice_sessions, alice_ratchet
        )
        bob = AuthenticatedBootstrap(
            bob_keys, bob_trust, bob_prekeys, bob_sessions, bob_ratchet
        )

        bundle = bob_prekeys.generate(count=1)[0]
        context = b"qorvex/example/conversation-1"

        # Four handshake messages; no raw shared secret is exposed to the caller.
        session_id, message_1 = alice.initiate(bundle, context)
        message_2 = bob.respond(message_1, context)
        message_3 = alice.finish(message_2)
        message_4 = bob.complete(message_3)
        assert alice.confirm(message_4) == session_id

        wire_a = alice_ratchet.encrypt(
            session_id, b"Authenticated post-quantum session established",
            associated_data=context,
        )
        received_b = bob_ratchet.decrypt(
            session_id, wire_a, associated_data=context
        )
        assert received_b.plaintext == b"Authenticated post-quantum session established"

        wire_b = bob_ratchet.encrypt(
            session_id, b"Mutual key confirmation succeeded",
            associated_data=context,
        )
        received_a = alice_ratchet.decrypt(
            session_id, wire_b, associated_data=context
        )
        assert received_a.plaintext == b"Mutual key confirmation succeeded"

        print("QORVEX-AUTH-1 four-message mutual authentication: OK")
        print("ML-KEM-768 one-time prekey + responder ephemeral KEM: OK")
        print("ML-DSA-65 transcript signatures: OK")
        print("Bilateral HMAC-SHA-384 key confirmation: OK")
        print("SPQR + Braid bidirectional exchange: OK")
        print("Session identifier:", session_id)


if __name__ == "__main__":
    main()
