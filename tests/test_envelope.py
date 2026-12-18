import pytest

from qorvex.envelope import decrypt_with, encrypt_for
from qorvex.kem import decapsulate, encapsulate, generate_keypair
from qorvex.key_store import (
    export_public_key,
    load_private_key,
    load_public_key,
    save_private_key,
)
from qorvex.session import new_session_context
from qorvex.signature import generate_keypair as generate_signing_keypair
from qorvex.signature import sign, verify


def test_ml_kem_roundtrip():
    private_key, public_key = generate_keypair()
    secret_a, ciphertext = encapsulate(public_key)
    secret_b = decapsulate(private_key, ciphertext)
    assert secret_a == secret_b
    assert len(secret_a) == 32
    assert len(ciphertext) == 1088


def test_envelope_roundtrip():
    private_key, public_key = generate_keypair()
    context = new_session_context(b"qorvex-tests")
    envelope = encrypt_for(public_key, b"post-quantum payload", context, "recipient-01")
    assert envelope["v"] == 2
    assert envelope["kem"] == "ML-KEM-768"
    assert decrypt_with(private_key, envelope, context) == b"post-quantum payload"


def test_wrong_context_fails():
    private_key, public_key = generate_keypair()
    envelope = encrypt_for(public_key, b"payload", b"ctx-A", "recipient-01")
    with pytest.raises(ValueError):
        decrypt_with(private_key, envelope, b"ctx-B")


def test_tampered_ciphertext_fails():
    private_key, public_key = generate_keypair()
    envelope = encrypt_for(public_key, b"payload", b"ctx", "recipient-01")
    envelope["ct"] = ("A" if envelope["ct"][0] != "A" else "B") + envelope["ct"][1:]
    with pytest.raises(ValueError):
        decrypt_with(private_key, envelope, b"ctx")


def test_tampered_kem_ciphertext_fails():
    private_key, public_key = generate_keypair()
    envelope = encrypt_for(public_key, b"payload", b"ctx", "recipient-01")
    envelope["kem_ct"] = ("A" if envelope["kem_ct"][0] != "A" else "B") + envelope["kem_ct"][1:]
    with pytest.raises(ValueError):
        decrypt_with(private_key, envelope, b"ctx")


def test_unknown_fields_rejected():
    private_key, public_key = generate_keypair()
    envelope = encrypt_for(public_key, b"payload", b"ctx", "recipient-01")
    envelope["fallback"] = "classical"
    with pytest.raises(ValueError):
        decrypt_with(private_key, envelope, b"ctx")


def test_ml_dsa_sign_verify():
    private_key, public_key = generate_signing_keypair()
    message = b"QORVEX signed statement"
    signature = sign(private_key, message)
    assert len(signature) == 3309
    assert verify(public_key, message, signature)
    assert not verify(public_key, b"tampered", signature)


def test_ml_dsa_context_bound():
    private_key, public_key = generate_signing_keypair()
    sig = sign(private_key, b"message", context=b"QORVEX/unit-test")
    assert verify(public_key, b"message", sig, context=b"QORVEX/unit-test")
    assert not verify(public_key, b"message", sig, context=b"other-context")


def test_private_key_encrypted_storage(tmp_path):
    kem_private, _ = generate_keypair()
    path = tmp_path / "kem-private.pem"
    password = b"correct-horse-battery-staple"
    save_private_key(path, kem_private, password)
    restored = load_private_key(path, password)
    assert restored.public_key().public_bytes_raw() == kem_private.public_key().public_bytes_raw()
    assert b"BEGIN ENCRYPTED PRIVATE KEY" in path.read_bytes()


def test_wrong_password_rejected(tmp_path):
    private_key, _ = generate_keypair()
    path = tmp_path / "private.pem"
    save_private_key(path, private_key, b"correct-horse-battery-staple")
    with pytest.raises((ValueError, TypeError)):
        load_private_key(path, b"incorrect-password-value")


def test_public_key_export_import():
    kem_private, kem_public = generate_keypair()
    raw = export_public_key(kem_public)
    restored = load_public_key("ML-KEM-768", raw)
    assert restored.public_bytes_raw() == kem_public.public_bytes_raw()
    assert len(kem_private.private_bytes_raw()) == 64


def test_session_contexts_are_unique_and_app_bound():
    a = new_session_context(b"application-A")
    b = new_session_context(b"application-A")
    c = new_session_context(b"application-B")
    assert len({a, b, c}) == 3
    assert a != c


def test_invalid_kid_rejected():
    _, public_key = generate_keypair()
    with pytest.raises(ValueError):
        encrypt_for(public_key, b"payload", b"ctx", "")

from qorvex.key_manager import KeyManager


def test_key_manager_create_rotate_retire_and_revoke(tmp_path):
    manager = KeyManager(tmp_path / "vault", b"this-is-a-long-test-password")
    first = manager.create_identity()
    assert manager.active_identity()["key_id"] == first["key_id"]
    with pytest.raises(RuntimeError):
        manager.create_identity()

    second = manager.rotate_identity()
    assert manager.active_identity()["key_id"] == second["key_id"]
    assert manager.public_identity(first["key_id"])["status"] == "retired"
    # Retired private keys remain available to decrypt historical messages.
    assert manager.load_kem_private(first["key_id"]) is not None
    assert manager.load_signing_private(second["key_id"]) is not None

    manager.revoke_identity(second["key_id"])
    with pytest.raises(PermissionError):
        manager.load_kem_private(second["key_id"])
    with pytest.raises(FileNotFoundError):
        manager.active_identity()

def test_retired_identity_cannot_sign(tmp_path):
    manager = KeyManager(tmp_path / "vault", b"this-is-a-long-test-password")
    old = manager.create_identity()
    new = manager.rotate_identity()
    with pytest.raises(PermissionError):
        manager.load_signing_private(old["key_id"])
    assert manager.load_signing_private(new["key_id"]) is not None

def test_public_api_encrypt_decrypt_and_signature():
    from qorvex import decrypt, encrypt, sign_message, verify_message
    kem_private, kem_public = generate_keypair()
    context = new_session_context(b"public-api-test")
    envelope = encrypt(b"hello API", kem_public, context, "recipient-api")
    assert decrypt(envelope, kem_private, context) == b"hello API"
    sig_private, sig_public = generate_signing_keypair()
    sig = sign_message(b"hello API", sig_private)
    assert verify_message(b"hello API", sig, sig_public)

def test_key_manager_exports_typed_public_keys(tmp_path):
    manager = KeyManager(tmp_path / "vault", b"this-is-a-long-test-password")
    identity = manager.create_identity()
    kem_private = manager.load_kem_private(identity["key_id"])
    kem_public = manager.load_kem_public(identity["key_id"])
    assert kem_private.public_key().public_bytes_raw() == kem_public.public_bytes_raw()
    sign_private = manager.load_signing_private(identity["key_id"])
    sign_public = manager.load_signing_public(identity["key_id"])
    test_sig = sign_private.sign(b"public key check")
    sign_public.verify(test_sig, b"public key check")


from qorvex.messaging import MessageVerificationError, QorvexMessenger, ReplayDetected
from qorvex.replay import ReplayStore
from qorvex.trust import TrustStore


def _device_pair(tmp_path):
    password = b"qorvex-test-vault-password-2026"
    alice_keys = KeyManager(tmp_path / "alice-vault", password)
    bob_keys = KeyManager(tmp_path / "bob-vault", password)
    alice_identity = alice_keys.create_identity()
    bob_identity = bob_keys.create_identity()

    alice_trust = TrustStore(tmp_path / "alice-trust.sqlite3")
    bob_trust = TrustStore(tmp_path / "bob-trust.sqlite3")
    bob_fingerprint = TrustStore.fingerprint(bob_identity)
    alice_fingerprint = TrustStore.fingerprint(alice_identity)
    alice_trust.trust_peer(bob_identity, bob_fingerprint)
    bob_trust.trust_peer(alice_identity, alice_fingerprint)

    alice = QorvexMessenger(alice_keys, alice_trust, ReplayStore(tmp_path / "alice-replay.sqlite3"))
    bob = QorvexMessenger(bob_keys, bob_trust, ReplayStore(tmp_path / "bob-replay.sqlite3"))
    return alice, bob, alice_identity, bob_identity, bob_trust


def test_two_device_signed_message_and_replay_rejection(tmp_path):
    alice, bob, alice_identity, bob_identity, _ = _device_pair(tmp_path)
    context = b"qorvex-chat/session-001"
    wire = alice.create_message(bob_identity["key_id"], b"hello from Alice", context, now=1_800_000_000)
    received = bob.receive_message(wire, bob_identity["key_id"], context, now=1_800_000_001)
    assert received.plaintext == b"hello from Alice"
    assert received.sender_key_id == alice_identity["key_id"]
    assert received.recipient_key_id == bob_identity["key_id"]
    with pytest.raises(ReplayDetected):
        bob.receive_message(wire, bob_identity["key_id"], context, now=1_800_000_002)


def test_signed_message_tampering_is_rejected(tmp_path):
    import json
    alice, bob, _, bob_identity, _ = _device_pair(tmp_path)
    context = b"qorvex-chat/session-002"
    wire = alice.create_message(bob_identity["key_id"], b"do not alter", context, now=1_800_000_000)
    changed = json.loads(wire)
    changed["issued_at"] += 1
    forged_wire = json.dumps(changed, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(MessageVerificationError, match="signature"):
        bob.receive_message(forged_wire, bob_identity["key_id"], context, now=1_800_000_001)


def test_untrusted_sender_is_rejected(tmp_path):
    from qorvex.messaging import QorvexMessenger
    alice, _, _, bob_identity, _ = _device_pair(tmp_path)
    password = b"qorvex-test-vault-password-2026"
    bob_keys = KeyManager(tmp_path / "bob-vault", password)
    empty_trust = TrustStore(tmp_path / "empty-trust.sqlite3")
    isolated_bob = QorvexMessenger(bob_keys, empty_trust, ReplayStore(tmp_path / "empty-replay.sqlite3"))
    wire = alice.create_message(bob_identity["key_id"], b"unauthorized sender", b"ctx", now=1_800_000_000)
    with pytest.raises(MessageVerificationError, match="not trusted"):
        isolated_bob.receive_message(wire, bob_identity["key_id"], b"ctx", now=1_800_000_001)


def test_wrong_recipient_is_rejected(tmp_path):
    alice, bob, _, bob_identity, _ = _device_pair(tmp_path)
    wire = alice.create_message(bob_identity["key_id"], b"wrong destination", b"ctx", now=1_800_000_000)
    with pytest.raises(MessageVerificationError, match="different recipient"):
        bob.receive_message(wire, "another-recipient-123", b"ctx", now=1_800_000_001)


def test_expired_message_is_rejected(tmp_path):
    alice, bob, _, bob_identity, _ = _device_pair(tmp_path)
    wire = alice.create_message(bob_identity["key_id"], b"expired", b"ctx", ttl_seconds=10, now=1_800_000_000)
    with pytest.raises(MessageVerificationError, match="expired"):
        bob.receive_message(wire, bob_identity["key_id"], b"ctx", now=1_800_000_011)


def test_message_with_future_timestamp_is_rejected(tmp_path):
    alice, bob, _, bob_identity, _ = _device_pair(tmp_path)
    wire = alice.create_message(bob_identity["key_id"], b"future", b"ctx", now=1_800_000_000)
    with pytest.raises(MessageVerificationError, match="future"):
        bob.receive_message(wire, bob_identity["key_id"], b"ctx", now=1_799_999_000)


def test_message_ttl_cannot_exceed_seven_days(tmp_path):
    alice, _, _, bob_identity, _ = _device_pair(tmp_path)
    with pytest.raises(ValueError, match="7 days"):
        alice.create_message(bob_identity["key_id"], b"too long", b"ctx", ttl_seconds=7 * 86400 + 1)


def test_peer_fingerprint_must_be_confirmed(tmp_path):
    keys = KeyManager(tmp_path / "peer-vault", b"qorvex-test-vault-password-2026")
    identity = keys.create_identity()
    trust = TrustStore(tmp_path / "pins.sqlite3")
    with pytest.raises(ValueError, match="fingerprint"):
        trust.trust_peer(identity, "SHA256:wrong-fingerprint")


def test_revoked_peer_cannot_send_or_verify(tmp_path):
    alice, bob, alice_identity, bob_identity, bob_trust = _device_pair(tmp_path)
    wire = alice.create_message(bob_identity["key_id"], b"before revocation", b"ctx", now=1_800_000_000)
    bob_trust.revoke_peer(alice_identity["key_id"])
    with pytest.raises(MessageVerificationError, match="not trusted"):
        bob.receive_message(wire, bob_identity["key_id"], b"ctx", now=1_800_000_001)


def test_replay_database_persists_across_instances(tmp_path):
    db_path = tmp_path / "persistent-replay.sqlite3"
    first = ReplayStore(db_path)
    assert first.consume("alice-key-123", "message-001", 1_800_001_000, now=1_800_000_000)
    second = ReplayStore(db_path)
    assert not second.consume("alice-key-123", "message-001", 1_800_001_000, now=1_800_000_001)


def test_duplicate_json_fields_are_rejected(tmp_path):
    alice, bob, _, bob_identity, _ = _device_pair(tmp_path)
    wire = alice.create_message(bob_identity["key_id"], b"duplicate field", b"ctx", now=1_800_000_000)
    with pytest.raises(MessageVerificationError, match="duplicate"):
        bob.receive_message(wire.replace(b'"v":1', b'"v":1,"v":1'), bob_identity["key_id"], b"ctx", now=1_800_000_001)

def test_replay_store_accepts_only_one_concurrent_delivery(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    database = tmp_path / "concurrent-replay.sqlite3"
    store = ReplayStore(database)
    def consume(_):
        return store.consume(
            "sender-key-concurrent", "same-message-id", 1_800_001_000, now=1_800_000_000
        )
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(consume, range(16)))
    assert sum(results) == 1

def test_key_manager_checks_private_public_key_pairing(tmp_path):
    password = b"qorvex-test-vault-password-2026"
    manager = KeyManager(tmp_path / "vault", password)
    identity = manager.create_identity()
    other_kem_private, _ = generate_keypair()
    other_sign_private, _ = generate_signing_keypair()
    identity_dir = tmp_path / "vault" / identity["key_id"]
    save_private_key(identity_dir / "kem-private.pem", other_kem_private, password)
    save_private_key(identity_dir / "sign-private.pem", other_sign_private, password)
    with pytest.raises(ValueError, match="does not match"):
        manager.load_kem_private(identity["key_id"])
    with pytest.raises(ValueError, match="does not match"):
        manager.load_signing_private(identity["key_id"])

def test_tcp_transport_delivers_signed_encrypted_message(tmp_path):
    import threading

    from qorvex.tcp import create_listener, receive_once, send_once

    alice, bob, _, bob_identity, _ = _device_pair(tmp_path)
    context = b"qorvex-tcp-test"
    wire = alice.create_message(bob_identity["key_id"], b"TCP end-to-end QORVEX", context)
    listener = create_listener("127.0.0.1", 0)
    port = listener.getsockname()[1]
    received = {}
    failures = {}

    def receive():
        try:
            received["message"] = receive_once(
                listener, bob, bob_identity["key_id"], context, timeout=10
            )
        except Exception as exc:  # noqa: BLE001 - propagate worker-thread failures to test
            failures["error"] = exc

    worker = threading.Thread(target=receive, daemon=True)
    worker.start()
    sent_bytes = send_once("127.0.0.1", port, wire, timeout=10)
    worker.join(timeout=15)
    listener.close()

    assert not worker.is_alive()
    assert "error" not in failures
    assert sent_bytes == len(wire)
    assert received["message"].plaintext == b"TCP end-to-end QORVEX"
