import json

import pytest

from qorvex.forward import (
    EncryptedSessionStore,
    ForwardSecureError,
    OneTimePreKeyStore,
    PreKeyUnavailable,
    QorvexForwardSecure,
    SessionReplay,
)
from qorvex.key_manager import KeyManager
from qorvex.trust import TrustStore


def _fs_pair(tmp_path):
    password = b"qorvex-forward-secure-test-vault"
    alice_keys = KeyManager(tmp_path / "alice-vault", password)
    bob_keys = KeyManager(tmp_path / "bob-vault", password)
    alice_identity = alice_keys.create_identity()
    bob_identity = bob_keys.create_identity()

    alice_trust = TrustStore(tmp_path / "alice-trust.sqlite3")
    bob_trust = TrustStore(tmp_path / "bob-trust.sqlite3")
    alice_trust.trust_peer(bob_identity, TrustStore.fingerprint(bob_identity))
    bob_trust.trust_peer(alice_identity, TrustStore.fingerprint(alice_identity))

    alice_prekeys = OneTimePreKeyStore(tmp_path / "alice-prekeys", alice_keys, password)
    bob_prekeys = OneTimePreKeyStore(tmp_path / "bob-prekeys", bob_keys, password)
    alice_sessions = EncryptedSessionStore(tmp_path / "alice-sessions.sqlite3", password)
    bob_sessions = EncryptedSessionStore(tmp_path / "bob-sessions.sqlite3", password)

    alice = QorvexForwardSecure(alice_keys, alice_trust, alice_prekeys, alice_sessions)
    bob = QorvexForwardSecure(bob_keys, bob_trust, bob_prekeys, bob_sessions)
    return alice, bob, alice_identity, bob_identity, password, tmp_path


def _establish(alice, bob, bob_identity, now=1_800_000_000):
    bundles = bob.publish_prekeys(count=3, now=now - 10)
    context = b"qorvex/forward-secure/test-session"
    session_id, first_wire = alice.initiate(
        bundles[0], b"initial hello", context, now=now
    )
    received = bob.accept_initial(first_wire, context, now=now + 1)
    assert received.session_id == session_id
    assert received.plaintext == b"initial hello"
    return session_id, context, bundles


def test_one_time_prekey_initial_session_roundtrip_and_private_key_deleted(tmp_path):
    alice, bob, _, bob_identity, _, root = _fs_pair(tmp_path)
    session_id, context, bundles = _establish(alice, bob, bob_identity)
    prekey_file = root / "bob-prekeys" / "private" / f"{bundles[0]['prekey_id']}.pem"
    assert not prekey_file.exists()

    outgoing = alice.send(session_id, b"message one", now=1_800_000_002)
    received = bob.receive(outgoing, context, now=1_800_000_003)
    assert received.plaintext == b"message one"
    assert received.message_number == 1


def test_bidirectional_session_uses_distinct_directional_chains(tmp_path):
    alice, bob, _, bob_identity, _, _ = _fs_pair(tmp_path)
    session_id, context, _ = _establish(alice, bob, bob_identity)
    a_to_b = alice.send(session_id, b"A to B", now=1_800_000_002)
    b_received = bob.receive(a_to_b, context, now=1_800_000_003)
    assert b_received.plaintext == b"A to B"

    b_to_a = bob.send(session_id, b"B to A", now=1_800_000_004)
    a_received = alice.receive(b_to_a, context, now=1_800_000_005)
    assert a_received.plaintext == b"B to A"


def test_symmetric_chain_handles_out_of_order_messages(tmp_path):
    alice, bob, _, bob_identity, _, _ = _fs_pair(tmp_path)
    session_id, context, _ = _establish(alice, bob, bob_identity)
    messages = [
        alice.send(session_id, f"message-{index}".encode(), now=1_800_000_002 + index)
        for index in range(3)
    ]

    received_3 = bob.receive(messages[2], context, now=1_800_000_010)
    received_1 = bob.receive(messages[0], context, now=1_800_000_011)
    received_2 = bob.receive(messages[1], context, now=1_800_000_012)
    assert [received_3.plaintext, received_1.plaintext, received_2.plaintext] == [
        b"message-2", b"message-0", b"message-1"
    ]


def test_replayed_message_is_rejected(tmp_path):
    alice, bob, _, bob_identity, _, _ = _fs_pair(tmp_path)
    session_id, context, _ = _establish(alice, bob, bob_identity)
    wire = alice.send(session_id, b"once only", now=1_800_000_002)
    bob.receive(wire, context, now=1_800_000_003)
    with pytest.raises(SessionReplay):
        bob.receive(wire, context, now=1_800_000_004)


def test_initial_handshake_cannot_reuse_consumed_prekey(tmp_path):
    alice, bob, _, _, _, _ = _fs_pair(tmp_path)
    bundles = bob.publish_prekeys(count=1, now=1_800_000_000)
    context = b"qorvex/one-time-prekey"
    _, first = alice.initiate(bundles[0], b"first", context, now=1_800_000_001)
    _, second = alice.initiate(bundles[0], b"second", context, now=1_800_000_001)
    bob.accept_initial(first, context, now=1_800_000_002)
    with pytest.raises(PreKeyUnavailable):
        bob.accept_initial(second, context, now=1_800_000_003)


def test_invalid_prekey_signature_is_rejected_before_encapsulation(tmp_path):
    alice, bob, _, _, _, _ = _fs_pair(tmp_path)
    bundle = bob.publish_prekeys(count=1, now=1_800_000_000)[0]
    bundle["public_key"] = (
        ("A" if bundle["public_key"][0] != "A" else "B")
        + bundle["public_key"][1:]
    )
    with pytest.raises(ForwardSecureError, match="signature"):
        alice.initiate(bundle, b"do not send", b"context", now=1_800_000_001)


def test_untrusted_prekey_owner_is_rejected(tmp_path):
    alice, bob, _, _, _, _ = _fs_pair(tmp_path)
    bundle = bob.publish_prekeys(count=1, now=1_800_000_000)[0]
    empty_trust = TrustStore(tmp_path / "untrusted.sqlite3")
    isolated_alice = QorvexForwardSecure(
        alice.keys,
        empty_trust,
        alice.prekeys,
        alice.sessions,
    )
    with pytest.raises(ForwardSecureError, match="not trusted"):
        isolated_alice.initiate(bundle, b"hello", b"context", now=1_800_000_001)


def test_wrong_context_rejected_without_consuming_prekey(tmp_path):
    alice, bob, _, _, _, root = _fs_pair(tmp_path)
    bundles = bob.publish_prekeys(count=1, now=1_800_000_000)
    _, wire = alice.initiate(bundles[0], b"payload", b"context-A", now=1_800_000_001)
    with pytest.raises(ForwardSecureError, match="context"):
        bob.accept_initial(wire, b"context-B", now=1_800_000_002)
    prekey_file = root / "bob-prekeys" / "private" / f"{bundles[0]['prekey_id']}.pem"
    assert prekey_file.exists()
    assert bob.prekeys.get_bundle(bundles[0]["prekey_id"], now=1_800_000_003)


def test_tampered_initial_ciphertext_fails_and_consumes_prekey(tmp_path):
    alice, bob, _, _, _, root = _fs_pair(tmp_path)
    bundles = bob.publish_prekeys(count=1, now=1_800_000_000)
    context = b"qorvex/tamper-init"
    _, wire = alice.initiate(bundles[0], b"payload", context, now=1_800_000_001)
    message = json.loads(wire)
    message["ct"] = ("A" if message["ct"][0] != "A" else "B") + message["ct"][1:]
    tampered = json.dumps(message, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(ForwardSecureError, match="signature"):
        bob.accept_initial(tampered, context, now=1_800_000_002)
    # Signed bytes are checked before the receiver consumes one-time key material.
    path = root / "bob-prekeys" / "private" / f"{bundles[0]['prekey_id']}.pem"
    assert path.exists()


def test_message_tampering_does_not_advance_receive_chain(tmp_path):
    alice, bob, _, bob_identity, _, _ = _fs_pair(tmp_path)
    session_id, context, _ = _establish(alice, bob, bob_identity)
    wire = alice.send(session_id, b"authenticated", now=1_800_000_002)
    message = json.loads(wire)
    message["ct"] = ("A" if message["ct"][0] != "A" else "B") + message["ct"][1:]
    tampered = json.dumps(message, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(ForwardSecureError, match="signature"):
        bob.receive(tampered, context, now=1_800_000_003)
    received = bob.receive(wire, context, now=1_800_000_004)
    assert received.plaintext == b"authenticated"


def test_expired_message_is_rejected(tmp_path):
    alice, bob, _, bob_identity, _, _ = _fs_pair(tmp_path)
    session_id, context, _ = _establish(alice, bob, bob_identity)
    wire = alice.send(session_id, b"expires", ttl_seconds=5, now=1_800_000_002)
    with pytest.raises(ForwardSecureError, match="expired"):
        bob.receive(wire, context, now=1_800_000_008)


def test_session_state_survives_restart_with_encrypted_storage(tmp_path):
    alice, bob, _, bob_identity, password, root = _fs_pair(tmp_path)
    session_id, context, _ = _establish(alice, bob, bob_identity)
    wire = alice.send(session_id, b"persisted session", now=1_800_000_002)

    restarted_store = EncryptedSessionStore(
        root / "bob-sessions.sqlite3", password
    )
    restarted_bob = QorvexForwardSecure(
        bob.keys, bob.trust, bob.prekeys, restarted_store
    )
    received = restarted_bob.receive(wire, context, now=1_800_000_003)
    assert received.plaintext == b"persisted session"


def test_wrong_session_store_password_fails_closed(tmp_path):
    alice, bob, _, bob_identity, _, root = _fs_pair(tmp_path)
    session_id, _, _ = _establish(alice, bob, bob_identity)
    wrong_store = EncryptedSessionStore(
        root / "bob-sessions.sqlite3", b"incorrect-session-vault-password"
    )
    with pytest.raises(RuntimeError, match="authentication"):
        wrong_store.get(session_id)


def test_message_number_gap_above_limit_is_rejected(tmp_path):
    alice, bob, _, bob_identity, _, _ = _fs_pair(tmp_path)
    session_id, context, _ = _establish(alice, bob, bob_identity)
    # Generate more than the bounded skipped-key window.
    wire = None
    for index in range(130):
        wire = alice.send(session_id, f"gap-{index}".encode(), now=1_800_000_002 + index)
    with pytest.raises(SessionReplay, match="window"):
        bob.receive(wire, context, now=1_800_000_200)


def test_session_context_is_authenticated(tmp_path):
    alice, bob, _, bob_identity, _, _ = _fs_pair(tmp_path)
    session_id, _context, _ = _establish(alice, bob, bob_identity)
    wire = alice.send(session_id, b"bound to context", now=1_800_000_002)
    with pytest.raises(ForwardSecureError, match="context"):
        bob.receive(wire, b"wrong-context", now=1_800_000_003)


def test_forward_secure_protocol_over_tcp_transport(tmp_path):
    import queue
    import threading

    from qorvex.tcp import create_listener, receive_bytes_once, send_once

    alice, bob, _, _, _, _ = _fs_pair(tmp_path)
    bundle = bob.publish_prekeys(count=1)[0]
    context = b"qorvex/tcp-forward-secure"
    session_id, initial_wire = alice.initiate(bundle, b"FS initial over TCP", context)

    def exchange(wire):
        listener = create_listener("127.0.0.1", 0)
        port = listener.getsockname()[1]
        result = queue.Queue()

        def receiver():
            try:
                result.put((True, receive_bytes_once(listener, timeout=10)))
            except Exception as exc:  # noqa: BLE001 - pass worker error to test thread
                result.put((False, exc))

        worker = threading.Thread(target=receiver, daemon=True)
        worker.start()
        sent = send_once("127.0.0.1", port, wire, timeout=10)
        worker.join(timeout=15)
        listener.close()
        assert not worker.is_alive()
        ok, value = result.get_nowait()
        if not ok:
            raise value
        assert sent == len(wire)
        return value

    received_initial = bob.accept_initial(exchange(initial_wire), context)
    assert received_initial.session_id == session_id
    assert received_initial.plaintext == b"FS initial over TCP"

    wire = alice.send(session_id, b"FS chained over TCP")
    received = bob.receive(exchange(wire), context)
    assert received.plaintext == b"FS chained over TCP"


def test_one_time_prekey_can_be_consumed_only_once_concurrently(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    _, bob, _, _, _, root = _fs_pair(tmp_path)
    bundle = bob.publish_prekeys(count=1, now=1_800_000_000)[0]
    prekey_id = bundle["prekey_id"]

    def consume(_):
        try:
            private_key, path = bob.prekeys.consume(
                prekey_id, bundle["recipient_kid"], now=1_800_000_001
            )
            path.unlink(missing_ok=True)
            return private_key is not None
        except PreKeyUnavailable:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(consume, range(16)))
    assert sum(results) == 1
    assert not (root / "bob-prekeys" / "private" / f"{prekey_id}.pem").exists()


def test_concurrent_sends_get_distinct_chain_counters(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    alice, bob, _, bob_identity, _, _ = _fs_pair(tmp_path)
    session_id, context, _ = _establish(alice, bob, bob_identity)

    def send(index):
        return alice.send(
            session_id, f"parallel-{index}".encode(), now=1_800_000_010 + index
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        wires = list(pool.map(send, range(6)))

    received = [bob.receive(wire, context, now=1_800_000_100) for wire in wires]
    assert sorted(message.message_number for message in received) == list(range(1, 7))
    assert {message.plaintext for message in received} == {
        f"parallel-{index}".encode() for index in range(6)
    }
