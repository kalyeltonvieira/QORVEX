from __future__ import annotations

import hashlib
import socket
from concurrent.futures import ThreadPoolExecutor

import pytest

from qorvex.forward import EncryptedSessionStore
from qorvex.signal_spqr_session import (
    SignalSpqrReplayError,
    SignalSpqrSession,
    SignalSpqrSessionError,
)
from qorvex.signal_spqr_transport import SignalSpqrTcpChannel

PASSWORD = b"signal-spqr-reference-session-password"
SECRET = hashlib.sha256(b"independent SPQR test session secret").digest()
SESSION_ID = "signal-ref-session-01"
ASSOCIATED_DATA = b"app=QORVEX;channel=test"


def _pair(tmp_path):
    alice_path = tmp_path / "alice-signal-spqr.sqlite3"
    bob_path = tmp_path / "bob-signal-spqr.sqlite3"
    alice_store = EncryptedSessionStore(alice_path, PASSWORD)
    bob_store = EncryptedSessionStore(bob_path, PASSWORD)
    alice = SignalSpqrSession(alice_store)
    bob = SignalSpqrSession(bob_store)
    alice.create(SESSION_ID, SECRET, "A2B")
    bob.create(SESSION_ID, SECRET, "B2A")
    return alice, bob, alice_path, bob_path


def test_reference_sessions_survive_restart_and_exchange_both_directions(tmp_path):
    alice, bob, alice_path, bob_path = _pair(tmp_path)

    outbound = alice.send(SESSION_ID, b"persisted Alice message", ASSOCIATED_DATA)
    # Reopen Bob's encrypted database with a fresh engine and session manager.
    bob = SignalSpqrSession(EncryptedSessionStore(bob_path, PASSWORD))
    received = bob.receive(SESSION_ID, outbound.wire, ASSOCIATED_DATA)
    assert received.plaintext == b"persisted Alice message"
    assert received.message_id == outbound.message_id

    # Reopen Alice after her send. Her durable outbox must contain the exact frame.
    alice = SignalSpqrSession(EncryptedSessionStore(alice_path, PASSWORD))
    assert alice.retransmit(SESSION_ID, outbound.message_id) == outbound.wire
    assert alice.pending_outgoing(SESSION_ID)[0].wire == outbound.wire

    reply = bob.send(SESSION_ID, b"persisted Bob reply", ASSOCIATED_DATA)
    alice = SignalSpqrSession(EncryptedSessionStore(alice_path, PASSWORD))
    accepted = alice.receive(SESSION_ID, reply.wire, ASSOCIATED_DATA)
    assert accepted.plaintext == b"persisted Bob reply"
    assert accepted.message_id == reply.message_id

    alice.acknowledge_outgoing(SESSION_ID, outbound.message_id)
    assert alice.pending_outgoing(SESSION_ID) == ()


def test_reference_spqr_accepts_out_of_order_application_delivery(tmp_path):
    alice, bob, _, _ = _pair(tmp_path)
    messages = [
        alice.send(SESSION_ID, f"ordered-{index}".encode(), ASSOCIATED_DATA)
        for index in range(8)
    ]

    received = [
        bob.receive(SESSION_ID, item.wire, ASSOCIATED_DATA).plaintext
        for item in reversed(messages)
    ]
    assert received == [f"ordered-{index}".encode() for index in reversed(range(8))]


def test_duplicate_envelope_is_rejected_exactly_once(tmp_path):
    alice, bob, _, bob_path = _pair(tmp_path)
    outbound = alice.send(SESSION_ID, b"single-use envelope", ASSOCIATED_DATA)
    accepted = bob.receive(SESSION_ID, outbound.wire, ASSOCIATED_DATA)
    assert accepted.plaintext == b"single-use envelope"

    bob_restarted = SignalSpqrSession(EncryptedSessionStore(bob_path, PASSWORD))
    with pytest.raises(SignalSpqrReplayError):
        bob_restarted.receive(SESSION_ID, outbound.wire, ASSOCIATED_DATA)


def test_concurrent_duplicate_delivery_is_accepted_once(tmp_path):
    alice, bob, _, _ = _pair(tmp_path)
    outbound = alice.send(SESSION_ID, b"race the duplicate", ASSOCIATED_DATA)

    def receive_once():
        try:
            return ("ok", bob.receive(SESSION_ID, outbound.wire, ASSOCIATED_DATA).plaintext)
        except SignalSpqrReplayError:
            return ("replay", None)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: receive_once(), range(2)))
    assert sorted(status for status, _ in outcomes) == ["ok", "replay"]
    assert [value for status, value in outcomes if status == "ok"] == [
        b"race the duplicate"
    ]


def test_bad_associated_data_does_not_consume_receiver_state(tmp_path):
    alice, bob, _, bob_path = _pair(tmp_path)
    outbound = alice.send(SESSION_ID, b"bound to context", ASSOCIATED_DATA)
    store = EncryptedSessionStore(bob_path, PASSWORD)
    before = store.get("@SIGNAL-SPQR-REFERENCE@:" + SESSION_ID)

    with pytest.raises(SignalSpqrSessionError, match="authentication failed"):
        bob.receive(SESSION_ID, outbound.wire, b"wrong context")

    after = store.get("@SIGNAL-SPQR-REFERENCE@:" + SESSION_ID)
    assert after == before
    assert bob.receive(SESSION_ID, outbound.wire, ASSOCIATED_DATA).plaintext == (
        b"bound to context"
    )


def test_retransmission_reuses_exact_envelope_without_advancing_ratchet(tmp_path):
    alice, _, alice_path, _ = _pair(tmp_path)
    store = EncryptedSessionStore(alice_path, PASSWORD)
    outbound = alice.send(SESSION_ID, b"must be retransmitted identically")
    before = store.get("@SIGNAL-SPQR-REFERENCE@:" + SESSION_ID)

    retransmitted = alice.retransmit(SESSION_ID, outbound.message_id)
    after = store.get("@SIGNAL-SPQR-REFERENCE@:" + SESSION_ID)
    assert retransmitted == outbound.wire
    assert before == after

    alice.acknowledge_outgoing(SESSION_ID, outbound.message_id)
    assert alice.pending_outgoing(SESSION_ID) == ()
    with pytest.raises(KeyError):
        alice.retransmit(SESSION_ID, outbound.message_id)


def test_length_prefixed_tcp_channel_round_trip_with_socketpair(tmp_path):
    alice, bob, _, _ = _pair(tmp_path)
    socket_a, socket_b = socket.socketpair()
    try:
        channel_a = SignalSpqrTcpChannel(
            socket_a, alice, SESSION_ID, associated_data=ASSOCIATED_DATA
        )
        channel_b = SignalSpqrTcpChannel(
            socket_b, bob, SESSION_ID, associated_data=ASSOCIATED_DATA
        )
        message_id = channel_a.send(b"over length-prefixed channel")
        received = channel_b.receive()
        assert received.message_id == message_id
        assert received.plaintext == b"over length-prefixed channel"
        channel_a.acknowledge(message_id)
        assert alice.pending_outgoing(SESSION_ID) == ()
        channel_a.close()
        channel_b.close()
    finally:
        try:
            socket_a.close()
        except OSError:
            pass
        try:
            socket_b.close()
        except OSError:
            pass


def test_malformed_envelope_is_rejected_before_state_mutation(tmp_path):
    alice, bob, _, bob_path = _pair(tmp_path)
    outbound = alice.send(SESSION_ID, b"malformed frame test", ASSOCIATED_DATA)
    store = EncryptedSessionStore(bob_path, PASSWORD)
    before = store.get("@SIGNAL-SPQR-REFERENCE@:" + SESSION_ID)
    broken = bytearray(outbound.wire)
    broken[-2] ^= 1

    with pytest.raises(SignalSpqrSessionError):
        bob.receive(SESSION_ID, bytes(broken), ASSOCIATED_DATA)
    assert store.get("@SIGNAL-SPQR-REFERENCE@:" + SESSION_ID) == before


def test_session_profile_namespace_is_separate_and_delete_is_scoped(tmp_path):
    store = EncryptedSessionStore(tmp_path / "shared.sqlite3", PASSWORD)
    ordinary_id = "ordinary-fs-session"
    store.create(ordinary_id, {"kind": "ordinary", "state": "kept"})
    session = SignalSpqrSession(store)
    session.create(SESSION_ID, SECRET, "A2B")
    session.delete(SESSION_ID)

    assert store.get(ordinary_id) == {"kind": "ordinary", "state": "kept"}

def test_outbox_message_limit_is_released_after_acknowledgement(tmp_path):
    store = EncryptedSessionStore(tmp_path / "bounded-outbox.sqlite3", PASSWORD)
    alice = SignalSpqrSession(store, max_outbox_messages=2)
    alice.create(SESSION_ID, SECRET, "A2B")

    first = alice.send(SESSION_ID, b"bounded queue one")
    second = alice.send(SESSION_ID, b"bounded queue two")
    assert len(alice.pending_outgoing(SESSION_ID)) == 2

    with pytest.raises(SignalSpqrSessionError, match="outbox message limit"):
        alice.send(SESSION_ID, b"must wait for an acknowledgement")

    alice.acknowledge_outgoing(SESSION_ID, first.message_id)
    third = alice.send(SESSION_ID, b"queue slot released")
    pending_ids = {item.message_id for item in alice.pending_outgoing(SESSION_ID)}
    assert pending_ids == {second.message_id, third.message_id}
