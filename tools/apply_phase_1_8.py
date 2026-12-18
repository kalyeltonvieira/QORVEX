from pathlib import Path

root = Path(r"D:\QORVEX")
session_path = root / "qorvex" / "signal_spqr_session.py"
source = session_path.read_text(encoding="utf-8-sig")
source = source.replace("from typing import Any\n", "from typing import Any, Protocol\n", 1)
needle = "_KDF_INFO = b\"QORVEX/SIGNAL-SPQR-REFERENCE-1/message-encryption-key\"\n\n\n"
protocol = '''_KDF_INFO = b"QORVEX/SIGNAL-SPQR-REFERENCE-1/message-encryption-key"


class SignalSpqrEngine(Protocol):
    """Stateless engine interface consumed by the persistent session manager."""

    def initialize(self, shared_secret: bytes, role: str) -> str: ...

    def send(self, state: str) -> tuple[bytes, bytes | None, str]: ...

    def receive(self, state: str, message: bytes) -> tuple[bytes | None, str]: ...


'''
if "class SignalSpqrEngine(Protocol)" not in source:
    if needle not in source:
        raise SystemExit("Could not find engine protocol insertion point")
    source = source.replace(needle, protocol, 1)
source = source.replace(
    "        engine: SignalSpqrReference | None = None,",
    "        engine: SignalSpqrEngine | None = None,",
    1,
)
source = source.replace(
    "    \"\"\"Encrypted, persistent sessions around Signal's standalone SPQR API.",
    "    \"\"\"Encrypted persistent sessions around a compatible stateless SPQR engine.",
    1,
)
source = source.replace(
    "    The SPQR message key is first domain-separated through HKDF-SHA256 and then",
    "    A single reference engine or a SignalSpqrPool can be supplied. The SPQR message key is first domain-separated through HKDF-SHA256 and then",
    1,
)
session_path.write_text(source, encoding="utf-8")

tests = r'''from __future__ import annotations

import hashlib
import socket
from concurrent.futures import ThreadPoolExecutor

import pytest

from qorvex.forward import EncryptedSessionStore
from qorvex.signal_spqr_pool import SignalSpqrPool
from qorvex.signal_spqr_session import (
    SignalSpqrReplayError,
    SignalSpqrSession,
    SignalSpqrSessionError,
)
from qorvex.signal_spqr_transport import SignalSpqrTcpChannel

PASSWORD = b"qorvex-pool-session-integration-password"
ASSOCIATED_DATA = b"app=QORVEX;phase=1.8"
SESSION_ALPHA = "pool-session-alpha"
SESSION_BETA = "pool-session-beta"


def make_pair(tmp_path):
    alice_path = tmp_path / "alice-pool.sqlite3"
    bob_path = tmp_path / "bob-pool.sqlite3"
    alice_pool = SignalSpqrPool(max_workers=2)
    bob_pool = SignalSpqrPool(max_workers=2)
    alice = SignalSpqrSession(
        EncryptedSessionStore(alice_path, PASSWORD), engine=alice_pool
    )
    bob = SignalSpqrSession(
        EncryptedSessionStore(bob_path, PASSWORD), engine=bob_pool
    )
    for session_id in (SESSION_ALPHA, SESSION_BETA):
        secret = hashlib.sha256(("secret:" + session_id).encode()).digest()
        alice.create(session_id, secret, "A2B")
        bob.create(session_id, secret, "B2A")
    return (
        alice, bob, alice_pool, bob_pool, alice_path, bob_path
    )


def close_pair(pair) -> None:
    pair[2].close()
    pair[3].close()


def test_two_pooled_peers_exchange_multiple_isolated_persistent_sessions(tmp_path):
    pair = make_pair(tmp_path)
    alice, bob, alice_pool, bob_pool, _, _ = pair
    try:
        payloads = {
            SESSION_ALPHA: b"alpha message through pool",
            SESSION_BETA: b"beta message through same pool",
        }

        with ThreadPoolExecutor(max_workers=4) as executor:
            outbound = dict(
                zip(
                    payloads,
                    executor.map(
                        lambda item: alice.send(
                            item[0], item[1], ASSOCIATED_DATA
                        ),
                        payloads.items(),
                    ),
                    strict=True,
                )
            )

        with ThreadPoolExecutor(max_workers=4) as executor:
            received = list(
                executor.map(
                    lambda item: bob.receive(
                        item[0], item[1].wire, ASSOCIATED_DATA
                    ),
                    outbound.items(),
                )
            )

        assert {entry.plaintext for entry in received} == set(payloads.values())
        assert len({entry.message_id for entry in received}) == 2
        assert all(
            len([pid for pid in pool.worker_pids if pid is not None]) == 2
            for pool in (alice_pool, bob_pool)
        )

        # Replies traverse the opposite direction through the same pooled engines.
        replies = [
            bob.send(session_id, ("reply:" + session_id).encode(), ASSOCIATED_DATA)
            for session_id in (SESSION_ALPHA, SESSION_BETA)
        ]
        accepted = [
            alice.receive(session_id, reply.wire, ASSOCIATED_DATA)
            for session_id, reply in zip(
                (SESSION_ALPHA, SESSION_BETA), replies, strict=True
            )
        ]
        assert [item.plaintext for item in accepted] == [
            b"reply:" + SESSION_ALPHA.encode(),
            b"reply:" + SESSION_BETA.encode(),
        ]
    finally:
        close_pair(pair)


def test_pooled_session_reopens_database_and_retransmits_exact_envelope(tmp_path):
    pair = make_pair(tmp_path)
    alice, bob, alice_pool, bob_pool, alice_path, _ = pair
    try:
        outbound = alice.send(
            SESSION_ALPHA, b"survive worker pool restart", ASSOCIATED_DATA
        )
        alice_pool.close()

        restarted_pool = SignalSpqrPool(max_workers=2)
        try:
            restarted_alice = SignalSpqrSession(
                EncryptedSessionStore(alice_path, PASSWORD),
                engine=restarted_pool,
            )
            assert restarted_alice.retransmit(
                SESSION_ALPHA, outbound.message_id
            ) == outbound.wire

            accepted = bob.receive(
                SESSION_ALPHA, outbound.wire, ASSOCIATED_DATA
            )
            assert accepted.plaintext == b"survive worker pool restart"

            restarted_alice.acknowledge_outgoing(
                SESSION_ALPHA, outbound.message_id
            )
            assert restarted_alice.pending_outgoing(SESSION_ALPHA) == ()
        finally:
            restarted_pool.close()
    finally:
        bob_pool.close()


def test_pooled_tcp_channel_round_trip_and_acknowledgement(tmp_path):
    pair = make_pair(tmp_path)
    alice, bob, _, _, _, _ = pair
    socket_a, socket_b = socket.socketpair()
    try:
        channel_a = SignalSpqrTcpChannel(
            socket_a, alice, SESSION_ALPHA, associated_data=ASSOCIATED_DATA
        )
        channel_b = SignalSpqrTcpChannel(
            socket_b, bob, SESSION_ALPHA, associated_data=ASSOCIATED_DATA
        )
        message_id = channel_a.send(b"TCP over persistent worker pools")
        received = channel_b.receive()
        assert received.message_id == message_id
        assert received.plaintext == b"TCP over persistent worker pools"

        # This is an application-confirmed ACK, not an automatic TCP receipt.
        channel_a.acknowledge(message_id)
        assert alice.pending_outgoing(SESSION_ALPHA) == ()
        channel_a.close()
        channel_b.close()
    finally:
        socket_a.close()
        socket_b.close()
        close_pair(pair)


def test_pool_worker_crash_before_session_send_recovers_from_encrypted_state(tmp_path):
    pair = make_pair(tmp_path)
    alice, _, alice_pool, bob_pool, _, _ = pair
    try:
        worker = alice_pool._engines[0]
        old_pid = worker.process_id
        assert old_pid is not None
        assert worker._worker is not None
        worker._worker.kill()
        worker._worker.wait(timeout=5)

        # Route the next call to the terminated worker; the adapter must restart it.
        alice_pool._cursor = 0
        outbound = alice.send(
            SESSION_ALPHA, b"state supplied again after worker crash", ASSOCIATED_DATA
        )
        assert outbound.wire
        assert worker.process_id is not None
        assert worker.process_id != old_pid

        pending = alice.pending_outgoing(SESSION_ALPHA)
        assert any(item.wire == outbound.wire for item in pending)
    finally:
        close_pair(pair)


def test_pooled_receiver_auth_failure_and_replay_do_not_corrupt_session(tmp_path):
    pair = make_pair(tmp_path)
    alice, bob, _, _, _, _ = pair
    try:
        outbound = alice.send(
            SESSION_BETA, b"authenticated pooled message", ASSOCIATED_DATA
        )
        before = bob.store.get(
            "@SIGNAL-SPQR-REFERENCE@:" + SESSION_BETA
        )

        with pytest.raises(SignalSpqrSessionError, match="authentication failed"):
            bob.receive(SESSION_BETA, outbound.wire, b"wrong app context")

        after = bob.store.get("@SIGNAL-SPQR-REFERENCE@:" + SESSION_BETA)
        assert after == before

        accepted = bob.receive(
            SESSION_BETA, outbound.wire, ASSOCIATED_DATA
        )
        assert accepted.plaintext == b"authenticated pooled message"
        with pytest.raises(SignalSpqrReplayError):
            bob.receive(SESSION_BETA, outbound.wire, ASSOCIATED_DATA)
    finally:
        close_pair(pair)
'''
test_path = root / "tests" / "test_signal_spqr_pool_integration.py"
test_path.write_text(tests, encoding="utf-8")

init = root / "qorvex" / "__init__.py"
s = init.read_text(encoding="utf-8-sig")
if "SignalSpqrEngine" not in s:
    s = s.replace(
        "from .signal_spqr_session import (\n",
        "from .signal_spqr_session import (\n    SignalSpqrEngine,\n",
        1,
    )
    s = s.replace(
        '    "SignalSpqrPoolOverloaded",\n',
        '    "SignalSpqrPoolOverloaded",\n    "SignalSpqrEngine",\n',
        1,
    )
# Keep public export ordering deterministic.
import ast
import re
match = re.search(r"__all__ = \[(.*?)\n\]", s, re.S)
items = ast.literal_eval("[" + match.group(1) + "\n]")
rendered = "__all__ = [\n" + "".join(f"    {item!r},\n" for item in sorted(items)) + "]"
s = s[:match.start()] + rendered + s[match.end():]
s = s.replace("0.16.0", "0.17.0")
init.write_text(s, encoding="utf-8")

pyproject = root / "pyproject.toml"
pyproject.write_text(
    pyproject.read_text(encoding="utf-8-sig").replace("0.16.0", "0.17.0"),
    encoding="utf-8",
)

changelog = root / "CHANGELOG.md"
old = changelog.read_text(encoding="utf-8-sig")
if "## 0.17.0" not in old:
    changelog.write_text(
        "## 0.17.0 - 2026-12-17\n\n"
        "- Integrated the bounded native SPQR worker pool through a structural engine protocol accepted by persistent sessions.\n"
        "- Added end-to-end tests for multiple isolated sessions, bidirectional messages, database and pool restart, TCP transport, application acknowledgements, replay rejection, authentication failure rollback, and worker crash recovery.\n"
        "- Preserved the existing encrypted session record and envelope formats; the pool does not own persistent ratchet state.\n\n"
        + old,
        encoding="utf-8",
    )

notes = {
    "README.md": "\n### Pooled persistent sessions (0.17.0)\n\nSignalSpqrSession now accepts any stateless engine implementing initialize, send, and receive. SignalSpqrPool satisfies this protocol and can be injected as the engine, allowing multiple encrypted sessions to share bounded native workers without changing their on-disk state or envelope format. The integration tests cover independent sessions, bidirectional traffic, restarts, crash recovery, and TCP transport.\n",
    "SIGNAL_SPQR_REFERENCE.md": "\n## Session-manager integration (QORVEX 0.17.0)\n\nThe session manager now types its engine dependency through a structural SignalSpqrEngine protocol. A single SignalSpqrReference or a SignalSpqrPool can be supplied. The same encrypted state format, per-session namespace, application envelope, outbox, inbox replay cache, and delivery-confirmation semantics remain in use. Pool workers are execution resources only; they do not hold session state.\n",
    "SECURITY.md": "\n### Pooled session integration\n\nThe worker pool can be injected into the persistent Signal SPQR session manager through a stateless engine protocol. Each encrypted session retains its own database state, outbox, and replay cache. Integration tests cover authentication failure rollback, replay rejection, worker restart, independent concurrent sessions, and TCP framing. TCP delivery is not itself an authenticated application acknowledgement; pending outbox entries must only be cleared after peer-level confirmation.\n",
}
for rel, note in notes.items():
    p = root / rel
    text = p.read_text(encoding="utf-8-sig")
    if note.strip() not in text:
        p.write_text(text + note, encoding="utf-8")

print("QORVEX 0.17.0 pooled-session integration files written")

