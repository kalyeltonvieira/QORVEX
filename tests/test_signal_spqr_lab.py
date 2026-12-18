"""Fault-injection and multi-process tests for SIGNAL-SPQR-REFERENCE-1."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENDPOINT = ROOT / "tools" / "signal_spqr_lab" / "endpoint.py"
PASSWORD = "signal-spqr-lab-password-for-test-only"
SESSION_ID = "spqr-lab-session-01"
AAD = b"lab/fault-injection/v1"
SECRET = bytes(range(32))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class EndpointProcess:
    """One independent Python process with its own persistent encrypted DB."""

    def __init__(self, database: Path):
        env = os.environ.copy()
        env["QORVEX_SIGNAL_SPQR_LAB_PASSWORD"] = PASSWORD
        self.process = subprocess.Popen(
            [sys.executable, str(ENDPOINT), "--database", str(database)],
            cwd=ROOT,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

    def call(self, **request: Any) -> dict[str, Any]:
        assert self.process.poll() is None, "endpoint process is not alive"
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        self.process.stdin.write(
            json.dumps(request, sort_keys=True, separators=(",", ":")) + "\n"
        )
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            stderr = self.process.stderr.read() if self.process.stderr else ""
            raise AssertionError(f"endpoint exited without response: {stderr[-2000:]}")
        response = json.loads(line)
        assert isinstance(response, dict)
        return response

    def stop(self, *, abrupt: bool = False) -> None:
        if self.process.poll() is not None:
            return
        if abrupt:
            self.process.kill()
        else:
            self.call(op="shutdown")
        self.process.wait(timeout=10)
        if self.process.stdin:
            self.process.stdin.close()
        if self.process.stdout:
            self.process.stdout.close()
        if self.process.stderr:
            self.process.stderr.close()


@dataclass(frozen=True)
class Packet:
    sender: str
    message_id: str
    wire: bytes


class DeterministicFaultRelay:
    """A deterministic packet scheduler; it never changes the payload implicitly."""

    def __init__(self):
        self.held: list[Packet] = []
        self.dropped: list[Packet] = []

    def submit(self, sender: str, response: dict[str, Any]) -> int:
        assert response["ok"] is True
        packet = Packet(sender, response["id"], _unb64(response["wire"]))
        self.held.append(packet)
        return len(self.held) - 1

    def drop(self, index: int) -> Packet:
        packet = self.held.pop(index)
        self.dropped.append(packet)
        return packet

    def duplicate(self, index: int) -> Packet:
        return self.held[index]

    def corrupt(self, index: int) -> Packet:
        packet = self.held[index]
        changed = bytearray(packet.wire)
        changed[len(changed) // 2] ^= 0x01
        return Packet(packet.sender, packet.message_id, bytes(changed))

    def release(self, index: int) -> Packet:
        return self.held.pop(index)

    def deliver(self, packet: Packet, receiver: EndpointProcess) -> dict[str, Any]:
        return receiver.call(
            op="receive",
            session_id=SESSION_ID,
            wire=_b64(packet.wire),
            associated_data=_b64(AAD),
        )


def _initialize_pair(tmp_path: Path):
    alice = EndpointProcess(tmp_path / "alice.sqlite3")
    bob = EndpointProcess(tmp_path / "bob.sqlite3")
    secret = _b64(SECRET)
    assert alice.call(op="init", session_id=SESSION_ID, secret=secret, role="A2B")["ok"]
    assert bob.call(op="init", session_id=SESSION_ID, secret=secret, role="B2A")["ok"]
    return alice, bob


@pytest.mark.parametrize("case_id", ["BASIC-A2B", "BASIC-B2A"])
def test_fixed_scenario_vectors_in_independent_processes(tmp_path, case_id):
    vectors = json.loads(
        (ROOT / "vectors" / "signal_spqr_reference" / "cases.json").read_text(
            encoding="utf-8-sig"
        )
    )
    case = next(item for item in vectors["cases"] if item["id"] == case_id)
    sender = EndpointProcess(tmp_path / "sender.sqlite3")
    receiver = EndpointProcess(tmp_path / "receiver.sqlite3")
    try:
        secret = bytes.fromhex(case["initial_secret_hex"])
        sid = case["session_id"]
        assert sender.call(
            op="init", session_id=sid, secret=_b64(secret), role=case["sender_role"]
        )["ok"]
        assert receiver.call(
            op="init", session_id=sid, secret=_b64(secret), role=case["receiver_role"]
        )["ok"]

        sent = sender.call(
            op="send",
            session_id=sid,
            plaintext=_b64(case["plaintext_utf8"].encode()),
            associated_data=_b64(case["associated_data_utf8"].encode()),
        )
        assert sent["ok"]
        received = receiver.call(
            op="receive",
            session_id=sid,
            wire=sent["wire"],
            associated_data=_b64(case["associated_data_utf8"].encode()),
        )
        assert received["ok"]
        assert _unb64(received["plaintext"]) == case["plaintext_utf8"].encode()
    finally:
        sender.stop()
        receiver.stop()


def test_packet_loss_retransmission_after_abrupt_endpoint_restart(tmp_path):
    alice, bob = _initialize_pair(tmp_path)
    relay = DeterministicFaultRelay()
    try:
        sent = alice.call(
            op="send", session_id=SESSION_ID, plaintext=_b64(b"lost once"), associated_data=_b64(AAD)
        )
        packet_index = relay.submit("alice", sent)
        original = relay.drop(packet_index)

        # Simulate a process crash after send committed but before network delivery.
        alice.stop(abrupt=True)
        alice = EndpointProcess(tmp_path / "alice.sqlite3")
        pending = alice.call(op="pending", session_id=SESSION_ID)
        assert pending["ok"] and len(pending["messages"]) == 1
        restored = alice.call(
            op="retransmit", session_id=SESSION_ID, id=original.message_id
        )
        assert restored["ok"]
        assert _unb64(restored["wire"]) == original.wire

        delivered = bob.call(
            op="receive",
            session_id=SESSION_ID,
            wire=restored["wire"],
            associated_data=_b64(AAD),
        )
        assert delivered["ok"]
        assert _unb64(delivered["plaintext"]) == b"lost once"

        ack = alice.call(op="ack", session_id=SESSION_ID, id=original.message_id)
        assert ack["ok"]
        assert alice.call(op="pending", session_id=SESSION_ID)["messages"] == []
    finally:
        alice.stop()
        bob.stop()


def test_reordering_and_late_recovery_of_a_dropped_packet(tmp_path):
    alice, bob = _initialize_pair(tmp_path)
    relay = DeterministicFaultRelay()
    try:
        expected_by_id: dict[str, bytes] = {}
        packet_indexes = []
        for index in range(1, 7):
            sent = alice.call(
                op="send",
                session_id=SESSION_ID,
                plaintext=_b64(f"packet-{index}".encode()),
                associated_data=_b64(AAD),
            )
            packet_indexes.append(relay.submit("alice", sent))
            expected_by_id[sent["id"]] = f"packet-{index}".encode()
        dropped = relay.drop(packet_indexes[2])

        # Deliver packets 6, 5, 4, 2, 1; packet 3 stays dropped.
        order = [4, 3, 2, 1, 0]
        for index in order:
            packet = relay.release(index)
            accepted = relay.deliver(packet, bob)
            assert accepted["ok"], accepted
            assert _unb64(accepted["plaintext"]) == expected_by_id[packet.message_id]

        # The dropped packet is recovered later from the durable outbox.
        resent = alice.call(op="retransmit", session_id=SESSION_ID, id=dropped.message_id)
        assert resent["ok"] and _unb64(resent["wire"]) == dropped.wire
        last = bob.call(
            op="receive", session_id=SESSION_ID, wire=resent["wire"], associated_data=_b64(AAD)
        )
        assert last["ok"] and _unb64(last["plaintext"]) == b"packet-3"
    finally:
        alice.stop()
        bob.stop()


def test_duplicate_and_corrupted_packets_are_rejected_without_state_change(tmp_path):
    alice, bob = _initialize_pair(tmp_path)
    relay = DeterministicFaultRelay()
    try:
        response = alice.call(
            op="send", session_id=SESSION_ID, plaintext=_b64(b"protect this"), associated_data=_b64(AAD)
        )
        index = relay.submit("alice", response)
        packet = relay.duplicate(index)

        before = bob.call(op="snapshot", session_id=SESSION_ID)["digest"]
        corrupted = relay.corrupt(index)
        rejected = relay.deliver(corrupted, bob)
        assert rejected["ok"] is False
        after_corrupt = bob.call(op="snapshot", session_id=SESSION_ID)["digest"]
        assert before == after_corrupt

        accepted = relay.deliver(packet, bob)
        assert accepted["ok"] and _unb64(accepted["plaintext"]) == b"protect this"
        duplicate = relay.deliver(packet, bob)
        assert duplicate["ok"] is False and duplicate["error"] == "replay"
    finally:
        alice.stop()
        bob.stop()


def test_peer_restart_preserves_received_replay_state(tmp_path):
    alice, bob = _initialize_pair(tmp_path)
    relay = DeterministicFaultRelay()
    try:
        outgoing = alice.call(
            op="send", session_id=SESSION_ID, plaintext=_b64(b"received before restart"), associated_data=_b64(AAD)
        )
        packet = relay.release(relay.submit("alice", outgoing))
        first = relay.deliver(packet, bob)
        assert first["ok"]

        bob.stop(abrupt=True)
        bob = EndpointProcess(tmp_path / "bob.sqlite3")
        replay = relay.deliver(packet, bob)
        assert replay["ok"] is False and replay["error"] == "replay"
    finally:
        alice.stop()
        bob.stop()



def test_concurrent_send_transactions_preserve_messages_and_ratchet_state(tmp_path):
    alice, bob = _initialize_pair(tmp_path)
    try:
        payloads = [f"parallel-message-{index:02d}".encode() for index in range(24)]
        response = alice.call(
            op="send_concurrent",
            session_id=SESSION_ID,
            messages=[_b64(payload) for payload in payloads],
            associated_data=_b64(AAD),
            workers=4,
        )
        assert response["ok"]
        assert len(response["messages"]) == len(payloads)
        assert len({item["id"] for item in response["messages"]}) == len(payloads)

        expected = {
            item["id"]: payload for item, payload in zip(response["messages"], payloads)
        }
        for item in reversed(response["messages"]):
            accepted = bob.call(
                op="receive",
                session_id=SESSION_ID,
                wire=item["wire"],
                associated_data=_b64(AAD),
            )
            assert accepted["ok"], accepted
            assert _unb64(accepted["plaintext"]) == expected[item["id"]]
    finally:
        alice.stop()
        bob.stop()
