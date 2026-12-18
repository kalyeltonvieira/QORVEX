from __future__ import annotations

import base64
import json

import pytest

from qorvex.bootstrap import (
    AuthenticatedBootstrap,
    AuthenticatedBootstrapError,
)
from qorvex.braid import BraidSckaProvider
from qorvex.forward import EncryptedSessionStore, OneTimePreKeyStore
from qorvex.key_manager import KeyManager
from qorvex.signature import sign
from qorvex.spqr import QorvexSparseRatchet
from qorvex.trust import TrustStore

NOW = 1_800_000_000
PASSWORD = b"qorvex-auth-bootstrap-test-password"


class NoopScka:
    """Non-cryptographic SCKA fixture for exercising bootstrap-to-SPQR wiring."""

    def initialize(self, shared_secret: bytes, role: str) -> dict:
        return {"epoch": 0, "role": role}

    def send(self, state: dict):
        return None, state["epoch"], None, dict(state)

    def receive(self, state: dict, message):
        return state["epoch"], None, dict(state)


def _pair(tmp_path):
    alice_keys = KeyManager(tmp_path / "alice-vault", PASSWORD)
    bob_keys = KeyManager(tmp_path / "bob-vault", PASSWORD)
    alice_identity = alice_keys.create_identity()
    bob_identity = bob_keys.create_identity()

    alice_trust = TrustStore(tmp_path / "alice-trust.sqlite3")
    bob_trust = TrustStore(tmp_path / "bob-trust.sqlite3")
    alice_trust.trust_peer(bob_identity, TrustStore.fingerprint(bob_identity))
    bob_trust.trust_peer(alice_identity, TrustStore.fingerprint(alice_identity))

    alice_sessions = EncryptedSessionStore(tmp_path / "alice-sessions.sqlite3", PASSWORD)
    bob_sessions = EncryptedSessionStore(tmp_path / "bob-sessions.sqlite3", PASSWORD)
    alice_ratchet = QorvexSparseRatchet(alice_sessions, NoopScka())
    bob_ratchet = QorvexSparseRatchet(bob_sessions, NoopScka())

    alice_prekeys = OneTimePreKeyStore(tmp_path / "alice-prekeys", alice_keys, PASSWORD)
    bob_prekeys = OneTimePreKeyStore(tmp_path / "bob-prekeys", bob_keys, PASSWORD)
    alice_bootstrap = AuthenticatedBootstrap(
        alice_keys, alice_trust, alice_prekeys, alice_sessions, alice_ratchet
    )
    bob_bootstrap = AuthenticatedBootstrap(
        bob_keys, bob_trust, bob_prekeys, bob_sessions, bob_ratchet
    )
    return {
        "alice_keys": alice_keys,
        "bob_keys": bob_keys,
        "alice_identity": alice_identity,
        "bob_identity": bob_identity,
        "alice_trust": alice_trust,
        "bob_trust": bob_trust,
        "alice_sessions": alice_sessions,
        "bob_sessions": bob_sessions,
        "alice_ratchet": alice_ratchet,
        "bob_ratchet": bob_ratchet,
        "alice_prekeys": alice_prekeys,
        "bob_prekeys": bob_prekeys,
        "alice": alice_bootstrap,
        "bob": bob_bootstrap,
        "root": tmp_path,
    }


def _bundle(pair):
    return pair["bob_prekeys"].generate(count=1, now=NOW - 10)[0]


def _full_handshake(pair, bundle=None):
    bundle = bundle or _bundle(pair)
    session_id, init_wire = pair["alice"].initiate(bundle, b"chat:bootstrap-test", now=NOW)
    response = pair["bob"].respond(init_wire, b"chat:bootstrap-test", now=NOW + 1)
    finish = pair["alice"].finish(response, now=NOW + 2)
    confirm = pair["bob"].complete(finish, now=NOW + 3)
    completed_id = pair["alice"].confirm(confirm, now=NOW + 4)
    assert completed_id == session_id
    return session_id, init_wire, response, finish, confirm


def _canonical(message):
    return json.dumps(
        message, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _b64e(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def test_mutual_authenticated_bootstrap_installs_matching_spqr_sessions(tmp_path):
    pair = _pair(tmp_path)
    session_id, *_ = _full_handshake(pair)

    alice_state = pair["alice_sessions"].get(session_id)
    bob_state = pair["bob_sessions"].get(session_id)
    assert alice_state["protocol"] == "QORVEX-SPQR-1"
    assert bob_state["protocol"] == "QORVEX-SPQR-1"
    assert alice_state["role"] == "A2B"
    assert bob_state["role"] == "B2A"
    assert alice_state["root"] == bob_state["root"]

    wire = pair["alice_ratchet"].encrypt(
        session_id, b"secret after authenticated handshake",
        associated_data=b"chat:bootstrap-test",
    )
    received = pair["bob_ratchet"].decrypt(
        session_id, wire, associated_data=b"chat:bootstrap-test"
    )
    assert received.plaintext == b"secret after authenticated handshake"


def test_bootstrap_pending_state_survives_both_peer_restarts(tmp_path):
    pair = _pair(tmp_path)
    bundle = _bundle(pair)
    session_id, init_wire = pair["alice"].initiate(
        bundle, b"restart-context", now=NOW
    )

    # Reopen Alice's encrypted database before she receives the response.
    a_store = EncryptedSessionStore(tmp_path / "alice-sessions.sqlite3", PASSWORD)
    a_ratchet = QorvexSparseRatchet(a_store, NoopScka())
    pair["alice"] = AuthenticatedBootstrap(
        pair["alice_keys"], pair["alice_trust"], pair["alice_prekeys"], a_store, a_ratchet
    )

    response = pair["bob"].respond(init_wire, b"restart-context", now=NOW + 1)

    # Reopen Bob after the one-time prekey was consumed and ephemeral key persisted.
    b_store = EncryptedSessionStore(tmp_path / "bob-sessions.sqlite3", PASSWORD)
    b_ratchet = QorvexSparseRatchet(b_store, NoopScka())
    pair["bob"] = AuthenticatedBootstrap(
        pair["bob_keys"], pair["bob_trust"], pair["bob_prekeys"], b_store, b_ratchet
    )

    finish = pair["alice"].finish(response, now=NOW + 2)
    confirm = pair["bob"].complete(finish, now=NOW + 3)

    # Initiator restart after sending Finish but before receiving key confirmation.
    a_store2 = EncryptedSessionStore(tmp_path / "alice-sessions.sqlite3", PASSWORD)
    a_ratchet2 = QorvexSparseRatchet(a_store2, NoopScka())
    pair["alice"] = AuthenticatedBootstrap(
        pair["alice_keys"], pair["alice_trust"], pair["alice_prekeys"], a_store2, a_ratchet2
    )
    assert pair["alice"].confirm(confirm, now=NOW + 4) == session_id
    assert a_store2.get(session_id)["role"] == "A2B"
    assert b_store.get(session_id)["role"] == "B2A"


def test_wrong_context_does_not_consume_the_one_time_prekey(tmp_path):
    pair = _pair(tmp_path)
    bundle = _bundle(pair)
    _, init_wire = pair["alice"].initiate(
        bundle, b"expected-context", now=NOW
    )

    with pytest.raises(AuthenticatedBootstrapError, match="context"):
        pair["bob"].respond(init_wire, b"different-context", now=NOW + 1)

    prekey_path = (
        tmp_path / "bob-prekeys" / "private" / f"{bundle['prekey_id']}.pem"
    )
    assert prekey_path.exists()
    assert pair["bob_prekeys"].get_bundle(bundle["prekey_id"], now=NOW + 2)


def test_tampered_init_signature_is_rejected_before_prekey_consumption(tmp_path):
    pair = _pair(tmp_path)
    bundle = _bundle(pair)
    _, init_wire = pair["alice"].initiate(bundle, b"signature-check", now=NOW)
    message = json.loads(init_wire)
    message["nonce_i"] = _b64e(b"Z" * 32)
    tampered = _canonical(message)

    with pytest.raises(AuthenticatedBootstrapError, match="signature"):
        pair["bob"].respond(tampered, b"signature-check", now=NOW + 1)

    prekey_path = (
        tmp_path / "bob-prekeys" / "private" / f"{bundle['prekey_id']}.pem"
    )
    assert prekey_path.exists()


def test_untrusted_initiator_is_rejected_before_prekey_consumption(tmp_path):
    pair = _pair(tmp_path)
    bundle = _bundle(pair)
    _, init_wire = pair["alice"].initiate(bundle, b"trust-check", now=NOW)

    empty_trust = TrustStore(tmp_path / "bob-empty-trust.sqlite3")
    isolated_ratchet = QorvexSparseRatchet(pair["bob_sessions"], NoopScka())
    isolated_bob = AuthenticatedBootstrap(
        pair["bob_keys"],
        empty_trust,
        pair["bob_prekeys"],
        pair["bob_sessions"],
        isolated_ratchet,
    )
    with pytest.raises(AuthenticatedBootstrapError, match="not trusted"):
        isolated_bob.respond(init_wire, b"trust-check", now=NOW + 1)

    assert pair["bob_prekeys"].get_bundle(bundle["prekey_id"], now=NOW + 2)


def test_downgrade_attempt_is_rejected_before_prekey_consumption(tmp_path):
    pair = _pair(tmp_path)
    bundle = _bundle(pair)
    _, init_wire = pair["alice"].initiate(bundle, b"downgrade-check", now=NOW)
    message = json.loads(init_wire)
    message["suite"] = "ML-KEM-512+ML-DSA-65"
    downgraded = _canonical(message)

    with pytest.raises(AuthenticatedBootstrapError, match="suite"):
        pair["bob"].respond(downgraded, b"downgrade-check", now=NOW + 1)
    assert pair["bob_prekeys"].get_bundle(bundle["prekey_id"], now=NOW + 2)


def test_tampered_responder_signature_is_rejected_and_valid_response_can_retry(tmp_path):
    pair = _pair(tmp_path)
    bundle = _bundle(pair)
    _, init_wire = pair["alice"].initiate(bundle, b"responder-signature", now=NOW)
    response = pair["bob"].respond(init_wire, b"responder-signature", now=NOW + 1)
    changed = json.loads(response)
    changed["nonce_r"] = _b64e(b"X" * 32)

    with pytest.raises(AuthenticatedBootstrapError, match="signature"):
        pair["alice"].finish(_canonical(changed), now=NOW + 2)

    finish = pair["alice"].finish(response, now=NOW + 2)
    confirm = pair["bob"].complete(finish, now=NOW + 3)
    session_id = pair["alice"].confirm(confirm, now=NOW + 4)
    assert pair["alice_sessions"].get(session_id)["root"] == pair["bob_sessions"].get(session_id)["root"]


def test_signed_finish_with_invalid_key_confirmation_is_rejected(tmp_path):
    pair = _pair(tmp_path)
    bundle = _bundle(pair)
    _, init_wire = pair["alice"].initiate(bundle, b"finish-mac", now=NOW)
    response = pair["bob"].respond(init_wire, b"finish-mac", now=NOW + 1)
    finish_wire = pair["alice"].finish(response, now=NOW + 2)
    finish = json.loads(finish_wire)
    finish["key_confirmation"] = _b64e(b"\x00" * 48)
    unsigned = {key: value for key, value in finish.items() if key != "signature"}
    finish["signature"] = _b64e(
        sign(
            pair["alice_keys"].load_signing_private(pair["alice_identity"]["key_id"]),
            _canonical(unsigned),
            context=b"QORVEX/AUTH-1/finish",
        )
    )
    forged = _canonical(finish)

    with pytest.raises(AuthenticatedBootstrapError, match="key confirmation"):
        pair["bob"].complete(forged, now=NOW + 3)
    with pytest.raises(KeyError):
        pair["bob_sessions"].get(finish["session_id"])


def test_invalid_responder_confirmation_does_not_install_initiator_session(tmp_path):
    pair = _pair(tmp_path)
    session_id, _, _, _, confirm = _full_handshake_responder_only(pair)
    message = json.loads(confirm)
    message["key_confirmation"] = _b64e(b"\x00" * 48)
    forged = _canonical(message)

    with pytest.raises(AuthenticatedBootstrapError, match="confirmation"):
        pair["alice"].confirm(forged, now=NOW + 4)
    with pytest.raises(KeyError):
        pair["alice_sessions"].get(session_id)

    assert pair["alice"].confirm(confirm, now=NOW + 5) == session_id


def _full_handshake_responder_only(pair):
    bundle = _bundle(pair)
    session_id, init_wire = pair["alice"].initiate(
        bundle, b"responder-confirm", now=NOW
    )
    response = pair["bob"].respond(init_wire, b"responder-confirm", now=NOW + 1)
    finish = pair["alice"].finish(response, now=NOW + 2)
    confirm = pair["bob"].complete(finish, now=NOW + 3)
    return session_id, init_wire, response, finish, confirm


def test_duplicate_init_and_finish_are_idempotent_but_new_prekey_use_is_not(tmp_path):
    pair = _pair(tmp_path)
    bundle = _bundle(pair)
    session_id, init_wire = pair["alice"].initiate(
        bundle, b"idempotency", now=NOW
    )
    response = pair["bob"].respond(init_wire, b"idempotency", now=NOW + 1)
    assert pair["bob"].respond(init_wire, b"idempotency", now=NOW + 1) == response

    finish = pair["alice"].finish(response, now=NOW + 2)
    confirm = pair["bob"].complete(finish, now=NOW + 3)
    assert pair["bob"].complete(finish, now=NOW + 3) == confirm
    assert pair["alice"].confirm(confirm, now=NOW + 4) == session_id
    with pytest.raises(AuthenticatedBootstrapError, match="already completed"):
        pair["alice"].confirm(confirm, now=NOW + 5)

    # The same single-use prekey cannot initiate a different session.
    second_id, second_init = pair["alice"].initiate(
        bundle, b"idempotency", now=NOW + 6
    )
    assert second_id != session_id
    with pytest.raises(AuthenticatedBootstrapError, match="unavailable"):
        pair["bob"].respond(second_init, b"idempotency", now=NOW + 7)


def test_expired_handshake_is_rejected(tmp_path):
    pair = _pair(tmp_path)
    bundle = _bundle(pair)
    _, init_wire = pair["alice"].initiate(
        bundle, b"expires", ttl_seconds=30, now=NOW
    )
    with pytest.raises(AuthenticatedBootstrapError, match="expired"):
        pair["bob"].respond(init_wire, b"expires", now=NOW + 31)


def test_authenticated_bootstrap_connects_real_braid_spqr_ratchets(tmp_path):
    pair = _pair(tmp_path)
    alice_ratchet = QorvexSparseRatchet(pair["alice_sessions"], BraidSckaProvider())
    bob_ratchet = QorvexSparseRatchet(pair["bob_sessions"], BraidSckaProvider())
    pair["alice_ratchet"] = alice_ratchet
    pair["bob_ratchet"] = bob_ratchet
    pair["alice"] = AuthenticatedBootstrap(
        pair["alice_keys"], pair["alice_trust"], pair["alice_prekeys"],
        pair["alice_sessions"], alice_ratchet
    )
    pair["bob"] = AuthenticatedBootstrap(
        pair["bob_keys"], pair["bob_trust"], pair["bob_prekeys"],
        pair["bob_sessions"], bob_ratchet
    )

    session_id, *_ = _full_handshake(pair)
    wire_a = alice_ratchet.encrypt(
        session_id, b"real Braid after authenticated bootstrap",
        associated_data=b"chat:bootstrap-test"
    )
    received_b = bob_ratchet.decrypt(
        session_id, wire_a, associated_data=b"chat:bootstrap-test"
    )
    assert received_b.plaintext == b"real Braid after authenticated bootstrap"

    wire_b = bob_ratchet.encrypt(
        session_id, b"authenticated reply over real Braid",
        associated_data=b"chat:bootstrap-test"
    )
    received_a = alice_ratchet.decrypt(
        session_id, wire_b, associated_data=b"chat:bootstrap-test"
    )
    assert received_a.plaintext == b"authenticated reply over real Braid"


def test_revoked_initiator_is_rejected_before_responder_session_install(tmp_path):
    pair = _pair(tmp_path)
    bundle = _bundle(pair)
    _, init_wire = pair["alice"].initiate(bundle, b"revocation-check", now=NOW)
    response = pair["bob"].respond(init_wire, b"revocation-check", now=NOW + 1)
    finish = pair["alice"].finish(response, now=NOW + 2)

    pair["bob_trust"].revoke_peer(pair["alice_identity"]["key_id"])
    with pytest.raises(AuthenticatedBootstrapError, match="revoked"):
        pair["bob"].complete(finish, now=NOW + 3)
    with pytest.raises(KeyError):
        pair["bob_sessions"].get(json.loads(init_wire)["session_id"])


def test_initiator_identity_rotation_before_confirmation_aborts_session(tmp_path):
    pair = _pair(tmp_path)
    session_id, _, _, _, confirm = _full_handshake_responder_only(pair)
    pair["alice_keys"].rotate_identity()

    with pytest.raises(AuthenticatedBootstrapError, match="rotated"):
        pair["alice"].confirm(confirm, now=NOW + 4)
    with pytest.raises(KeyError):
        pair["alice_sessions"].get(session_id)
