"""Persistent message sessions for the isolated Signal SPQR reference profile.

This module intentionally does not implement QORVEX's SckaProvider protocol.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .forward import EncryptedSessionStore
from .signal_spqr import (
    PROFILE,
    UPSTREAM_COMMIT,
    UPSTREAM_VERSION,
    SignalSpqrReference,
)

_MAX_PLAINTEXT = 1024 * 1024
_MAX_ENVELOPE = 16 * 1024 * 1024
_MAX_ASSOCIATED_DATA = 64 * 1024
_MAX_OUTBOX_MESSAGES = 256
_MAX_OUTBOX_BYTES = 16 * 1024 * 1024
_MAX_INBOX_IDS = 4096
_STORAGE_PREFIX = "@SIGNAL-SPQR-REFERENCE@:"
_ENVELOPE_FIELDS = {
    "v",
    "profile",
    "session_id",
    "message_id",
    "spqr",
    "nonce",
    "ct",
}
_MESSAGE_ID_DOMAIN = b"QORVEX/SIGNAL-SPQR-REFERENCE-1/message-id\x00"
_AAD_DOMAIN = b"QORVEX/SIGNAL-SPQR-REFERENCE-1/aead\x00"
_KDF_INFO = b"QORVEX/SIGNAL-SPQR-REFERENCE-1/message-encryption-key"


class SignalSpqrEngine(Protocol):
    """Stateless engine interface consumed by the persistent session manager."""

    def initialize(self, shared_secret: bytes, role: str) -> str: ...

    def send(self, state: str) -> tuple[bytes, bytes | None, str]: ...

    def receive(self, state: str, message: bytes) -> tuple[bytes | None, str]: ...


class SignalSpqrSessionError(RuntimeError):
    """A persisted reference-SPQR session or encrypted envelope was rejected."""


class SignalSpqrReplayError(SignalSpqrSessionError):
    """An envelope has already been accepted by this session."""


@dataclass(frozen=True)
class SignalSpqrOutbound:
    message_id: str
    wire: bytes


@dataclass(frozen=True)
class SignalSpqrReceived:
    message_id: str
    plaintext: bytes


def _b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64d(value: Any, field: str, maximum: int) -> bytes:
    if not isinstance(value, str) or not value or len(value) > maximum * 2:
        raise SignalSpqrSessionError(f"invalid {field} field")
    try:
        raw = value.encode("ascii")
        result = base64.b64decode(
            raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True
        )
    except Exception as exc:
        raise SignalSpqrSessionError(f"invalid {field} encoding") from exc
    if len(result) > maximum or _b64e(result) != value:
        raise SignalSpqrSessionError(f"invalid {field} size or encoding")
    return result


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SignalSpqrSessionError("duplicate JSON field")
        result[key] = value
    return result


def _validate_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not re.fullmatch(
        r"[A-Za-z0-9_-]{8,64}", session_id
    ):
        raise ValueError("session_id must contain 8-64 ASCII letters, digits, _ or -")
    return session_id


def _storage_id(session_id: str) -> str:
    return _STORAGE_PREFIX + _validate_session_id(session_id)


def _validate_associated_data(value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError("associated_data must be bytes")
    if len(value) > _MAX_ASSOCIATED_DATA:
        raise ValueError("associated_data exceeds the 64 KiB limit")
    return value


def _message_id(session_id: str, spqr_message: bytes, nonce: bytes) -> str:
    data = (
        _MESSAGE_ID_DOMAIN
        + session_id.encode("ascii")
        + len(spqr_message).to_bytes(4, "big")
        + spqr_message
        + nonce
    )
    return hashlib.sha256(data).hexdigest()


def _message_aad(
    session_id: str, message_id: str, spqr_message: bytes, application_ad: bytes
) -> bytes:
    session_bytes = session_id.encode("ascii")
    return (
        _AAD_DOMAIN
        + len(session_bytes).to_bytes(2, "big")
        + session_bytes
        + bytes.fromhex(message_id)
        + len(spqr_message).to_bytes(4, "big")
        + spqr_message
        + len(application_ad).to_bytes(4, "big")
        + application_ad
    )


def _message_key(spqr_key: bytes, session_id: str, message_id: str) -> bytes:
    if not isinstance(spqr_key, bytes) or len(spqr_key) != 32:
        raise SignalSpqrSessionError("SPQR did not produce a 32-byte message key")
    info = _KDF_INFO + b"\x00" + session_id.encode("ascii") + bytes.fromhex(message_id)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(spqr_key)


def _parse_envelope(
    wire: bytes, expected_session_id: str
) -> tuple[str, bytes, bytes, bytes]:
    if not isinstance(wire, bytes):
        raise TypeError("wire envelope must be bytes")
    if not wire or len(wire) > _MAX_ENVELOPE:
        raise SignalSpqrSessionError("envelope size is outside the allowed range")
    try:
        obj = json.loads(
            wire.decode("utf-8"), object_pairs_hook=_pairs_no_duplicates
        )
    except SignalSpqrSessionError:
        raise
    except Exception as exc:
        raise SignalSpqrSessionError("invalid SPQR reference envelope JSON") from exc
    if not isinstance(obj, dict) or set(obj) != _ENVELOPE_FIELDS:
        raise SignalSpqrSessionError("unknown or missing envelope fields")
    if _canonical(obj) != wire:
        raise SignalSpqrSessionError("envelope is not canonical JSON")
    if type(obj["v"]) is not int or obj["v"] != 1 or obj["profile"] != PROFILE:
        raise SignalSpqrSessionError("unsupported SPQR reference envelope profile")
    if obj["session_id"] != expected_session_id:
        raise SignalSpqrSessionError("envelope belongs to a different session")
    message_id = obj["message_id"]
    if not isinstance(message_id, str) or not re.fullmatch(r"[0-9a-f]{64}", message_id):
        raise SignalSpqrSessionError("invalid envelope message identifier")
    spqr_message = _b64d(obj["spqr"], "SPQR message", _MAX_ENVELOPE // 2)
    nonce = _b64d(obj["nonce"], "nonce", 12)
    ciphertext = _b64d(obj["ct"], "ciphertext", _MAX_PLAINTEXT + 16)
    if len(nonce) != 12 or len(ciphertext) < 16:
        raise SignalSpqrSessionError("invalid nonce or ciphertext length")
    expected_id = _message_id(expected_session_id, spqr_message, nonce)
    if not hmac.compare_digest(message_id, expected_id):
        raise SignalSpqrSessionError("envelope message identifier mismatch")
    return message_id, spqr_message, nonce, ciphertext


class SignalSpqrSession:
    """Encrypted persistent sessions around a compatible stateless SPQR engine.

    A single reference engine or a SignalSpqrPool can be supplied. The SPQR message key is first domain-separated through HKDF-SHA256 and then
    used for AES-256-GCM application payload encryption. This is an application
    envelope around the standalone SPQR API, not part of Signal's wire format.
    """

    def __init__(
        self,
        store: EncryptedSessionStore,
        engine: SignalSpqrEngine | None = None,
        *,
        max_outbox_messages: int = _MAX_OUTBOX_MESSAGES,
        max_outbox_bytes: int = _MAX_OUTBOX_BYTES,
        max_inbox_ids: int = _MAX_INBOX_IDS,
    ) -> None:
        if not isinstance(store, EncryptedSessionStore):
            raise TypeError("store must be an EncryptedSessionStore")
        if not 1 <= max_outbox_messages <= _MAX_OUTBOX_MESSAGES:
            raise ValueError("max_outbox_messages is outside the allowed range")
        if not 1024 <= max_outbox_bytes <= _MAX_OUTBOX_BYTES:
            raise ValueError("max_outbox_bytes is outside the allowed range")
        if not 64 <= max_inbox_ids <= _MAX_INBOX_IDS:
            raise ValueError("max_inbox_ids is outside the allowed range")
        self.store = store
        self.engine = engine or SignalSpqrReference()
        self.max_outbox_messages = max_outbox_messages
        self.max_outbox_bytes = max_outbox_bytes
        self.max_inbox_ids = max_inbox_ids

    @staticmethod
    def _validate_state(state: dict[str, Any]) -> None:
        expected = {
            "profile",
            "upstream_version",
            "upstream_commit",
            "role",
            "session_id",
            "state",
            "outbox",
            "inbox",
        }
        if not isinstance(state, dict) or set(state) != expected:
            raise SignalSpqrSessionError("persisted SPQR session state schema mismatch")
        if (
            state["profile"] != PROFILE
            or state["upstream_version"] != UPSTREAM_VERSION
            or state["upstream_commit"] != UPSTREAM_COMMIT
        ):
            raise SignalSpqrSessionError("persisted session uses a different SPQR profile")
        if state["role"] not in {"A2B", "B2A"}:
            raise SignalSpqrSessionError("persisted session role is invalid")
        if not isinstance(state["session_id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", state["session_id"]):
            raise SignalSpqrSessionError("persisted session identifier is invalid")
        if not isinstance(state["state"], str):
            raise SignalSpqrSessionError("persisted SPQR state is invalid")
        _b64d(state["state"], "persisted state", 16 * 1024 * 1024)
        if not isinstance(state["outbox"], list) or not isinstance(state["inbox"], list):
            raise SignalSpqrSessionError("persisted SPQR queues are invalid")
        if len(state["outbox"]) > _MAX_OUTBOX_MESSAGES or len(state["inbox"]) > _MAX_INBOX_IDS:
            raise SignalSpqrSessionError("persisted SPQR queue exceeds its limit")
        total_outbox_bytes = 0
        for item in state["outbox"]:
            if (
                not isinstance(item, dict)
                or set(item) != {"id", "wire", "created_at"}
                or not isinstance(item["id"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", item["id"])
                or type(item["created_at"]) is not int
            ):
                raise SignalSpqrSessionError("persisted outbox entry is malformed")
            stored_wire = _b64d(item["wire"], "outbox wire", _MAX_ENVELOPE)
            parsed_id, _, _, _ = _parse_envelope(stored_wire, state["session_id"])
            if not hmac.compare_digest(item["id"], parsed_id):
                raise SignalSpqrSessionError("persisted outbox identifier mismatch")
            total_outbox_bytes += len(stored_wire)
        if total_outbox_bytes > _MAX_OUTBOX_BYTES:
            raise SignalSpqrSessionError("persisted outbox byte limit exceeded")
        if any(
            not isinstance(item, str) or not re.fullmatch(r"[0-9a-f]{64}", item)
            for item in state["inbox"]
        ):
            raise SignalSpqrSessionError("persisted replay cache is malformed")
        if len(set(state["inbox"])) != len(state["inbox"]):
            raise SignalSpqrSessionError("persisted replay cache contains duplicates")

    def create(self, session_id: str, shared_secret: bytes, role: str) -> None:
        session_id = _validate_session_id(session_id)
        state = self.engine.initialize(shared_secret, role)
        self.store.create(
            _storage_id(session_id),
            {
                "profile": PROFILE,
                "upstream_version": UPSTREAM_VERSION,
                "upstream_commit": UPSTREAM_COMMIT,
                "role": role,
                "session_id": session_id,
                "state": state,
                "outbox": [],
                "inbox": [],
            },
        )

    def _mutate(
        self, session_id: str, operation: Callable[[dict[str, Any]], Any]
    ) -> Any:
        storage_id = _storage_id(session_id)

        def checked(state: dict[str, Any]) -> Any:
            self._validate_state(state)
            return operation(state)

        return self.store.mutate(storage_id, checked)

    def send(
        self, session_id: str, plaintext: bytes, associated_data: bytes = b""
    ) -> SignalSpqrOutbound:
        session_id = _validate_session_id(session_id)
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes")
        if not plaintext or len(plaintext) > _MAX_PLAINTEXT:
            raise ValueError("plaintext must be between 1 byte and 1 MiB")
        associated_data = _validate_associated_data(associated_data)

        def operation(state: dict[str, Any]) -> SignalSpqrOutbound:
            outbox: list[dict[str, Any]] = state["outbox"]
            if len(outbox) >= self.max_outbox_messages:
                raise SignalSpqrSessionError("outbox message limit reached")
            current_bytes = sum(len(item["wire"]) for item in outbox)
            if current_bytes >= self.max_outbox_bytes:
                raise SignalSpqrSessionError("outbox byte limit reached")

            spqr_message, key, next_state = self.engine.send(state["state"])
            if key is None:
                raise SignalSpqrSessionError(
                    "SPQR produced no application message key; state was not advanced"
                )
            nonce = os.urandom(12)
            message_id = _message_id(session_id, spqr_message, nonce)
            aad = _message_aad(session_id, message_id, spqr_message, associated_data)
            aead_key = _message_key(key, session_id, message_id)
            ciphertext = AESGCM(aead_key).encrypt(nonce, plaintext, aad)
            envelope = {
                "v": 1,
                "profile": PROFILE,
                "session_id": session_id,
                "message_id": message_id,
                "spqr": _b64e(spqr_message),
                "nonce": _b64e(nonce),
                "ct": _b64e(ciphertext),
            }
            wire = _canonical(envelope)
            if len(wire) > _MAX_ENVELOPE:
                raise SignalSpqrSessionError("encrypted envelope exceeds size limit")
            if current_bytes + len(wire) > self.max_outbox_bytes:
                raise SignalSpqrSessionError("outbox byte limit would be exceeded")

            state["state"] = next_state
            outbox.append(
                {
                    "id": message_id,
                    "wire": _b64e(wire),
                    "created_at": int(time.time()),
                }
            )
            return SignalSpqrOutbound(message_id=message_id, wire=wire)

        return self._mutate(session_id, operation)

    def receive(
        self, session_id: str, wire: bytes, associated_data: bytes = b""
    ) -> SignalSpqrReceived:
        session_id = _validate_session_id(session_id)
        associated_data = _validate_associated_data(associated_data)
        message_id, spqr_message, nonce, ciphertext = _parse_envelope(wire, session_id)

        def operation(state: dict[str, Any]) -> SignalSpqrReceived:
            inbox: list[str] = state["inbox"]
            if message_id in inbox:
                raise SignalSpqrReplayError("SPQR reference envelope was already received")

            key, next_state = self.engine.receive(state["state"], spqr_message)
            if key is None:
                raise SignalSpqrSessionError(
                    "SPQR produced no application message key; state was not advanced"
                )
            aad = _message_aad(session_id, message_id, spqr_message, associated_data)
            aead_key = _message_key(key, session_id, message_id)
            try:
                plaintext = AESGCM(aead_key).decrypt(nonce, ciphertext, aad)
            except InvalidTag as exc:
                raise SignalSpqrSessionError(
                    "SPQR message was processed but application authentication failed"
                ) from exc

            state["state"] = next_state
            inbox.append(message_id)
            if len(inbox) > self.max_inbox_ids:
                del inbox[: len(inbox) - self.max_inbox_ids]
            return SignalSpqrReceived(message_id=message_id, plaintext=plaintext)

        return self._mutate(session_id, operation)

    def pending_outgoing(self, session_id: str) -> tuple[SignalSpqrOutbound, ...]:
        session_id = _validate_session_id(session_id)
        state = self.store.get(_storage_id(session_id))
        self._validate_state(state)
        result = []
        for item in state["outbox"]:
            if (
                not isinstance(item, dict)
                or set(item) != {"id", "wire", "created_at"}
                or not isinstance(item["id"], str)
                or type(item["created_at"]) is not int
            ):
                raise SignalSpqrSessionError("persisted outbox entry is malformed")
            wire = _b64d(item["wire"], "outbox wire", _MAX_ENVELOPE)
            _parse_envelope(wire, session_id)
            result.append(SignalSpqrOutbound(item["id"], wire))
        return tuple(result)

    def retransmit(self, session_id: str, message_id: str) -> bytes:
        session_id = _validate_session_id(session_id)
        if not isinstance(message_id, str) or not re.fullmatch(r"[0-9a-f]{64}", message_id):
            raise ValueError("invalid message_id")
        for item in self.pending_outgoing(session_id):
            if hmac.compare_digest(item.message_id, message_id):
                return item.wire
        raise KeyError("outgoing message is not pending")

    def acknowledge_outgoing(self, session_id: str, message_id: str) -> None:
        session_id = _validate_session_id(session_id)
        if not isinstance(message_id, str) or not re.fullmatch(r"[0-9a-f]{64}", message_id):
            raise ValueError("invalid message_id")

        def operation(state: dict[str, Any]) -> None:
            outbox: list[dict[str, Any]] = state["outbox"]
            for index, item in enumerate(outbox):
                if hmac.compare_digest(item.get("id", ""), message_id):
                    del outbox[index]
                    return
            raise KeyError("outgoing message is not pending")

        self._mutate(session_id, operation)

    def delete(self, session_id: str) -> None:
        self.store.delete(_storage_id(_validate_session_id(session_id)))



