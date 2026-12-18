"""Signed QORVEX device messages with pinned identities and durable replay rejection."""
from __future__ import annotations

import base64
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any

from .envelope import decrypt_with, encrypt_for
from .key_manager import KeyManager
from .replay import ReplayStore
from .signature import sign, verify
from .trust import TrustStore

_PROTOCOL = "QORVEX-MSG-1"
_VERSION = 1
_SIGNATURE_ALGORITHM = "ML-DSA-65"
_SIGNATURE_CONTEXT = b"QORVEX/v2/transport"
_MAX_TTL_SECONDS = 7 * 24 * 60 * 60
_CLOCK_SKEW_SECONDS = 300
_MAX_WIRE_BYTES = 16 * 1024 * 1024
_UNSIGNED_FIELDS = {
    "v", "protocol", "signature_alg", "sender_kid", "recipient_kid",
    "message_id", "issued_at", "expires_at", "envelope",
}
_ALL_FIELDS = _UNSIGNED_FIELDS | {"signature"}


class MessageVerificationError(ValueError):
    """The message format, signature, identity or validity window was rejected."""


class ReplayDetected(MessageVerificationError):
    """This authenticated message identifier has already been accepted."""


@dataclass(frozen=True)
class ReceivedMessage:
    sender_key_id: str
    recipient_key_id: str
    message_id: str
    issued_at: int
    expires_at: int
    plaintext: bytes


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise MessageVerificationError("invalid message encoding")
    try:
        raw = value.encode("ascii")
        decoded = base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True)
        if _b64e(decoded) != value:
            raise ValueError("non-canonical base64url")
        return decoded
    except Exception as exc:
        raise MessageVerificationError("invalid message encoding") from exc


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise MessageVerificationError("duplicate JSON field")
        result[key] = value
    return result


def _parse_wire(wire: bytes) -> dict[str, Any]:
    if not isinstance(wire, bytes):
        raise TypeError("wire message must be bytes")
    if not wire or len(wire) > _MAX_WIRE_BYTES:
        raise MessageVerificationError("message size is outside the allowed range")
    try:
        message = json.loads(wire.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except MessageVerificationError:
        raise
    except Exception as exc:
        raise MessageVerificationError("invalid message JSON") from exc
    if not isinstance(message, dict) or set(message) != _ALL_FIELDS:
        raise MessageVerificationError("unknown or missing message fields")
    if _canonical(message) != wire:
        raise MessageVerificationError("message JSON is not canonical")
    return message


class QorvexMessenger:
    """Application-level message wrapper; the caller supplies byte transport."""

    def __init__(self, keys: KeyManager, trust: TrustStore, replay: ReplayStore):
        self.keys = keys
        self.trust = trust
        self.replay = replay

    def create_message(
        self,
        recipient_key_id: str,
        plaintext: bytes,
        context: bytes,
        ttl_seconds: int = 24 * 60 * 60,
        now: int | None = None,
    ) -> bytes:
        if not isinstance(plaintext, bytes) or not isinstance(context, bytes):
            raise TypeError("plaintext and context must be bytes")
        if type(ttl_seconds) is not int or not (1 <= ttl_seconds <= _MAX_TTL_SECONDS):
            raise ValueError("ttl_seconds must be between 1 second and 7 days")
        if not isinstance(recipient_key_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", recipient_key_id):
            raise ValueError("invalid recipient key identifier")
        recipient_kem_public, _ = self.trust.get_peer(recipient_key_id)
        sender = self.keys.active_identity()
        sender_private = self.keys.load_signing_private(sender["key_id"])
        issued_at = int(time.time()) if now is None else now
        if type(issued_at) is not int:
            raise TypeError("now must be an integer Unix timestamp")
        expires_at = issued_at + ttl_seconds
        encrypted = encrypt_for(recipient_kem_public, plaintext, context, recipient_key_id)
        unsigned = {
            "v": _VERSION,
            "protocol": _PROTOCOL,
            "signature_alg": _SIGNATURE_ALGORITHM,
            "sender_kid": sender["key_id"],
            "recipient_kid": recipient_key_id,
            "message_id": _b64e(secrets.token_bytes(32)),
            "issued_at": issued_at,
            "expires_at": expires_at,
            "envelope": encrypted,
        }
        signature = sign(sender_private, _canonical(unsigned), context=_SIGNATURE_CONTEXT)
        complete = {**unsigned, "signature": _b64e(signature)}
        wire = _canonical(complete)
        if len(wire) > _MAX_WIRE_BYTES:
            raise ValueError("message exceeds the QORVEX transport size limit")
        return wire

    def receive_message(
        self,
        wire: bytes,
        recipient_key_id: str,
        expected_context: bytes,
        now: int | None = None,
    ) -> ReceivedMessage:
        message = _parse_wire(wire)
        if type(message["v"]) is not int or message["v"] != _VERSION or message["protocol"] != _PROTOCOL:
            raise MessageVerificationError("unsupported QORVEX message protocol")
        if message["signature_alg"] != _SIGNATURE_ALGORITHM:
            raise MessageVerificationError("unsupported signature algorithm")
        sender_id = message["sender_kid"]
        recipient_id = message["recipient_kid"]
        if not isinstance(sender_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", sender_id):
            raise MessageVerificationError("invalid sender key identifier")
        if recipient_id != recipient_key_id:
            raise MessageVerificationError("message is addressed to a different recipient")
        message_id = message["message_id"]
        if len(_b64d(message_id)) != 32:
            raise MessageVerificationError("invalid message identifier")
        issued_at, expires_at = message["issued_at"], message["expires_at"]
        if type(issued_at) is not int or type(expires_at) is not int:
            raise MessageVerificationError("invalid message timestamps")
        if expires_at <= issued_at or expires_at - issued_at > _MAX_TTL_SECONDS:
            raise MessageVerificationError("invalid message validity window")
        current = int(time.time()) if now is None else now
        if type(current) is not int:
            raise TypeError("now must be an integer Unix timestamp")
        if issued_at > current + _CLOCK_SKEW_SECONDS:
            raise MessageVerificationError("message creation time is in the future")
        if expires_at <= current:
            raise MessageVerificationError("message has expired")
        if not isinstance(message["envelope"], dict):
            raise MessageVerificationError("invalid encrypted envelope")
        if message["envelope"].get("kid") != recipient_id:
            raise MessageVerificationError("recipient identity does not match encrypted envelope")

        try:
            _, sender_signing_public = self.trust.get_peer(sender_id)
        except PermissionError as exc:
            raise MessageVerificationError("sender is not trusted or has been revoked") from exc
        signature = _b64d(message["signature"])
        unsigned = {key: message[key] for key in _UNSIGNED_FIELDS}
        if not verify(sender_signing_public, _canonical(unsigned), signature, context=_SIGNATURE_CONTEXT):
            raise MessageVerificationError("message signature verification failed")

        recipient_private = self.keys.load_kem_private(recipient_id)
        try:
            plaintext = decrypt_with(recipient_private, message["envelope"], expected_context)
        except (ValueError, TypeError) as exc:
            raise MessageVerificationError("encrypted payload authentication failed") from exc

        if not self.replay.consume(sender_id, message_id, expires_at, now=current):
            raise ReplayDetected("message has already been accepted")
        return ReceivedMessage(
            sender_key_id=sender_id,
            recipient_key_id=recipient_id,
            message_id=message_id,
            issued_at=issued_at,
            expires_at=expires_at,
            plaintext=plaintext,
        )
