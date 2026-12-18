"""QORVEX-SPQR-1: generic Sparse Post-Quantum Ratchet engine.

This module implements the epoch/root-key/message-chain layer. A separately
reviewed SCKA provider must implement the provider interface below. No concrete
ML-KEM Braid provider is bundled in this release.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from typing import Any, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .forward import EncryptedSessionStore

_PROTOCOL = "QORVEX-SPQR-1"
_INFO_INIT = b"QORVEX/SPQR-1/init"
_INFO_ROOT = b"QORVEX/SPQR-1/root"
_INFO_CHAIN = b"QORVEX/SPQR-1/chain"
_INFO_MESSAGE = b"QORVEX/SPQR-1/message"
_MAX_SKIP = 128
_MAX_WIRE = 16 * 1024 * 1024
_MAX_SCKA_MESSAGE = 1024 * 1024
_WIRE_FIELDS = {"v", "protocol", "session_id", "epoch", "n", "scka", "nonce", "ct"}


class SparseRatchetError(ValueError):
    """A SPQR message, provider result, or state transition was rejected."""


class SparseRatchetReplay(SparseRatchetError):
    """A SPQR message counter was already consumed or exceeds the skip window."""


class SckaProvider(Protocol):
    """Adapter contract for an independently implemented SCKA protocol.

    initialize() must return JSON-serializable state.
    send() returns (opaque_message, sending_epoch, optional_(key_epoch,key),
                    new_provider_state).
    receive() returns (receiving_epoch, optional_(key_epoch,key),
                       new_provider_state).

    The SCKA implementation is responsible for authentication and correctness
    of its own protocol messages and for guaranteeing epoch agreement.
    """

    def initialize(self, shared_secret: bytes, role: str) -> dict[str, Any]: ...

    def send(
        self, state: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, int, tuple[int, bytes] | None, dict[str, Any]]: ...

    def receive(
        self, state: dict[str, Any], message: dict[str, Any] | None
    ) -> tuple[int, tuple[int, bytes] | None, dict[str, Any]]: ...


@dataclass(frozen=True)
class SparseRatchetMessage:
    session_id: str
    epoch: int
    message_number: int
    plaintext: bytes


def _b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64d(value: Any) -> bytes:
    if not isinstance(value, str):
        raise SparseRatchetError("invalid base64url field")
    try:
        raw = value.encode("ascii")
        decoded = base64.b64decode(
            raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True
        )
        if _b64e(decoded) != value:
            raise ValueError("non-canonical base64url")
        return decoded
    except Exception as exc:
        raise SparseRatchetError("invalid base64url field") from exc


def _canonical(value: dict[str, Any]) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SparseRatchetError("protocol data must be canonical JSON") from exc


def _reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SparseRatchetError("duplicate JSON field")
        result[key] = value
    return result


def _parse_wire(wire: bytes) -> dict[str, Any]:
    if not isinstance(wire, bytes):
        raise TypeError("wire data must be bytes")
    if not wire or len(wire) > _MAX_WIRE:
        raise SparseRatchetError("wire size is outside the allowed range")
    try:
        obj = json.loads(
            wire.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs
        )
    except SparseRatchetError:
        raise
    except Exception as exc:
        raise SparseRatchetError("invalid SPQR JSON") from exc
    if not isinstance(obj, dict) or set(obj) != _WIRE_FIELDS:
        raise SparseRatchetError("unknown or missing SPQR fields")
    if _canonical(obj) != wire:
        raise SparseRatchetError("SPQR message is not canonical JSON")
    if obj["v"] != 1 or obj["protocol"] != _PROTOCOL:
        raise SparseRatchetError("unsupported SPQR protocol version")
    if not isinstance(obj["session_id"], str) or not re.fullmatch(
        r"[A-Za-z0-9_-]{8,64}", obj["session_id"]
    ):
        raise SparseRatchetError("invalid session identifier")
    if type(obj["epoch"]) is not int or obj["epoch"] < 0:
        raise SparseRatchetError("invalid epoch")
    if type(obj["n"]) is not int or obj["n"] < 1:
        raise SparseRatchetError("invalid message number")
    if obj["scka"] is not None and not isinstance(obj["scka"], dict):
        raise SparseRatchetError("invalid SCKA message")
    nonce = _b64d(obj["nonce"])
    ciphertext = _b64d(obj["ct"])
    if len(nonce) != 12 or len(ciphertext) < 16:
        raise SparseRatchetError("invalid AEAD fields")
    return obj


def _chain_step(chain_key: bytes, counter: int) -> tuple[bytes, bytes]:
    ctr = counter.to_bytes(8, "big")
    next_key = hmac.new(chain_key, _INFO_CHAIN + ctr, hashlib.sha384).digest()[:32]
    message_key = hmac.new(chain_key, _INFO_MESSAGE + ctr, hashlib.sha384).digest()[:32]
    return next_key, message_key


class QorvexSparseRatchet:
    """SPQR key-schedule and AEAD engine backed by encrypted session storage.

    The caller supplies a conforming SCKA provider. Message decryption and the
    ratchet-state update happen inside one SQLite transaction; failed AEAD
    authentication rolls the state change back.
    """

    def __init__(self, sessions: EncryptedSessionStore, scka: SckaProvider):
        for method in ("initialize", "send", "receive"):
            if not callable(getattr(scka, method, None)):
                raise TypeError(f"SCKA provider must implement {method}()")
        self.sessions = sessions
        self.scka = scka

    @staticmethod
    def _validate_session_id(session_id: str) -> None:
        if not isinstance(session_id, str) or re.fullmatch(
            r"[A-Za-z0-9_-]{8,64}", session_id
        ) is None:
            raise ValueError("session_id must be 8-64 ASCII letters, digits, _ or -")

    @staticmethod
    def _validate_provider_state(value: Any) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise SparseRatchetError("SCKA provider state must be a JSON object")
        encoded = _canonical(value)
        if len(encoded) > _MAX_SCKA_MESSAGE:
            raise SparseRatchetError("SCKA provider state is too large")
        return json.loads(encoded)

    @staticmethod
    def _init_material(shared_secret: bytes) -> tuple[bytes, bytes, bytes]:
        material = HKDF(
            algorithm=hashes.SHA384(),
            length=96,
            salt=None,
            info=_INFO_INIT,
        ).derive(shared_secret)
        return material[:32], material[32:64], material[64:96]

    @staticmethod
    def _root_step(
        root_key: bytes, scka_key: bytes, key_epoch: int
    ) -> tuple[bytes, bytes, bytes]:
        info = _INFO_ROOT + key_epoch.to_bytes(8, "big")
        material = HKDF(
            algorithm=hashes.SHA384(),
            length=96,
            salt=root_key,
            info=info,
        ).derive(scka_key)
        return material[:32], material[32:64], material[64:96]

    def create(
        self, session_id: str, shared_secret: bytes, role: str
    ) -> None:
        self._validate_session_id(session_id)
        if not isinstance(shared_secret, bytes) or len(shared_secret) != 32:
            raise ValueError("initial shared_secret must be exactly 32 bytes")
        if role not in {"A2B", "B2A"}:
            raise ValueError("role must be 'A2B' or 'B2A'")
        root, a_to_b, b_to_a = self._init_material(shared_secret)
        if role == "A2B":
            send_chain, receive_chain = a_to_b, b_to_a
        else:
            send_chain, receive_chain = b_to_a, a_to_b
        provider_state = self._validate_provider_state(
            self.scka.initialize(shared_secret, role)
        )
        state = {
            "v": 1,
            "protocol": _PROTOCOL,
            "role": role,
            "root": _b64e(root),
            "epoch": 0,
            "chains": {
                "0": {
                    "send": {"ck": _b64e(send_chain), "n": 0},
                    "receive": {"ck": _b64e(receive_chain), "n": 0},
                }
            },
            "skipped": {},
            "scka_state": provider_state,
        }
        self.sessions.create(session_id, state)

    def _advance_epoch(self, state: dict[str, Any], output_key: Any) -> None:
        if (
            not isinstance(output_key, (tuple, list))
            or len(output_key) != 2
            or type(output_key[0]) is not int
            or not isinstance(output_key[1], bytes)
            or len(output_key[1]) != 32
        ):
            raise SparseRatchetError("invalid SCKA output key")
        key_epoch, key = output_key
        if key_epoch != state["epoch"] + 1:
            raise SparseRatchetError("SCKA output epoch is not the next epoch")
        root, a_to_b, b_to_a = self._root_step(
            _b64d(state["root"]), key, key_epoch
        )
        if state["role"] == "A2B":
            send_chain, receive_chain = a_to_b, b_to_a
        else:
            send_chain, receive_chain = b_to_a, a_to_b
        state["root"] = _b64e(root)
        state["chains"][str(key_epoch)] = {
            "send": {"ck": _b64e(send_chain), "n": 0},
            "receive": {"ck": _b64e(receive_chain), "n": 0},
        }
        state["epoch"] = key_epoch

    @staticmethod
    def _clear_old_epochs(state: dict[str, Any], through_epoch: int) -> None:
        if through_epoch < 0:
            return
        for key in list(state["chains"]):
            if int(key) <= through_epoch:
                del state["chains"][key]
        for key in list(state["skipped"]):
            if int(key) <= through_epoch:
                del state["skipped"][key]

    @staticmethod
    def _take_send_key(state: dict[str, Any], epoch: int) -> tuple[int, bytes]:
        if type(epoch) is not int or epoch < 0 or epoch > state["epoch"]:
            raise SparseRatchetError("SCKA sending_epoch is invalid")
        chain = state["chains"].get(str(epoch))
        if not isinstance(chain, dict) or not isinstance(chain.get("send"), dict):
            raise SparseRatchetError("sending chain for this epoch is unavailable")
        sending = chain["send"]
        if sending.get("ck") is None or type(sending.get("n")) is not int:
            raise SparseRatchetError("sending chain has been sealed")
        number = sending["n"] + 1
        next_key, message_key = _chain_step(_b64d(sending["ck"]), number)
        sending["ck"] = _b64e(next_key)
        sending["n"] = number
        return number, message_key

    @staticmethod
    def _take_receive_key(
        state: dict[str, Any], epoch: int, number: int
    ) -> bytes:
        if type(epoch) is not int or epoch < 0 or epoch > state["epoch"]:
            raise SparseRatchetError("SCKA receiving_epoch is invalid")
        if type(number) is not int or number < 1:
            raise SparseRatchetError("invalid message counter")
        chain = state["chains"].get(str(epoch))
        if not isinstance(chain, dict) or not isinstance(chain.get("receive"), dict):
            raise SparseRatchetError("receiving chain for this epoch is unavailable")
        receiving = chain["receive"]
        if receiving.get("ck") is None or type(receiving.get("n")) is not int:
            raise SparseRatchetError("receiving chain has been sealed")

        epoch_skipped = state["skipped"].setdefault(str(epoch), {})
        saved = epoch_skipped.pop(str(number), None)
        if saved is not None:
            if not epoch_skipped:
                state["skipped"].pop(str(epoch), None)
            return _b64d(saved)

        current = receiving["n"]
        if number <= current:
            raise SparseRatchetReplay("message was already consumed")
        gap = number - current - 1
        skipped_count = sum(len(items) for items in state["skipped"].values())
        if gap + skipped_count > _MAX_SKIP:
            raise SparseRatchetReplay("message exceeds the skipped-key window")

        message_key = b""
        chain_key = _b64d(receiving["ck"])
        while current < number:
            current += 1
            chain_key, derived = _chain_step(chain_key, current)
            if current == number:
                message_key = derived
            else:
                epoch_skipped[str(current)] = _b64e(derived)
        receiving["ck"] = _b64e(chain_key)
        receiving["n"] = current
        if not epoch_skipped:
            state["skipped"].pop(str(epoch), None)
        return message_key

    @staticmethod
    def _header_aad(header: dict[str, Any], associated_data: bytes) -> bytes:
        if not isinstance(associated_data, bytes):
            raise TypeError("associated_data must be bytes")
        return _canonical(header) + b"\x00" + associated_data

    def encrypt(
        self, session_id: str, plaintext: bytes, associated_data: bytes = b""
    ) -> bytes:
        self._validate_session_id(session_id)
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes")
        if len(plaintext) > _MAX_WIRE - 4096:
            raise ValueError("plaintext exceeds the SPQR message limit")

        def operation(state: dict[str, Any]) -> bytes:
            result = self.scka.send(state["scka_state"])
            if not isinstance(result, (tuple, list)) or len(result) != 4:
                raise SparseRatchetError("SCKA send() returned an invalid result")
            scka_message, sending_epoch, output_key, provider_state = result
            if scka_message is not None and not isinstance(scka_message, dict):
                raise SparseRatchetError("SCKA send message must be an object or None")
            encoded_scka = _canonical(scka_message) if scka_message is not None else b""
            if len(encoded_scka) > _MAX_SCKA_MESSAGE:
                raise SparseRatchetError("SCKA message is too large")
            state["scka_state"] = self._validate_provider_state(provider_state)
            if output_key is not None:
                self._advance_epoch(state, output_key)
            if type(sending_epoch) is not int or not 0 <= sending_epoch <= state["epoch"]:
                raise SparseRatchetError("SCKA sending_epoch is invalid")
            self._clear_old_epochs(state, sending_epoch - 2)
            number, message_key = self._take_send_key(state, sending_epoch)
            header = {
                "v": 1,
                "protocol": _PROTOCOL,
                "session_id": session_id,
                "epoch": sending_epoch,
                "n": number,
                "scka": scka_message,
            }
            nonce = secrets.token_bytes(12)
            ciphertext = AESGCM(message_key).encrypt(
                nonce, plaintext, self._header_aad(header, associated_data)
            )
            return _canonical(
                {**header, "nonce": _b64e(nonce), "ct": _b64e(ciphertext)}
            )

        return self.sessions.mutate(session_id, operation)

    def decrypt(
        self, session_id: str, wire: bytes, associated_data: bytes = b""
    ) -> SparseRatchetMessage:
        self._validate_session_id(session_id)
        obj = _parse_wire(wire)
        if obj["session_id"] != session_id:
            raise SparseRatchetError("message belongs to another session")
        header = {key: obj[key] for key in ("v", "protocol", "session_id", "epoch", "n", "scka")}
        nonce = _b64d(obj["nonce"])
        ciphertext = _b64d(obj["ct"])

        def operation(state: dict[str, Any]) -> SparseRatchetMessage:
            known_chain = state["chains"].get(str(obj["epoch"]))
            if isinstance(known_chain, dict):
                receive_state = known_chain.get("receive")
                already_skipped = state["skipped"].get(str(obj["epoch"]), {}).get(
                    str(obj["n"])
                )
                if (
                    isinstance(receive_state, dict)
                    and type(receive_state.get("n")) is int
                    and obj["n"] <= receive_state["n"]
                    and already_skipped is None
                ):
                    raise SparseRatchetReplay("message was already consumed")
            result = self.scka.receive(state["scka_state"], obj["scka"])
            if not isinstance(result, (tuple, list)) or len(result) != 3:
                raise SparseRatchetError("SCKA receive() returned an invalid result")
            receiving_epoch, output_key, provider_state = result
            state["scka_state"] = self._validate_provider_state(provider_state)
            if output_key is not None:
                self._advance_epoch(state, output_key)
                self._clear_old_epochs(state, receiving_epoch - 2)
            if receiving_epoch != obj["epoch"]:
                raise SparseRatchetError("SCKA epoch does not match the message header")
            message_key = self._take_receive_key(
                state, receiving_epoch, obj["n"]
            )
            try:
                plaintext = AESGCM(message_key).decrypt(
                    nonce, ciphertext, self._header_aad(header, associated_data)
                )
            except InvalidTag as exc:
                raise SparseRatchetError("SPQR message authentication failed") from exc
            return SparseRatchetMessage(
                session_id, receiving_epoch, obj["n"], plaintext
            )

        return self.sessions.mutate(session_id, operation)
