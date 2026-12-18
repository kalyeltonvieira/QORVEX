"""QORVEX-AUTH-1: mutually authenticated post-quantum session bootstrap.

This is a QORVEX-specific experimental handshake, not PQXDH, TLS, or Signal
PQXDH. It requires both peers to have independently pinned each other's
ML-DSA identity before use.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .forward import (
    EncryptedSessionStore,
    ForwardSecureError,
    OneTimePreKeyStore,
    PreKeyUnavailable,
)
from .kem import decapsulate, encapsulate, generate_keypair
from .key_manager import KeyManager
from .signature import sign, verify
from .spqr import QorvexSparseRatchet
from .trust import TrustStore

_PROTOCOL = "QORVEX-AUTH-1"
_SUITE = "ML-KEM-768+ML-DSA-65+HKDF-SHA384+HMAC-SHA384"
_INIT_SIG = b"QORVEX/AUTH-1/init"
_RESPONSE_SIG = b"QORVEX/AUTH-1/response"
_FINISH_SIG = b"QORVEX/AUTH-1/finish"
_PREKEY_SIG = b"QORVEX/FS-1/prekey"
_HANDSHAKE_TTL = 300
_CLOCK_SKEW = 300
_MAX_CONTEXT = 1024
_MAX_WIRE = 2 * 1024 * 1024
_PENDING_PREFIX = "qorvex-auth-"
_PREKEY_FIELDS = {
    "v", "protocol", "recipient_kid", "prekey_id", "kem",
    "public_key", "issued_at", "expires_at", "signature",
}
_INIT_FIELDS = {
    "v", "protocol", "suite", "step", "session_id",
    "initiator_id", "responder_id", "initiator_role", "responder_role",
    "context", "prekey_id", "bundle_hash", "kem_ct", "nonce_i",
    "issued_at", "expires_at", "signature",
}
_RESPONSE_FIELDS = {
    "v", "protocol", "suite", "step", "session_id",
    "initiator_id", "responder_id", "initiator_role", "responder_role",
    "context_hash", "prekey_id", "init_hash", "nonce_r",
    "responder_ephemeral_kem_public", "issued_at", "expires_at",
    "signature",
}
_FINISH_FIELDS = {
    "v", "protocol", "suite", "step", "session_id",
    "initiator_id", "responder_id", "initiator_role", "responder_role",
    "init_hash", "response_hash", "kem_ct2", "key_confirmation",
    "issued_at", "expires_at", "signature",
}
_CONFIRM_FIELDS = {
    "v", "protocol", "suite", "step", "session_id",
    "initiator_id", "responder_id", "initiator_role", "responder_role",
    "transcript_hash", "key_confirmation",
}


class AuthenticatedBootstrapError(ForwardSecureError):
    """An authenticated bootstrap message was invalid or out of sequence."""


class AuthenticatedBootstrap:
    """Establish an SPQR session after mutual identity and key confirmation.

    Both peers must have pinned each other's complete public identity in their
    TrustStore after out-of-band fingerprint verification. The same
    EncryptedSessionStore instance must back this bootstrap and its SPQR
    ratchet so pending private material is encrypted and session installation
    uses the same state database.

    Message flow:
      1. Initiator -> Responder: signed ML-KEM encapsulation to one-time prekey.
      2. Responder -> Initiator: signed ephemeral ML-KEM public key.
      3. Initiator -> Responder: signed second KEM encapsulation + MAC.
      4. Responder -> Initiator: transcript-bound MAC key confirmation.

    A session is installed at the responder only after step 3 is authenticated
    and confirmed. The initiator installs its session only after step 4.
    """

    def __init__(
        self,
        key_manager: KeyManager,
        trust_store: TrustStore,
        prekey_store: OneTimePreKeyStore,
        sessions: EncryptedSessionStore,
        ratchet: QorvexSparseRatchet,
    ) -> None:
        if ratchet.sessions is not sessions:
            raise ValueError(
                "bootstrap and SPQR ratchet must share the same EncryptedSessionStore"
            )
        if prekey_store.key_manager is not key_manager:
            raise ValueError("prekey store must belong to the supplied KeyManager")
        self.keys = key_manager
        self.trust = trust_store
        self.prekeys = prekey_store
        self.sessions = sessions
        self.ratchet = ratchet

    @staticmethod
    def _b64e(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

    @staticmethod
    def _b64d(value: Any) -> bytes:
        if not isinstance(value, str):
            raise AuthenticatedBootstrapError("invalid base64url field")
        try:
            raw = value.encode("ascii")
            decoded = base64.b64decode(
                raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True
            )
            if AuthenticatedBootstrap._b64e(decoded) != value:
                raise ValueError("non-canonical base64url")
            return decoded
        except Exception as exc:
            raise AuthenticatedBootstrapError("invalid base64url field") from exc

    @staticmethod
    def _canonical(value: dict[str, Any]) -> bytes:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")

    @staticmethod
    def _reject_duplicate_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise AuthenticatedBootstrapError("duplicate JSON field")
            result[key] = value
        return result

    @classmethod
    def _parse(cls, wire: bytes, fields: set[str], step: str) -> dict[str, Any]:
        if not isinstance(wire, bytes):
            raise TypeError("handshake wire must be bytes")
        if not wire or len(wire) > _MAX_WIRE:
            raise AuthenticatedBootstrapError("handshake wire size is outside the allowed range")
        try:
            message = json.loads(
                wire.decode("utf-8"), object_pairs_hook=cls._reject_duplicate_pairs
            )
        except AuthenticatedBootstrapError:
            raise
        except Exception as exc:
            raise AuthenticatedBootstrapError("invalid handshake JSON") from exc
        if not isinstance(message, dict) or set(message) != fields:
            raise AuthenticatedBootstrapError("unknown or missing handshake fields")
        if cls._canonical(message) != wire:
            raise AuthenticatedBootstrapError("handshake is not canonical JSON")
        if (
            type(message["v"]) is not int
            or message["v"] != 1
            or message["protocol"] != _PROTOCOL
            or message["suite"] != _SUITE
            or message["step"] != step
        ):
            raise AuthenticatedBootstrapError("unsupported protocol version or suite")
        return message

    @staticmethod
    def _now(value: int | None) -> int:
        current = int(time.time()) if value is None else value
        if type(current) is not int:
            raise TypeError("now must be an integer Unix timestamp")
        return current

    @staticmethod
    def _validate_times(issued: Any, expires: Any, now: int) -> None:
        if type(issued) is not int or type(expires) is not int:
            raise AuthenticatedBootstrapError("invalid handshake timestamps")
        if expires <= issued or expires - issued > _HANDSHAKE_TTL:
            raise AuthenticatedBootstrapError("invalid handshake validity window")
        if issued > now + _CLOCK_SKEW:
            raise AuthenticatedBootstrapError("handshake was issued in the future")
        if expires <= now:
            raise AuthenticatedBootstrapError("handshake has expired")

    @staticmethod
    def _validate_prekey_times(issued: Any, expires: Any, now: int) -> None:
        if type(issued) is not int or type(expires) is not int:
            raise AuthenticatedBootstrapError("invalid prekey timestamps")
        if expires <= issued or expires - issued > 7 * 24 * 60 * 60:
            raise AuthenticatedBootstrapError("prekey lifetime exceeds policy")
        if issued > now + _CLOCK_SKEW:
            raise AuthenticatedBootstrapError("prekey was issued in the future")
        if expires <= now:
            raise AuthenticatedBootstrapError("prekey has expired")

    @staticmethod
    def _valid_identity_id(value: Any) -> bool:
        return isinstance(value, str) and re.fullmatch(
            r"[A-Za-z0-9_-]{8,64}", value
        ) is not None

    @staticmethod
    def _pending_id(session_id: str) -> str:
        return _PENDING_PREFIX + session_id

    @classmethod
    def _message_unsigned(cls, message: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in message.items() if key != "signature"}

    @classmethod
    def _verify_signed(
        cls,
        message: dict[str, Any],
        public_key,
        context: bytes,
    ) -> None:
        signature = cls._b64d(message["signature"])
        if len(signature) != 3309 or not verify(
            public_key,
            cls._canonical(cls._message_unsigned(message)),
            signature,
            context=context,
        ):
            raise AuthenticatedBootstrapError("handshake identity signature is invalid")

    @classmethod
    def _sign_message(cls, unsigned: dict[str, Any], private_key, context: bytes) -> bytes:
        signature = sign(private_key, cls._canonical(unsigned), context=context)
        return cls._canonical({**unsigned, "signature": cls._b64e(signature)})

    @classmethod
    def _message_hash(cls, message: dict[str, Any]) -> bytes:
        return hashlib.sha384(cls._canonical(message)).digest()

    @classmethod
    def _transcript_hash(cls, init: dict[str, Any], response: dict[str, Any]) -> bytes:
        return hashlib.sha384(
            cls._canonical(init) + b"\x00QORVEX-AUTH-1\x00" + cls._canonical(response)
        ).digest()

    @classmethod
    def _derive_keys(
        cls,
        secret_one: bytes,
        secret_two: bytes,
        init: dict[str, Any],
        response: dict[str, Any],
    ) -> tuple[bytes, bytes, bytes, bytes]:
        if len(secret_one) != 32 or len(secret_two) != 32:
            raise AuthenticatedBootstrapError("KEM shared secret has an invalid length")
        transcript = cls._transcript_hash(init, response)
        context_hash = hashlib.sha384(cls._b64d(init["context"])).digest()
        info = (
            b"QORVEX/AUTH-1/key-schedule\x00"
            + b"initiator\x00"
            + init["initiator_id"].encode("ascii")
            + b"\x00responder\x00"
            + init["responder_id"].encode("ascii")
            + b"\x00"
            + init["session_id"].encode("ascii")
            + b"\x00"
            + context_hash
            + b"\x00"
            + init["prekey_id"].encode("ascii")
        )
        material = HKDF(
            algorithm=hashes.SHA384(),
            length=96,
            salt=transcript,
            info=info,
        ).derive(secret_one + secret_two)
        return material[:32], material[32:64], material[64:96], transcript

    @classmethod
    def _confirmation_mac(cls, key: bytes, label: bytes, transcript: bytes) -> bytes:
        return hmac.new(
            key, b"QORVEX/AUTH-1/key-confirmation\x00" + label + b"\x00" + transcript,
            hashlib.sha384,
        ).digest()

    def _validate_prekey_bundle(
        self, bundle: dict[str, Any], now: int
    ) -> tuple[str, str, bytes]:
        if not isinstance(bundle, dict) or set(bundle) != _PREKEY_FIELDS:
            raise AuthenticatedBootstrapError("invalid prekey bundle fields")
        if (
            type(bundle["v"]) is not int
            or bundle["v"] != 1
            or bundle["protocol"] != "QORVEX-FS-1-PREKEY"
            or bundle["kem"] != "ML-KEM-768"
        ):
            raise AuthenticatedBootstrapError("unsupported prekey bundle")
        recipient_id = bundle["recipient_kid"]
        prekey_id = bundle["prekey_id"]
        if not self._valid_identity_id(recipient_id) or len(self._b64d(prekey_id)) != 16:
            raise AuthenticatedBootstrapError("invalid prekey identity")
        self._validate_prekey_times(bundle["issued_at"], bundle["expires_at"], now)
        public_bytes = self._b64d(bundle["public_key"])
        if len(public_bytes) != 1184:
            raise AuthenticatedBootstrapError("invalid ML-KEM-768 prekey public key")
        try:
            _, trusted_signing_key = self.trust.get_peer(recipient_id)
        except PermissionError as exc:
            raise AuthenticatedBootstrapError("recipient identity is not trusted") from exc
        unsigned = {key: bundle[key] for key in _PREKEY_FIELDS if key != "signature"}
        signature = self._b64d(bundle["signature"])
        if len(signature) != 3309 or not verify(
            trusted_signing_key, self._canonical(unsigned), signature,
            context=_PREKEY_SIG,
        ):
            raise AuthenticatedBootstrapError("prekey bundle signature is invalid")
        MLKEM768PublicKey.from_public_bytes(public_bytes)
        return recipient_id, prekey_id, public_bytes

    def _verify_peer_signature(self, peer_id: str, message: dict[str, Any], context: bytes):
        if not self._valid_identity_id(peer_id):
            raise AuthenticatedBootstrapError("invalid peer identity")
        try:
            _, signing_key = self.trust.get_peer(peer_id)
        except PermissionError as exc:
            raise AuthenticatedBootstrapError("peer is not trusted or has been revoked") from exc
        self._verify_signed(message, signing_key, context)

    def initiate(
        self,
        recipient_prekey_bundle: dict[str, Any],
        context: bytes,
        ttl_seconds: int = _HANDSHAKE_TTL,
        now: int | None = None,
    ) -> tuple[str, bytes]:
        """Start the four-message handshake and persist encrypted initiator state."""
        if not isinstance(context, bytes):
            raise TypeError("context must be bytes")
        if len(context) > _MAX_CONTEXT:
            raise ValueError("context must not exceed 1024 bytes")
        if type(ttl_seconds) is not int or not 30 <= ttl_seconds <= _HANDSHAKE_TTL:
            raise ValueError("handshake TTL must be between 30 and 300 seconds")
        current = self._now(now)
        recipient_id, prekey_id, public_bytes = self._validate_prekey_bundle(
            recipient_prekey_bundle, current
        )
        sender = self.keys.active_identity()
        initiator_id = sender["key_id"]
        if initiator_id == recipient_id:
            raise AuthenticatedBootstrapError("self-bootstrap is not allowed")
        signing_key = self.keys.load_signing_private(initiator_id)
        shared_one, kem_ct = encapsulate(MLKEM768PublicKey.from_public_bytes(public_bytes))
        session_id = self._b64e(secrets.token_bytes(32))
        unsigned = {
            "v": 1,
            "protocol": _PROTOCOL,
            "suite": _SUITE,
            "step": "init",
            "session_id": session_id,
            "initiator_id": initiator_id,
            "responder_id": recipient_id,
            "initiator_role": "initiator",
            "responder_role": "responder",
            "context": self._b64e(context),
            "prekey_id": prekey_id,
            "bundle_hash": self._b64e(hashlib.sha384(self._canonical(recipient_prekey_bundle)).digest()),
            "kem_ct": self._b64e(kem_ct),
            "nonce_i": self._b64e(secrets.token_bytes(32)),
            "issued_at": current,
            "expires_at": current + ttl_seconds,
        }
        wire = self._sign_message(unsigned, signing_key, _INIT_SIG)
        pending = {
            "protocol": _PROTOCOL,
            "role": "initiator",
            "status": "awaiting_response",
            "session_id": session_id,
            "initiator_id": initiator_id,
            "responder_id": recipient_id,
            "context": self._b64e(context),
            "prekey_id": prekey_id,
            "secret_one": self._b64e(shared_one),
            "init_wire": self._b64e(wire),
            "created_at": current,
            "expires_at": current + ttl_seconds,
        }
        try:
            self.sessions.create(self._pending_id(session_id), pending)
        except ForwardSecureError as exc:
            raise AuthenticatedBootstrapError("bootstrap session identifier collision") from exc
        return session_id, wire

    def respond(
        self,
        init_wire: bytes,
        expected_context: bytes,
        now: int | None = None,
    ) -> bytes:
        """Verify initiator identity, consume one-time prekey and sign response."""
        if not isinstance(expected_context, bytes):
            raise TypeError("expected_context must be bytes")
        if len(expected_context) > _MAX_CONTEXT:
            raise ValueError("expected_context must not exceed 1024 bytes")
        current = self._now(now)
        init = self._parse(init_wire, _INIT_FIELDS, "init")
        self._validate_times(init["issued_at"], init["expires_at"], current)
        if (
            init["initiator_role"] != "initiator"
            or init["responder_role"] != "responder"
            or not self._valid_identity_id(init["initiator_id"])
            or not self._valid_identity_id(init["responder_id"])
            or init["initiator_id"] == init["responder_id"]
            or len(self._b64d(init["session_id"])) != 32
            or len(self._b64d(init["nonce_i"])) != 32
            or len(self._b64d(init["kem_ct"])) != 1088
        ):
            raise AuthenticatedBootstrapError("invalid initiator handshake parameters")
        if self._b64d(init["context"]) != expected_context:
            raise AuthenticatedBootstrapError("application context mismatch")
        local = self.keys.active_identity()
        if init["responder_id"] != local["key_id"]:
            raise AuthenticatedBootstrapError("handshake targets another responder identity")
        self._verify_peer_signature(init["initiator_id"], init, _INIT_SIG)

        session_id = init["session_id"]
        pending_id = self._pending_id(session_id)
        init_hash = self._message_hash(init)
        try:
            existing = self.sessions.get(pending_id)
        except KeyError:
            existing = None
        if existing is not None:
            if (
                existing.get("protocol") == _PROTOCOL
                and existing.get("role") == "responder"
                and existing.get("init_hash") == self._b64e(init_hash)
            ):
                return self._b64d(existing["response_wire"])
            raise AuthenticatedBootstrapError("bootstrap session identifier was already used")

        try:
            self.sessions.get(session_id)
        except KeyError:
            pass
        else:
            raise AuthenticatedBootstrapError("SPQR session identifier is already in use")

        prekey_id = init["prekey_id"]
        if not isinstance(prekey_id, str) or len(self._b64d(prekey_id)) != 16:
            raise AuthenticatedBootstrapError("invalid one-time prekey identifier")
        try:
            local_bundle = self.prekeys.get_bundle(prekey_id, now=current)
        except PreKeyUnavailable as exc:
            raise AuthenticatedBootstrapError("one-time prekey is unavailable") from exc
        if (
            local_bundle["recipient_kid"] != local["key_id"]
            or not hmac.compare_digest(
                self._b64d(init["bundle_hash"]),
                hashlib.sha384(self._canonical(local_bundle)).digest(),
            )
        ):
            raise AuthenticatedBootstrapError("one-time prekey bundle binding mismatch")
        self._validate_prekey_times(local_bundle["issued_at"], local_bundle["expires_at"], current)
        local_signing_public = self.keys.load_signing_public(local["key_id"])
        unsigned_bundle = {
            key: local_bundle[key] for key in _PREKEY_FIELDS if key != "signature"
        }
        if not verify(
            local_signing_public,
            self._canonical(unsigned_bundle),
            self._b64d(local_bundle["signature"]),
            context=_PREKEY_SIG,
        ):
            raise AuthenticatedBootstrapError("local prekey signature is invalid")

        private_key, private_path = self.prekeys.consume(
            prekey_id, local["key_id"], now=current
        )
        try:
            secret_one = decapsulate(private_key, self._b64d(init["kem_ct"]))
            ephemeral_private, ephemeral_public = generate_keypair()
            ephemeral_der = ephemeral_private.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            expires_at = min(init["expires_at"], current + _HANDSHAKE_TTL)
            unsigned = {
                "v": 1,
                "protocol": _PROTOCOL,
                "suite": _SUITE,
                "step": "response",
                "session_id": session_id,
                "initiator_id": init["initiator_id"],
                "responder_id": local["key_id"],
                "initiator_role": "initiator",
                "responder_role": "responder",
                "context_hash": self._b64e(hashlib.sha384(expected_context).digest()),
                "prekey_id": prekey_id,
                "init_hash": self._b64e(init_hash),
                "nonce_r": self._b64e(secrets.token_bytes(32)),
                "responder_ephemeral_kem_public": self._b64e(
                    ephemeral_public.public_bytes_raw()
                ),
                "issued_at": current,
                "expires_at": expires_at,
            }
            response_wire = self._sign_message(
                unsigned, self.keys.load_signing_private(local["key_id"]), _RESPONSE_SIG
            )
            pending = {
                "protocol": _PROTOCOL,
                "role": "responder",
                "status": "awaiting_finish",
                "session_id": session_id,
                "initiator_id": init["initiator_id"],
                "responder_id": local["key_id"],
                "context": self._b64e(expected_context),
                "prekey_id": prekey_id,
                "secret_one": self._b64e(secret_one),
                "ephemeral_private_der": self._b64e(ephemeral_der),
                "init_wire": self._b64e(init_wire),
                "response_wire": self._b64e(response_wire),
                "init_hash": self._b64e(init_hash),
                "created_at": current,
                "expires_at": expires_at,
            }
            self.sessions.create(pending_id, pending)
            return response_wire
        finally:
            # One-time key material is never made available for a second handshake.
            private_path.unlink(missing_ok=True)

    def finish(self, response_wire: bytes, now: int | None = None) -> bytes:
        """Authenticate responder, contribute a second KEM secret and prove key possession."""
        current = self._now(now)
        response = self._parse(response_wire, _RESPONSE_FIELDS, "response")
        session_id = response["session_id"]
        pending_id = self._pending_id(session_id)
        try:
            pending = self.sessions.get(pending_id)
        except KeyError as exc:
            raise AuthenticatedBootstrapError("unknown or expired initiator handshake") from exc
        if pending.get("protocol") != _PROTOCOL or pending.get("role") != "initiator":
            raise AuthenticatedBootstrapError("handshake state has the wrong role")
        if pending.get("status") == "awaiting_confirmation":
            if pending.get("response_hash") == self._b64e(self._message_hash(response)):
                return self._b64d(pending["finish_wire"])
            raise AuthenticatedBootstrapError("a different response was received for this session")
        if pending.get("status") != "awaiting_response":
            raise AuthenticatedBootstrapError("handshake is not awaiting a response")

        init_wire = self._b64d(pending["init_wire"])
        init = self._parse(init_wire, _INIT_FIELDS, "init")
        self._validate_times(response["issued_at"], response["expires_at"], current)
        self._verify_peer_signature(response["responder_id"], response, _RESPONSE_SIG)
        if (
            response["initiator_id"] != pending["initiator_id"]
            or response["responder_id"] != pending["responder_id"]
            or response["initiator_role"] != "initiator"
            or response["responder_role"] != "responder"
            or response["prekey_id"] != pending["prekey_id"]
            or response["session_id"] != session_id
            or not hmac.compare_digest(
                self._b64d(response["init_hash"]), self._message_hash(init)
            )
            or not hmac.compare_digest(
                self._b64d(response["context_hash"]),
                hashlib.sha384(self._b64d(pending["context"])).digest(),
            )
        ):
            raise AuthenticatedBootstrapError("responder response transcript binding mismatch")
        ephemeral_public_raw = self._b64d(response["responder_ephemeral_kem_public"])
        if len(ephemeral_public_raw) != 1184:
            raise AuthenticatedBootstrapError("invalid responder ephemeral ML-KEM key")
        shared_two, kem_ct2 = encapsulate(
            MLKEM768PublicKey.from_public_bytes(ephemeral_public_raw)
        )
        secret_one = self._b64d(pending["secret_one"])
        master, finish_i_key, finish_r_key, transcript12 = self._derive_keys(
            secret_one, shared_two, init, response
        )
        issued_at = current
        expires_at = min(response["expires_at"], current + _HANDSHAKE_TTL)
        unsigned = {
            "v": 1,
            "protocol": _PROTOCOL,
            "suite": _SUITE,
            "step": "finish",
            "session_id": session_id,
            "initiator_id": pending["initiator_id"],
            "responder_id": pending["responder_id"],
            "initiator_role": "initiator",
            "responder_role": "responder",
            "init_hash": self._b64e(self._message_hash(init)),
            "response_hash": self._b64e(self._message_hash(response)),
            "kem_ct2": self._b64e(kem_ct2),
            "issued_at": issued_at,
            "expires_at": expires_at,
        }
        mac_data = hashlib.sha384(self._canonical(unsigned)).digest()
        key_confirmation = hmac.new(
            finish_i_key,
            b"QORVEX/AUTH-1/initiator-finished\x00" + transcript12 + mac_data,
            hashlib.sha384,
        ).digest()
        unsigned["key_confirmation"] = self._b64e(key_confirmation)
        finish_wire = self._sign_message(
            unsigned, self.keys.load_signing_private(pending["initiator_id"]), _FINISH_SIG
        )
        response_hash = self._b64e(self._message_hash(response))
        finish = self._parse(finish_wire, _FINISH_FIELDS, "finish")
        transcript123 = hashlib.sha384(
            self._canonical(init) + b"\x00QORVEX-AUTH-1\x00"
            + self._canonical(response) + b"\x00QORVEX-AUTH-1\x00"
            + self._canonical(finish)
        ).digest()

        def save_pending(state: dict[str, Any]) -> None:
            if state.get("role") != "initiator" or state.get("status") != "awaiting_response":
                raise AuthenticatedBootstrapError("initiator handshake state changed")
            state["status"] = "awaiting_confirmation"
            state["response_wire"] = self._b64e(response_wire)
            state["response_hash"] = response_hash
            state["master_key"] = self._b64e(master)
            state["finish_r_key"] = self._b64e(finish_r_key)
            state["transcript12"] = self._b64e(transcript12)
            state["transcript123"] = self._b64e(transcript123)
            state["finish_wire"] = self._b64e(finish_wire)

        self.sessions.mutate(pending_id, save_pending)
        return finish_wire

    def complete(self, finish_wire: bytes, now: int | None = None) -> bytes:
        """Verify initiator's final MAC/signature, install responder SPQR state, confirm."""
        current = self._now(now)
        finish = self._parse(finish_wire, _FINISH_FIELDS, "finish")
        session_id = finish["session_id"]
        pending_id = self._pending_id(session_id)
        try:
            pending = self.sessions.get(pending_id)
        except KeyError as exc:
            raise AuthenticatedBootstrapError("unknown or expired responder handshake") from exc
        if pending.get("protocol") != _PROTOCOL or pending.get("role") != "responder":
            raise AuthenticatedBootstrapError("handshake state has the wrong role")

        finish_hash = self._b64e(self._message_hash(finish))
        if pending.get("status") == "responder_done":
            if pending.get("finish_hash") != finish_hash:
                raise AuthenticatedBootstrapError("conflicting finish message for completed session")
            if pending.get("master_key") is not None:
                self._ensure_ratchet_session(
                    session_id, self._b64d(pending["master_key"]), "B2A"
                )
                self.sessions.mutate(
                    pending_id, lambda state: state.update({"master_key": None})
                )
            return self._b64d(pending["confirm_wire"])
        if pending.get("status") != "awaiting_finish":
            raise AuthenticatedBootstrapError("responder handshake is not awaiting finish")
        if self.keys.active_identity()["key_id"] != pending["responder_id"]:
            raise AuthenticatedBootstrapError("responder identity rotated during handshake")
        if pending.get("expires_at", 0) <= current:
            raise AuthenticatedBootstrapError("responder handshake state has expired")

        self._validate_times(finish["issued_at"], finish["expires_at"], current)
        init = self._parse(self._b64d(pending["init_wire"]), _INIT_FIELDS, "init")
        response = self._parse(
            self._b64d(pending["response_wire"]), _RESPONSE_FIELDS, "response"
        )
        self._verify_peer_signature(finish["initiator_id"], finish, _FINISH_SIG)
        if (
            finish["initiator_id"] != pending["initiator_id"]
            or finish["responder_id"] != pending["responder_id"]
            or finish["initiator_role"] != "initiator"
            or finish["responder_role"] != "responder"
            or finish["session_id"] != session_id
            or not hmac.compare_digest(
                self._b64d(finish["init_hash"]), self._message_hash(init)
            )
            or not hmac.compare_digest(
                self._b64d(finish["response_hash"]), self._message_hash(response)
            )
        ):
            raise AuthenticatedBootstrapError("initiator finish transcript binding mismatch")
        kem_ct2 = self._b64d(finish["kem_ct2"])
        if len(kem_ct2) != 1088:
            raise AuthenticatedBootstrapError("invalid second ML-KEM ciphertext")
        try:
            private_der = self._b64d(pending["ephemeral_private_der"])
            ephemeral_private = serialization.load_der_private_key(
                private_der, password=None
            )
        except Exception as exc:
            raise AuthenticatedBootstrapError("stored ephemeral private key is invalid") from exc
        if not isinstance(ephemeral_private, MLKEM768PrivateKey):
            raise AuthenticatedBootstrapError("stored ephemeral key is not ML-KEM-768")
        secret_two = decapsulate(ephemeral_private, kem_ct2)
        master, finish_i_key, finish_r_key, transcript12 = self._derive_keys(
            self._b64d(pending["secret_one"]), secret_two, init, response
        )
        unsigned_finish = self._message_unsigned(finish)
        unsigned_without_mac = {
            key: value for key, value in unsigned_finish.items()
            if key != "key_confirmation"
        }
        mac_data = hashlib.sha384(self._canonical(unsigned_without_mac)).digest()
        expected_i = hmac.new(
            finish_i_key,
            b"QORVEX/AUTH-1/initiator-finished\x00" + transcript12 + mac_data,
            hashlib.sha384,
        ).digest()
        if not hmac.compare_digest(self._b64d(finish["key_confirmation"]), expected_i):
            raise AuthenticatedBootstrapError("initiator key confirmation failed")

        transcript123 = hashlib.sha384(
            self._canonical(init) + b"\x00QORVEX-AUTH-1\x00"
            + self._canonical(response) + b"\x00QORVEX-AUTH-1\x00"
            + self._canonical(finish)
        ).digest()
        confirmation = self._confirmation_mac(
            finish_r_key, b"responder-finished", transcript123
        )
        confirm_wire = self._canonical({
            "v": 1,
            "protocol": _PROTOCOL,
            "suite": _SUITE,
            "step": "confirm",
            "session_id": session_id,
            "initiator_id": pending["initiator_id"],
            "responder_id": pending["responder_id"],
            "initiator_role": "initiator",
            "responder_role": "responder",
            "transcript_hash": self._b64e(transcript123),
            "key_confirmation": self._b64e(confirmation),
        })

        def mark_done(state: dict[str, Any]) -> None:
            if state.get("role") != "responder" or state.get("status") != "awaiting_finish":
                raise AuthenticatedBootstrapError("responder handshake state changed")
            state["status"] = "responder_done"
            state["finish_hash"] = finish_hash
            state["master_key"] = self._b64e(master)
            state["confirm_wire"] = self._b64e(confirm_wire)
            state["transcript123"] = self._b64e(transcript123)

        self.sessions.mutate(pending_id, mark_done)
        self._ensure_ratchet_session(session_id, master, "B2A")
        self.sessions.mutate(
            pending_id,
            lambda state: state.update({
                "master_key": None,
                "ephemeral_private_der": None,
                "secret_one": None,
            }),
        )
        return confirm_wire

    def confirm(self, confirm_wire: bytes, now: int | None = None) -> str:
        """Verify responder key confirmation and install the initiator SPQR state."""
        current = self._now(now)
        message = self._parse(confirm_wire, _CONFIRM_FIELDS, "confirm")
        session_id = message["session_id"]
        pending_id = self._pending_id(session_id)
        try:
            pending = self.sessions.get(pending_id)
        except KeyError as exc:
            raise AuthenticatedBootstrapError(
                "unknown or already completed initiator handshake"
            ) from exc
        if (
            pending.get("protocol") != _PROTOCOL
            or pending.get("role") != "initiator"
            or pending.get("status") != "awaiting_confirmation"
        ):
            raise AuthenticatedBootstrapError(
                "initiator handshake is not awaiting confirmation"
            )
        if pending.get("expires_at", 0) <= current:
            raise AuthenticatedBootstrapError("handshake confirmation has expired")
        if self.keys.active_identity()["key_id"] != pending["initiator_id"]:
            raise AuthenticatedBootstrapError("initiator identity rotated during handshake")
        if (
            message["initiator_id"] != pending["initiator_id"]
            or message["responder_id"] != pending["responder_id"]
            or message["initiator_role"] != "initiator"
            or message["responder_role"] != "responder"
            or message["session_id"] != session_id
        ):
            raise AuthenticatedBootstrapError(
                "responder confirmation identity or role mismatch"
            )
        init = self._parse(
            self._b64d(pending["init_wire"]), _INIT_FIELDS, "init"
        )
        response = self._parse(
            self._b64d(pending["response_wire"]), _RESPONSE_FIELDS, "response"
        )
        self._verify_peer_signature(response["responder_id"], response, _RESPONSE_SIG)
        finish = self._parse(
            self._b64d(pending["finish_wire"]), _FINISH_FIELDS, "finish"
        )
        transcript123 = hashlib.sha384(
            self._canonical(init) + b"\x00QORVEX-AUTH-1\x00"
            + self._canonical(response) + b"\x00QORVEX-AUTH-1\x00"
            + self._canonical(finish)
        ).digest()
        if not hmac.compare_digest(
            self._b64d(message["transcript_hash"]), transcript123
        ):
            raise AuthenticatedBootstrapError(
                "responder confirmation transcript mismatch"
            )
        stored_transcript = self._b64d(pending["transcript123"])
        if not hmac.compare_digest(stored_transcript, transcript123):
            raise AuthenticatedBootstrapError(
                "local handshake transcript state is inconsistent"
            )
        finish_r_key = self._b64d(pending["finish_r_key"])
        if len(finish_r_key) != 32:
            raise AuthenticatedBootstrapError("stored confirmation key is invalid")
        expected = self._confirmation_mac(
            finish_r_key, b"responder-finished", transcript123
        )
        if not hmac.compare_digest(
            self._b64d(message["key_confirmation"]), expected
        ):
            raise AuthenticatedBootstrapError("responder key confirmation failed")
        master = self._b64d(pending["master_key"])
        if len(master) != 32:
            raise AuthenticatedBootstrapError("stored session secret is invalid")
        self._ensure_ratchet_session(session_id, master, "A2B")
        self.sessions.delete(pending_id)
        return session_id

    def _ensure_ratchet_session(self, session_id: str, master: bytes, role: str) -> None:
        try:
            existing = self.sessions.get(session_id)
        except KeyError:
            self.ratchet.create(session_id, master, role)
            return
        expected_root, _, _ = self.ratchet._init_material(master)
        try:
            actual_root = self._b64d(existing["root"])
        except Exception as exc:
            raise AuthenticatedBootstrapError(
                "existing SPQR session state is malformed"
            ) from exc
        if (
            existing.get("protocol") != "QORVEX-SPQR-1"
            or existing.get("role") != role
            or not hmac.compare_digest(actual_root, expected_root)
        ):
            raise AuthenticatedBootstrapError("session identifier conflicts with existing SPQR state")


__all__ = ["AuthenticatedBootstrap", "AuthenticatedBootstrapError"]
