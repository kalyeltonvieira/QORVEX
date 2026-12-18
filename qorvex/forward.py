"""QORVEX-FS-1: one-time ML-KEM prekeys and forward-secure message chains.

This phase provides post-quantum initial forward secrecy and per-message
symmetric-chain forward security. It does NOT provide post-compromise recovery:
a stolen current chain key can reveal future messages on that direction.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .kem import decapsulate, encapsulate
from .key_manager import KeyManager
from .key_store import load_private_key, save_private_key
from .signature import sign, verify
from .trust import TrustStore

_PREKEY_PROTOCOL = "QORVEX-FS-1-PREKEY"
_PROTOCOL = "QORVEX-FS-1"
_PREKEY_SIG_CONTEXT = b"QORVEX/FS-1/prekey"
_MESSAGE_SIG_CONTEXT = b"QORVEX/FS-1/message"
_MAX_TTL = 7 * 24 * 60 * 60
_CLOCK_SKEW = 300
_MAX_WIRE = 16 * 1024 * 1024
_MAX_SKIP = 128
_PREKEY_FIELDS = {
    "v", "protocol", "recipient_kid", "prekey_id", "kem",
    "public_key", "issued_at", "expires_at", "signature",
}
_MESSAGE_FIELDS = {
    "v", "protocol", "kind", "session_id", "sender_kid", "recipient_kid",
    "prekey_id", "kem_ct", "n", "context", "issued_at", "expires_at",
    "nonce", "ct", "signature",
}


class ForwardSecureError(ValueError):
    """A QORVEX-FS-1 message or prekey was rejected."""


class PreKeyUnavailable(ForwardSecureError):
    """The requested one-time prekey is expired, consumed, or unknown."""


class SessionReplay(ForwardSecureError):
    """A message counter has already been consumed or is outside the skip window."""


@dataclass(frozen=True)
class ForwardSecureMessage:
    session_id: str
    sender_key_id: str
    recipient_key_id: str
    message_number: int
    plaintext: bytes


def _b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    if not isinstance(value, str):
        raise ForwardSecureError("invalid base64url field")
    try:
        raw = value.encode("ascii")
        decoded = base64.b64decode(
            raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True
        )
        if _b64e(decoded) != value:
            raise ValueError("non-canonical base64url")
        return decoded
    except Exception as exc:
        raise ForwardSecureError("invalid base64url field") from exc


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")


def _reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ForwardSecureError("duplicate JSON field")
        result[key] = value
    return result


def _parse_json(wire: bytes, fields: set[str]) -> dict[str, Any]:
    if not isinstance(wire, bytes):
        raise TypeError("wire data must be bytes")
    if not wire or len(wire) > _MAX_WIRE:
        raise ForwardSecureError("wire data size is outside the allowed range")
    try:
        obj = json.loads(wire.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs)
    except ForwardSecureError:
        raise
    except Exception as exc:
        raise ForwardSecureError("invalid canonical JSON") from exc
    if not isinstance(obj, dict) or set(obj) != fields:
        raise ForwardSecureError("unknown or missing protocol fields")
    if _canonical(obj) != wire:
        raise ForwardSecureError("message is not canonical JSON")
    return obj


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{8,64}", value) is not None


def _validate_times(issued_at: Any, expires_at: Any, now: int) -> None:
    if type(issued_at) is not int or type(expires_at) is not int:
        raise ForwardSecureError("invalid message timestamps")
    if expires_at <= issued_at or expires_at - issued_at > _MAX_TTL:
        raise ForwardSecureError("invalid message validity window")
    if issued_at > now + _CLOCK_SKEW:
        raise ForwardSecureError("message creation time is in the future")
    if expires_at <= now:
        raise ForwardSecureError("message has expired")


def _chain_step(chain_key: bytes) -> tuple[bytes, bytes]:
    """Return (next_chain_key, one-use message_key) using domain-separated HMACs."""
    next_key = hmac.new(
        chain_key, b"QORVEX/FS-1/chain-step", hashlib.sha384
    ).digest()[:32]
    message_key = hmac.new(
        chain_key, b"QORVEX/FS-1/message-key", hashlib.sha384
    ).digest()[:32]
    return next_key, message_key


def _derive_chains(
    shared_secret: bytes,
    session_id: bytes,
    prekey_id: str,
    initiator_id: str,
    responder_id: str,
    context: bytes,
) -> tuple[bytes, bytes]:
    info = (
        b"QORVEX/FS-1/initial-chains\x00"
        + prekey_id.encode("ascii")
        + b"\x00"
        + initiator_id.encode("ascii")
        + b"\x00"
        + responder_id.encode("ascii")
        + hashlib.sha384(context).digest()
    )
    material = HKDF(
        algorithm=hashes.SHA384(), length=64, salt=session_id, info=info
    ).derive(shared_secret)
    return material[:32], material[32:]


class OneTimePreKeyStore:
    """Signed one-time ML-KEM-768 prekeys; private keys are encrypted PKCS#8 files."""

    def __init__(
        self,
        storage_dir: str | Path,
        key_manager: KeyManager,
        password: bytes,
    ):
        if not isinstance(password, bytes) or len(password) < 16:
            raise ValueError("prekey storage password must contain at least 16 bytes")
        self.root = Path(storage_dir)
        self.private_dir = self.root / "private"
        self.private_dir.mkdir(parents=True, exist_ok=True)
        self.database = self.root / "prekeys.sqlite3"
        self.key_manager = key_manager
        self.password = password
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("""
                CREATE TABLE IF NOT EXISTS one_time_prekeys (
                    prekey_id TEXT PRIMARY KEY,
                    owner_kid TEXT NOT NULL,
                    bundle_json TEXT NOT NULL,
                    private_filename TEXT NOT NULL,
                    issued_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('available','consumed'))
                )
            """)
            consumed = db.execute(
                "SELECT private_filename FROM one_time_prekeys WHERE status='consumed'"
            ).fetchall()
        # Recover cleanup after a crash that occurred after marking a key consumed.
        for (filename,) in consumed:
            (self.private_dir / filename).unlink(missing_ok=True)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.execute("PRAGMA secure_delete=ON")
        return db

    def generate(
        self,
        count: int = 20,
        ttl_seconds: int = 7 * 24 * 60 * 60,
        now: int | None = None,
    ) -> list[dict[str, Any]]:
        if type(count) is not int or not 1 <= count <= 100:
            raise ValueError("count must be between 1 and 100")
        if type(ttl_seconds) is not int or not 60 <= ttl_seconds <= _MAX_TTL:
            raise ValueError("prekey TTL must be between 60 seconds and 7 days")
        issued_at = int(time.time()) if now is None else now
        if type(issued_at) is not int:
            raise TypeError("now must be an integer Unix timestamp")
        expires_at = issued_at + ttl_seconds
        owner = self.key_manager.active_identity()
        signing_key = self.key_manager.load_signing_private(owner["key_id"])
        bundles = []
        for _ in range(count):
            private_key = MLKEM768PrivateKey.generate()
            public_key = private_key.public_key()
            prekey_id = _b64e(secrets.token_bytes(16))
            unsigned = {
                "v": 1,
                "protocol": _PREKEY_PROTOCOL,
                "recipient_kid": owner["key_id"],
                "prekey_id": prekey_id,
                "kem": "ML-KEM-768",
                "public_key": _b64e(public_key.public_bytes_raw()),
                "issued_at": issued_at,
                "expires_at": expires_at,
            }
            bundle = {
                **unsigned,
                "signature": _b64e(
                    sign(signing_key, _canonical(unsigned), context=_PREKEY_SIG_CONTEXT)
                ),
            }
            filename = f"{prekey_id}.pem"
            path = self.private_dir / filename
            save_private_key(path, private_key, self.password)
            try:
                with closing(self._connect()) as db:
                    db.execute(
                        """INSERT INTO one_time_prekeys
                           (prekey_id, owner_kid, bundle_json, private_filename, issued_at, expires_at, status)
                           VALUES (?, ?, ?, ?, ?, ?, 'available')""",
                        (
                            prekey_id, owner["key_id"],
                            json.dumps(bundle, sort_keys=True, separators=(",", ":")),
                            filename, issued_at, expires_at,
                        ),
                    )
            except Exception:
                path.unlink(missing_ok=True)
                raise
            bundles.append(bundle)
        return bundles

    def get_bundle(self, prekey_id: str, now: int | None = None) -> dict[str, Any]:
        current = int(time.time()) if now is None else now
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT bundle_json, expires_at, status FROM one_time_prekeys WHERE prekey_id=?",
                (prekey_id,),
            ).fetchone()
        if row is None or row[2] != "available" or row[1] <= current:
            raise PreKeyUnavailable("one-time prekey is not available")
        return json.loads(row[0])

    def consume(
        self,
        prekey_id: str,
        owner_key_id: str,
        now: int | None = None,
    ) -> tuple[MLKEM768PrivateKey, Path]:
        """Atomically mark a prekey consumed before returning its private key."""
        current = int(time.time()) if now is None else now
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    """SELECT owner_kid, private_filename, expires_at, status
                       FROM one_time_prekeys WHERE prekey_id=?""",
                    (prekey_id,),
                ).fetchone()
                if (
                    row is None or row[0] != owner_key_id
                    or row[2] <= current or row[3] != "available"
                ):
                    raise PreKeyUnavailable("one-time prekey is expired, consumed, or unknown")
                db.execute(
                    "UPDATE one_time_prekeys SET status='consumed' WHERE prekey_id=? AND status='available'",
                    (prekey_id,),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        private_path = self.private_dir / row[1]
        try:
            private_key = load_private_key(private_path, self.password)
        except Exception:
            private_path.unlink(missing_ok=True)
            raise
        return private_key, private_path


class EncryptedSessionStore:
    """Encrypted SQLite session state with a one-way update API.

    SQLite secure_delete and rollback journaling reduce recoverable old-state
    copies, but cannot guarantee physical erasure on SSDs, snapshots or backups.
    """

    def __init__(self, database: str | Path, password: bytes):
        if not isinstance(password, bytes) or len(password) < 16:
            raise ValueError("session-store password must contain at least 16 bytes")
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("""
                CREATE TABLE IF NOT EXISTS session_meta (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    salt BLOB NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    encrypted_state BLOB NOT NULL,
                    updated_at INTEGER NOT NULL
                )
            """)
            row = db.execute("SELECT salt FROM session_meta WHERE singleton=1").fetchone()
            if row is None:
                salt = secrets.token_bytes(16)
                db.execute(
                    "INSERT INTO session_meta(singleton, salt) VALUES (1, ?)", (salt,)
                )
            else:
                salt = row[0]
        self._storage_key = Scrypt(
            salt=salt, length=32, n=2**14, r=8, p=1
        ).derive(password)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.execute("PRAGMA secure_delete=ON")
        return db

    def _seal(self, session_id: str, state: dict[str, Any]) -> bytes:
        nonce = secrets.token_bytes(12)
        plain = _canonical(state)
        aad = b"QORVEX/FS-1/session-state\x00" + session_id.encode("ascii")
        return nonce + AESGCM(self._storage_key).encrypt(nonce, plain, aad)

    def _open(self, session_id: str, blob: bytes) -> dict[str, Any]:
        if len(blob) < 12 + 16:
            raise RuntimeError("encrypted session state is truncated")
        nonce, ciphertext = blob[:12], blob[12:]
        aad = b"QORVEX/FS-1/session-state\x00" + session_id.encode("ascii")
        try:
            state = json.loads(AESGCM(self._storage_key).decrypt(nonce, ciphertext, aad))
        except Exception as exc:
            raise RuntimeError("session state authentication failed") from exc
        if not isinstance(state, dict):
            raise TypeError("session state must be a JSON object")
        return state

    def create(self, session_id: str, state: dict[str, Any]) -> None:
        blob = self._seal(session_id, state)
        with closing(self._connect()) as db:
            try:
                db.execute(
                    "INSERT INTO sessions(session_id, encrypted_state, updated_at) VALUES (?, ?, ?)",
                    (session_id, blob, int(time.time())),
                )
            except sqlite3.IntegrityError as exc:
                raise ForwardSecureError("session already exists") from exc

    def get(self, session_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT encrypted_state FROM sessions WHERE session_id=?", (session_id,)
            ).fetchone()
        if row is None:
            raise KeyError("unknown QORVEX-FS session")
        return self._open(session_id, row[0])

    def delete(self, session_id: str) -> None:
        """Delete one encrypted row transactionally; physical erasure is not guaranteed."""
        if not isinstance(session_id, str) or not session_id or not session_id.isascii():
            raise ValueError("session_id must be a non-empty ASCII string")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                cursor = db.execute(
                    "DELETE FROM sessions WHERE session_id=?", (session_id,)
                )
                if cursor.rowcount != 1:
                    raise KeyError("unknown QORVEX session")
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

    def mutate(
        self,
        session_id: str,
        operation: Callable[[dict[str, Any]], Any],
    ) -> Any:
        """Load, mutate and replace state under one SQLite write transaction."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT encrypted_state FROM sessions WHERE session_id=?",
                    (session_id,),
                ).fetchone()
                if row is None:
                    raise KeyError("unknown QORVEX-FS session")
                state = self._open(session_id, row[0])
                result = operation(state)
                blob = self._seal(session_id, state)
                db.execute(
                    "UPDATE sessions SET encrypted_state=?, updated_at=? WHERE session_id=?",
                    (blob, int(time.time()), session_id),
                )
                db.execute("COMMIT")
                return result
            except Exception:
                db.execute("ROLLBACK")
                raise


class QorvexForwardSecure:
    """One-time-PQ-prekey setup plus per-message symmetric key ratchets."""

    def __init__(
        self,
        key_manager: KeyManager,
        trust_store: TrustStore,
        prekey_store: OneTimePreKeyStore,
        session_store: EncryptedSessionStore,
    ):
        self.keys = key_manager
        self.trust = trust_store
        self.prekeys = prekey_store
        self.sessions = session_store

    def publish_prekeys(
        self,
        count: int = 20,
        ttl_seconds: int = 7 * 24 * 60 * 60,
        now: int | None = None,
    ) -> list[dict[str, Any]]:
        return self.prekeys.generate(count=count, ttl_seconds=ttl_seconds, now=now)

    def _verify_prekey_bundle(self, bundle: dict[str, Any], now: int) -> tuple[str, str, bytes]:
        if not isinstance(bundle, dict) or set(bundle) != _PREKEY_FIELDS:
            raise ForwardSecureError("invalid prekey bundle fields")
        if (
            type(bundle["v"]) is not int or bundle["v"] != 1
            or bundle["protocol"] != _PREKEY_PROTOCOL
            or bundle["kem"] != "ML-KEM-768"
        ):
            raise ForwardSecureError("unsupported prekey bundle")
        recipient_id, prekey_id = bundle["recipient_kid"], bundle["prekey_id"]
        if not _valid_id(recipient_id) or len(_b64d(prekey_id)) != 16:
            raise ForwardSecureError("invalid prekey identity")
        _validate_times(bundle["issued_at"], bundle["expires_at"], now)
        if bundle["expires_at"] - bundle["issued_at"] > _MAX_TTL:
            raise ForwardSecureError("prekey lifetime exceeds policy")
        public_bytes = _b64d(bundle["public_key"])
        if len(public_bytes) != 1184:
            raise ForwardSecureError("invalid ML-KEM-768 prekey public key")
        try:
            _, trusted_signature_key = self.trust.get_peer(recipient_id)
        except PermissionError as exc:
            raise ForwardSecureError("prekey owner is not trusted") from exc
        unsigned = {key: bundle[key] for key in _PREKEY_FIELDS if key != "signature"}
        signature = _b64d(bundle["signature"])
        if len(signature) != 3309:
            raise ForwardSecureError("invalid ML-DSA-65 prekey signature length")
        if not verify(
            trusted_signature_key,
            _canonical(unsigned),
            signature,
            context=_PREKEY_SIG_CONTEXT,
        ):
            raise ForwardSecureError("prekey signature verification failed")
        MLKEM768PublicKey.from_public_bytes(public_bytes)
        return recipient_id, prekey_id, public_bytes

    @staticmethod
    def _initial_state(
        shared_secret: bytes,
        session_bytes: bytes,
        prekey_id: str,
        initiator_id: str,
        responder_id: str,
        context: bytes,
        initiator: bool,
    ) -> dict[str, Any]:
        i_to_r, r_to_i = _derive_chains(
            shared_secret, session_bytes, prekey_id, initiator_id, responder_id, context
        )
        if initiator:
            send_chain, recv_chain = i_to_r, r_to_i
            local_id, peer_id = initiator_id, responder_id
        else:
            send_chain, recv_chain = r_to_i, i_to_r
            local_id, peer_id = responder_id, initiator_id
        return {
            "local_kid": local_id,
            "peer_kid": peer_id,
            "context": _b64e(context),
            "send_chain": _b64e(send_chain),
            "recv_chain": _b64e(recv_chain),
            "send_n": 0,
            "recv_n": 0,
            "skipped": {},
        }

    @staticmethod
    def _header(
        kind: str,
        session_id: str,
        sender_id: str,
        recipient_id: str,
        prekey_id: str | None,
        kem_ct: bytes | None,
        message_number: int,
        context: bytes,
        issued_at: int,
        expires_at: int,
        nonce: bytes,
    ) -> dict[str, Any]:
        return {
            "v": 1,
            "protocol": _PROTOCOL,
            "kind": kind,
            "session_id": session_id,
            "sender_kid": sender_id,
            "recipient_kid": recipient_id,
            "prekey_id": prekey_id,
            "kem_ct": _b64e(kem_ct) if kem_ct is not None else None,
            "n": message_number,
            "context": _b64e(context),
            "issued_at": issued_at,
            "expires_at": expires_at,
            "nonce": _b64e(nonce),
        }

    @staticmethod
    def _seal_message(
        header: dict[str, Any],
        plaintext: bytes,
        message_key: bytes,
        signing_key,
    ) -> bytes:
        nonce = _b64d(header["nonce"])
        ciphertext = AESGCM(message_key).encrypt(nonce, plaintext, _canonical(header))
        unsigned = {**header, "ct": _b64e(ciphertext)}
        signature = sign(signing_key, _canonical(unsigned), context=_MESSAGE_SIG_CONTEXT)
        wire = _canonical({**unsigned, "signature": _b64e(signature)})
        if len(wire) > _MAX_WIRE:
            raise ValueError("QORVEX-FS message exceeds the wire size limit")
        return wire

    def _parse_and_verify_message(self, wire: bytes, now: int) -> dict[str, Any]:
        message = _parse_json(wire, _MESSAGE_FIELDS)
        if (
            type(message["v"]) is not int or message["v"] != 1
            or message["protocol"] != _PROTOCOL
            or message["kind"] not in {"init", "message"}
        ):
            raise ForwardSecureError("unsupported QORVEX-FS message")
        if not _valid_id(message["sender_kid"]) or not _valid_id(message["recipient_kid"]):
            raise ForwardSecureError("invalid message identity")
        if type(message["n"]) is not int or not 0 <= message["n"] < 2**31:
            raise ForwardSecureError("invalid message number")
        if len(_b64d(message["session_id"])) != 32:
            raise ForwardSecureError("invalid session identifier")
        _validate_times(message["issued_at"], message["expires_at"], now)
        context = _b64d(message["context"])
        if len(context) > 1024:
            raise ForwardSecureError("application context is too large")
        nonce = _b64d(message["nonce"])
        ciphertext = _b64d(message["ct"])
        if len(nonce) != 12 or len(ciphertext) < 16:
            raise ForwardSecureError("invalid encrypted message")
        try:
            _, sender_signing_key = self.trust.get_peer(message["sender_kid"])
        except PermissionError as exc:
            raise ForwardSecureError("sender is not trusted or has been revoked") from exc
        unsigned = {key: message[key] for key in _MESSAGE_FIELDS if key != "signature"}
        if not verify(
            sender_signing_key,
            _canonical(unsigned),
            _b64d(message["signature"]),
            context=_MESSAGE_SIG_CONTEXT,
        ):
            raise ForwardSecureError("message signature verification failed")
        return message

    def initiate(
        self,
        recipient_prekey_bundle: dict[str, Any],
        plaintext: bytes,
        context: bytes,
        ttl_seconds: int = 24 * 60 * 60,
        now: int | None = None,
    ) -> tuple[str, bytes]:
        if not isinstance(plaintext, bytes) or not isinstance(context, bytes):
            raise TypeError("plaintext and context must be bytes")
        if len(context) > 1024:
            raise ValueError("context must not exceed 1024 bytes")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= _MAX_TTL:
            raise ValueError("message TTL must be between 1 second and 7 days")
        issued_at = int(time.time()) if now is None else now
        if type(issued_at) is not int:
            raise TypeError("now must be an integer Unix timestamp")
        recipient_id, prekey_id, public_bytes = self._verify_prekey_bundle(
            recipient_prekey_bundle, issued_at
        )
        recipient_public = MLKEM768PublicKey.from_public_bytes(public_bytes)
        sender = self.keys.active_identity()
        sender_signing_key = self.keys.load_signing_private(sender["key_id"])
        shared_secret, kem_ct = encapsulate(recipient_public)
        session_bytes = secrets.token_bytes(32)
        session_id = _b64e(session_bytes)
        state = self._initial_state(
            shared_secret, session_bytes, prekey_id,
            sender["key_id"], recipient_id, context, True,
        )
        next_chain, message_key = _chain_step(_b64d(state["send_chain"]))
        state["send_chain"] = _b64e(next_chain)
        state["send_n"] = 1
        nonce = secrets.token_bytes(12)
        header = self._header(
            "init", session_id, sender["key_id"], recipient_id, prekey_id,
            kem_ct, 0, context, issued_at, issued_at + ttl_seconds, nonce,
        )
        wire = self._seal_message(header, plaintext, message_key, sender_signing_key)
        self.sessions.create(session_id, state)
        return session_id, wire

    def accept_initial(
        self,
        wire: bytes,
        expected_context: bytes,
        now: int | None = None,
    ) -> ForwardSecureMessage:
        if not isinstance(expected_context, bytes):
            raise TypeError("expected_context must be bytes")
        current = int(time.time()) if now is None else now
        if type(current) is not int:
            raise TypeError("now must be an integer Unix timestamp")
        message = self._parse_and_verify_message(wire, current)
        if message["kind"] != "init" or message["n"] != 0:
            raise ForwardSecureError("expected an initial QORVEX-FS message")
        local = self.keys.active_identity()
        if message["recipient_kid"] != local["key_id"]:
            raise ForwardSecureError("initial message targets another identity")
        if _b64d(message["context"]) != expected_context:
            raise ForwardSecureError("application context mismatch")
        prekey_id = message["prekey_id"]
        if not isinstance(prekey_id, str) or len(_b64d(prekey_id)) != 16:
            raise ForwardSecureError("invalid one-time prekey identifier")
        kem_ct = _b64d(message["kem_ct"])
        if len(kem_ct) != 1088:
            raise ForwardSecureError("invalid ML-KEM-768 ciphertext length")
        session_id = message["session_id"]
        try:
            self.sessions.get(session_id)
        except KeyError:
            pass
        else:
            raise SessionReplay("initial session has already been accepted")

        private_key, private_path = self.prekeys.consume(
            prekey_id, local["key_id"], now=current
        )
        try:
            shared_secret = decapsulate(private_key, kem_ct)
            state = self._initial_state(
                shared_secret,
                _b64d(session_id),
                prekey_id,
                message["sender_kid"],
                local["key_id"],
                expected_context,
                False,
            )
            next_chain, message_key = _chain_step(_b64d(state["recv_chain"]))
            header = {key: message[key] for key in _MESSAGE_FIELDS if key not in {"ct", "signature"}}
            try:
                plaintext = AESGCM(message_key).decrypt(
                    _b64d(message["nonce"]), _b64d(message["ct"]), _canonical(header)
                )
            except InvalidTag as exc:
                raise ForwardSecureError("initial payload authentication failed") from exc
            state["recv_chain"] = _b64e(next_chain)
            state["recv_n"] = 1
            self.sessions.create(session_id, state)
            return ForwardSecureMessage(
                session_id, message["sender_kid"], local["key_id"], 0, plaintext
            )
        finally:
            # One-time private material must never be made available for a second session.
            private_path.unlink(missing_ok=True)

    def send(
        self,
        session_id: str,
        plaintext: bytes,
        ttl_seconds: int = 24 * 60 * 60,
        now: int | None = None,
    ) -> bytes:
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= _MAX_TTL:
            raise ValueError("message TTL must be between 1 second and 7 days")
        issued_at = int(time.time()) if now is None else now
        if type(issued_at) is not int:
            raise TypeError("now must be an integer Unix timestamp")
        expires_at = issued_at + ttl_seconds
        active = self.keys.active_identity()
        signing_key = self.keys.load_signing_private(active["key_id"])

        def operation(state: dict[str, Any]) -> bytes:
            if active["key_id"] != state["local_kid"]:
                raise ForwardSecureError("session identity changed; start a new session")
            chain = _b64d(state["send_chain"])
            next_chain, message_key = _chain_step(chain)
            counter = state["send_n"]
            nonce = secrets.token_bytes(12)
            context = _b64d(state["context"])
            header = self._header(
                "message", session_id, state["local_kid"], state["peer_kid"],
                None, None, counter, context, issued_at, expires_at, nonce,
            )
            wire = self._seal_message(header, plaintext, message_key, signing_key)
            state["send_chain"] = _b64e(next_chain)
            state["send_n"] = counter + 1
            return wire

        return self.sessions.mutate(session_id, operation)

    def receive(
        self,
        wire: bytes,
        expected_context: bytes,
        now: int | None = None,
    ) -> ForwardSecureMessage:
        if not isinstance(expected_context, bytes):
            raise TypeError("expected_context must be bytes")
        current = int(time.time()) if now is None else now
        if type(current) is not int:
            raise TypeError("now must be an integer Unix timestamp")
        message = self._parse_and_verify_message(wire, current)
        if message["kind"] != "message" or message["prekey_id"] is not None or message["kem_ct"] is not None:
            raise ForwardSecureError("expected a chained session message")
        session_id = message["session_id"]
        initial_state = self.sessions.get(session_id)
        sender_id = message["sender_kid"]
        recipient_id = message["recipient_kid"]
        context = _b64d(message["context"])
        if (
            initial_state["peer_kid"] != sender_id
            or initial_state["local_kid"] != recipient_id
            or context != expected_context
            or context != _b64d(initial_state["context"])
        ):
            raise ForwardSecureError("message session identity or context mismatch")

        number = message["n"]

        def operation(state: dict[str, Any]) -> ForwardSecureMessage:
            if state["peer_kid"] != sender_id or state["local_kid"] != recipient_id:
                raise ForwardSecureError("session identity changed during receive")
            recv_n = state["recv_n"]
            skipped = state["skipped"]
            if number < recv_n:
                key_text = str(number)
                encoded_key = skipped.pop(key_text, None)
                if encoded_key is None:
                    raise SessionReplay("message number was already consumed")
                message_key = _b64d(encoded_key)
            else:
                gap = number - recv_n
                if gap > _MAX_SKIP or len(skipped) + gap > _MAX_SKIP:
                    raise SessionReplay("message gap exceeds the out-of-order window")
                chain = _b64d(state["recv_chain"])
                for skipped_number in range(recv_n, number):
                    chain, skipped_key = _chain_step(chain)
                    skipped[str(skipped_number)] = _b64e(skipped_key)
                chain, message_key = _chain_step(chain)
                state["recv_chain"] = _b64e(chain)
                state["recv_n"] = number + 1
            header = {key: message[key] for key in _MESSAGE_FIELDS if key not in {"ct", "signature"}}
            try:
                plaintext = AESGCM(message_key).decrypt(
                    _b64d(message["nonce"]), _b64d(message["ct"]), _canonical(header)
                )
            except InvalidTag as exc:
                raise ForwardSecureError("message payload authentication failed") from exc
            state["skipped"] = skipped
            return ForwardSecureMessage(
                session_id, sender_id, recipient_id, number, plaintext
            )

        return self.sessions.mutate(session_id, operation)
