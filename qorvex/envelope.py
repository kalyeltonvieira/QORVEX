"""QORVEX Envelope v2: ML-KEM-768 + HKDF-SHA-384 + AES-256-GCM."""
from __future__ import annotations

import base64
import json
import re
import secrets
from typing import Any

from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .kdf import derive_aead_key
from .kem import decapsulate, encapsulate

_VERSION = 2
_SUITE = "QORVEX-PQ-2"
_KEM = "ML-KEM-768"
_AEAD = "AES-256-GCM"
_KDF = "HKDF-SHA-384"
_FIELDS = {"v", "suite", "kem", "kem_ct", "aead", "kdf", "kid", "ctx", "salt", "nonce", "ct"}

def _b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

def _b64d(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise ValueError("invalid envelope encoding")
    try:
        raw = value.encode("ascii")
        decoded = base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True)
        if _b64e(decoded) != value:
            raise ValueError("non-canonical base64url")
        return decoded
    except Exception as exc:
        raise ValueError("invalid envelope encoding") from exc

def _header(kid: str, kem_ct: bytes, context: bytes) -> dict[str, Any]:
    if not isinstance(kid, str) or not kid or len(kid) > 128:
        raise ValueError("key_id must be 1-128 characters")
    return {
        "v": _VERSION, "suite": _SUITE, "kem": _KEM,
        "kem_ct": _b64e(kem_ct), "aead": _AEAD, "kdf": _KDF,
        "kid": kid, "ctx": _b64e(context),
    }

def _aad(header: dict[str, Any]) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")

def encrypt_for(public_key: MLKEM768PublicKey, plaintext: bytes, context: bytes, key_id: str) -> dict[str, Any]:
    """Encapsulate to a recipient's ML-KEM public key and encrypt one payload."""
    if not isinstance(plaintext, bytes) or not isinstance(context, bytes):
        raise TypeError("plaintext and context must be bytes")
    shared_secret, kem_ct = encapsulate(public_key)
    header = _header(key_id, kem_ct, context)
    salt, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    key = derive_aead_key(shared_secret, salt, context)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _aad(header))
    return {**header, "salt": _b64e(salt), "nonce": _b64e(nonce), "ct": _b64e(ciphertext)}

def decrypt_with(private_key: MLKEM768PrivateKey, envelope: dict[str, Any], expected_context: bytes) -> bytes:
    """Decapsulate, authenticate all public metadata, then return plaintext."""
    if not isinstance(expected_context, bytes):
        raise TypeError("expected_context must be bytes")
    if not isinstance(envelope, dict) or set(envelope) != _FIELDS:
        raise ValueError("invalid envelope")
    if type(envelope["v"]) is not int or (envelope["v"], envelope["suite"], envelope["kem"], envelope["aead"], envelope["kdf"]) != (
        _VERSION, _SUITE, _KEM, _AEAD, _KDF
    ):
        raise ValueError("unsupported envelope profile")
    context = _b64d(envelope["ctx"])
    if context != expected_context:
        raise ValueError("envelope context mismatch")
    kem_ct = _b64d(envelope["kem_ct"])
    if len(kem_ct) != 1088:
        raise ValueError("invalid ML-KEM-768 ciphertext length")
    header = _header(envelope["kid"], kem_ct, context)
    if any(envelope[k] != header[k] for k in header):
        raise ValueError("invalid envelope header")
    salt, nonce, ciphertext = _b64d(envelope["salt"]), _b64d(envelope["nonce"]), _b64d(envelope["ct"])
    if len(salt) != 32 or len(nonce) != 12 or len(ciphertext) < 16:
        raise ValueError("invalid envelope")
    shared_secret = decapsulate(private_key, kem_ct)
    key = derive_aead_key(shared_secret, salt, context)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, _aad(header))
    except Exception as exc:
        raise ValueError("envelope authentication failed") from exc
