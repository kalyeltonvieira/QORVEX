"""Encrypted PKCS#8 storage helpers for QORVEX asymmetric private keys."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

_SUPPORTED = (MLKEM768PrivateKey, MLDSA65PrivateKey)

def save_private_key(path: str | Path, private_key, password: bytes) -> Path:
    if not isinstance(private_key, _SUPPORTED):
        raise TypeError("only ML-KEM-768 and ML-DSA-65 private keys are supported")
    if not isinstance(password, bytes) or len(password) < 12:
        raise ValueError("password must be bytes with at least 12 bytes")
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    data = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password),
    )
    fd, temp_name = tempfile.mkstemp(prefix=".qorvex-", suffix=".tmp", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, destination)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return destination

def load_private_key(path: str | Path, password: bytes):
    if not isinstance(password, bytes) or len(password) < 12:
        raise ValueError("password must be bytes with at least 12 bytes")
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=password)
    if not isinstance(key, _SUPPORTED):
        raise TypeError("file does not contain a supported QORVEX private key")
    return key

def export_public_key(public_key) -> bytes:
    if isinstance(public_key, (MLKEM768PrivateKey, MLDSA65PrivateKey)):
        public_key = public_key.public_key()
    if not hasattr(public_key, "public_bytes_raw"):
        raise TypeError("unsupported QORVEX public key")
    return public_key.public_bytes_raw()

def load_public_key(algorithm: str, data: bytes):
    if algorithm == "ML-KEM-768":
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
        return MLKEM768PublicKey.from_public_bytes(data)
    if algorithm == "ML-DSA-65":
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
        return MLDSA65PublicKey.from_public_bytes(data)
    raise ValueError("unsupported QORVEX public-key algorithm")
