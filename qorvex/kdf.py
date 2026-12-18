import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_DOMAIN = b"QORVEX/v2/AES-256-GCM"

def derive_aead_key(shared_secret: bytes, salt: bytes, context: bytes) -> bytes:
    if not isinstance(shared_secret, bytes) or len(shared_secret) != 32:
        raise ValueError("ML-KEM-768 shared_secret must be exactly 32 bytes")
    if not isinstance(salt, bytes) or len(salt) != 32:
        raise ValueError("salt must be exactly 32 bytes")
    if not isinstance(context, bytes):
        raise TypeError("context must be bytes")
    info = _DOMAIN + b"\x00" + hashlib.sha384(context).digest()
    return HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=salt,
        info=info,
    ).derive(shared_secret)
