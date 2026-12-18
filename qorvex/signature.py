"""QORVEX ML-DSA-65 signature adapter."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)

ALGORITHM = "ML-DSA-65"
DEFAULT_CONTEXT = b"QORVEX/v2/message"

def generate_keypair() -> tuple[MLDSA65PrivateKey, MLDSA65PublicKey]:
    private_key = MLDSA65PrivateKey.generate()
    return private_key, private_key.public_key()

def sign(private_key: MLDSA65PrivateKey, message: bytes, context: bytes = DEFAULT_CONTEXT) -> bytes:
    if not isinstance(private_key, MLDSA65PrivateKey):
        raise TypeError("private_key must be an ML-DSA-65 private key")
    if not isinstance(message, bytes) or not isinstance(context, bytes):
        raise TypeError("message and context must be bytes")
    if len(context) > 255:
        raise ValueError("ML-DSA context cannot exceed 255 bytes")
    return private_key.sign(message, context=context)

def verify(public_key: MLDSA65PublicKey, message: bytes, signature: bytes, context: bytes = DEFAULT_CONTEXT) -> bool:
    if not isinstance(public_key, MLDSA65PublicKey):
        raise TypeError("public_key must be an ML-DSA-65 public key")
    if not isinstance(message, bytes) or not isinstance(signature, bytes) or not isinstance(context, bytes):
        raise TypeError("message, signature and context must be bytes")
    if len(context) > 255:
        raise ValueError("ML-DSA context cannot exceed 255 bytes")
    try:
        public_key.verify(signature, message, context=context)
        return True
    except (InvalidSignature, ValueError):
        return False
