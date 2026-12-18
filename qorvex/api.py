"""Stable public API surface for QORVEX."""
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)

from .envelope import decrypt_with, encrypt_for
from .signature import sign, verify


def encrypt(plaintext: bytes, recipient_public_key: MLKEM768PublicKey, context: bytes, key_id: str) -> dict:
    return encrypt_for(recipient_public_key, plaintext, context, key_id)

def decrypt(envelope: dict, recipient_private_key: MLKEM768PrivateKey, expected_context: bytes) -> bytes:
    return decrypt_with(recipient_private_key, envelope, expected_context)

def sign_message(message: bytes, signing_private_key: MLDSA65PrivateKey, context: bytes = b"QORVEX/v2/message") -> bytes:
    return sign(signing_private_key, message, context)

def verify_message(message: bytes, signature: bytes, signing_public_key: MLDSA65PublicKey,
                   context: bytes = b"QORVEX/v2/message") -> bool:
    return verify(signing_public_key, message, signature, context)
