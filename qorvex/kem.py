"""QORVEX ML-KEM-768 adapter backed by pyca/cryptography."""
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)

ALGORITHM = "ML-KEM-768"

def generate_keypair() -> tuple[MLKEM768PrivateKey, MLKEM768PublicKey]:
    private_key = MLKEM768PrivateKey.generate()
    return private_key, private_key.public_key()

def encapsulate(public_key: MLKEM768PublicKey) -> tuple[bytes, bytes]:
    """Return (shared_secret, kem_ciphertext)."""
    if not isinstance(public_key, MLKEM768PublicKey):
        raise TypeError("public_key must be an ML-KEM-768 public key")
    return public_key.encapsulate()

def decapsulate(private_key: MLKEM768PrivateKey, ciphertext: bytes) -> bytes:
    if not isinstance(private_key, MLKEM768PrivateKey):
        raise TypeError("private_key must be an ML-KEM-768 private key")
    if not isinstance(ciphertext, bytes):
        raise TypeError("ciphertext must be bytes")
    return private_key.decapsulate(ciphertext)
