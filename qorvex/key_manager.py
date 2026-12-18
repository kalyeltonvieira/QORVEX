"""Local identity lifecycle manager for the QORVEX prototype."""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from .kem import generate_keypair as generate_kem_keypair
from .key_store import load_private_key, save_private_key
from .signature import generate_keypair as generate_signature_keypair


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def _safe_id(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", value):
        raise ValueError("invalid QORVEX key identifier")
    return value

class KeyManager:
    """Single-process local key manager; not a replacement for OS ACLs or an HSM."""
    def __init__(self, storage_dir: str | Path, password: bytes):
        if not isinstance(password, bytes) or len(password) < 16:
            raise ValueError("key-vault password must contain at least 16 bytes")
        self.root = Path(storage_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self._password = password

    def _record_dir(self, key_id: str) -> Path:
        return self.root / _safe_id(key_id)

    def _write_json_atomic(self, path: Path, data: dict) -> None:
        fd, temp_name = tempfile.mkstemp(prefix=".qorvex-", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, sort_keys=True, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise

    def _read_record(self, key_id: str) -> dict:
        record = json.loads((self._record_dir(key_id) / "identity.json").read_text(encoding="utf-8"))
        if record.get("key_id") != key_id:
            raise ValueError("identity record mismatch")
        return record

    def _create_staged_identity(self) -> tuple[dict, Path]:
        key_id = _safe_id(secrets.token_urlsafe(18))
        temp_dir = Path(tempfile.mkdtemp(prefix=".qorvex-new-", dir=self.root))
        try:
            kem_private, kem_public = generate_kem_keypair()
            sig_private, sig_public = generate_signature_keypair()
            save_private_key(temp_dir / "kem-private.pem", kem_private, self._password)
            save_private_key(temp_dir / "sign-private.pem", sig_private, self._password)
            record = {
                "schema": 1, "key_id": key_id, "status": "active",
                "created_at": datetime.now(UTC).isoformat(),
                "kem": "ML-KEM-768", "kem_public": _b64e(kem_public.public_bytes_raw()),
                "signature": "ML-DSA-65", "signature_public": _b64e(sig_public.public_bytes_raw()),
            }
            self._write_json_atomic(temp_dir / "identity.json", record)
            return record, temp_dir
        except Exception:
            import shutil
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise

    def create_identity(self) -> dict:
        if (self.root / "active.json").exists():
            raise RuntimeError("an active identity exists; use rotate_identity()")
        record, staged = self._create_staged_identity()
        os.replace(staged, self._record_dir(record["key_id"]))
        self._write_json_atomic(self.root / "active.json", {"key_id": record["key_id"]})
        return record

    def rotate_identity(self) -> dict:
        pointer = self.root / "active.json"
        previous_id = json.loads(pointer.read_text(encoding="utf-8")).get("key_id") if pointer.exists() else None
        record, staged = self._create_staged_identity()
        os.replace(staged, self._record_dir(record["key_id"]))
        self._write_json_atomic(pointer, {"key_id": record["key_id"]})
        if previous_id:
            old = self._read_record(previous_id)
            old["status"] = "retired"
            old["retired_at"] = datetime.now(UTC).isoformat()
            self._write_json_atomic(self._record_dir(previous_id) / "identity.json", old)
        return record

    def active_identity(self) -> dict:
        pointer = self.root / "active.json"
        if not pointer.exists():
            raise FileNotFoundError("no active QORVEX identity")
        key_id = json.loads(pointer.read_text(encoding="utf-8"))["key_id"]
        record = self._read_record(key_id)
        if record["status"] != "active":
            raise RuntimeError("active identity pointer is inconsistent")
        return record

    def public_identity(self, key_id: str) -> dict:
        record = self._read_record(key_id)
        return {k: v for k, v in record.items() if k != "schema"}

    def load_kem_private(self, key_id: str, allow_revoked: bool = False):
        record = self._read_record(key_id)
        if record["status"] == "revoked" and not allow_revoked:
            raise PermissionError("identity is revoked")
        private_key = load_private_key(self._record_dir(key_id) / "kem-private.pem", self._password)
        expected = base64.urlsafe_b64decode(
            record["kem_public"] + "=" * (-len(record["kem_public"]) % 4)
        )
        if private_key.public_key().public_bytes_raw() != expected:
            raise ValueError("stored ML-KEM private key does not match identity public key")
        return private_key

    def load_signing_private(self, key_id: str):
        record = self._read_record(key_id)
        pointer = self.root / "active.json"
        if record["status"] != "active" or not pointer.exists():
            raise PermissionError("only the active identity may sign new messages")
        active_id = json.loads(pointer.read_text(encoding="utf-8")).get("key_id")
        if active_id != key_id:
            raise PermissionError("signing key is not the current active identity")
        private_key = load_private_key(self._record_dir(key_id) / "sign-private.pem", self._password)
        expected = base64.urlsafe_b64decode(
            record["signature_public"] + "=" * (-len(record["signature_public"]) % 4)
        )
        if private_key.public_key().public_bytes_raw() != expected:
            raise ValueError("stored ML-DSA private key does not match identity public key")
        return private_key

    def revoke_identity(self, key_id: str) -> dict:
        record = self._read_record(key_id)
        record["status"] = "revoked"
        record["revoked_at"] = datetime.now(UTC).isoformat()
        self._write_json_atomic(self._record_dir(key_id) / "identity.json", record)
        pointer = self.root / "active.json"
        if pointer.exists() and json.loads(pointer.read_text(encoding="utf-8")).get("key_id") == key_id:
            pointer.unlink()
        return record

    def load_kem_public(self, key_id: str):
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
        encoded = self._read_record(key_id)["kem_public"]
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        return MLKEM768PublicKey.from_public_bytes(raw)

    def load_signing_public(self, key_id: str):
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
        encoded = self._read_record(key_id)["signature_public"]
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        return MLDSA65PublicKey.from_public_bytes(raw)
