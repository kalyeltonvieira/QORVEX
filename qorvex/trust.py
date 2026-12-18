"""Explicitly pinned peer identities for QORVEX device communication."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey


def _decode(value: str) -> bytes:
    if not isinstance(value, str):
        raise TypeError("public identity encoding must be a string")
    try:
        raw = value.encode("ascii")
        decoded = base64.urlsafe_b64decode(raw + b"=" * (-len(raw) % 4))
        if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
            raise ValueError("non-canonical base64url")
        return decoded
    except Exception as exc:
        raise ValueError("invalid public identity encoding") from exc


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


class TrustStore:
    """Local TOFU-free pin store. Trust is added only after out-of-band fingerprint confirmation."""

    def __init__(self, database: str | Path):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS trusted_peers (
                    peer_id TEXT PRIMARY KEY,
                    kem_public BLOB NOT NULL,
                    signature_public BLOB NOT NULL,
                    fingerprint TEXT NOT NULL,
                    trusted_at INTEGER NOT NULL,
                    revoked_at INTEGER
                )
            """)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def identity_material(identity: dict) -> tuple[str, bytes, bytes, str]:
        required = {"key_id", "kem", "kem_public", "signature", "signature_public", "status"}
        if not isinstance(identity, dict) or not required.issubset(identity):
            raise ValueError("incomplete public identity")
        if identity["status"] != "active":
            raise ValueError("only an active identity can be newly pinned")
        if identity["kem"] != "ML-KEM-768" or identity["signature"] != "ML-DSA-65":
            raise ValueError("unsupported peer algorithms")
        peer_id = identity["key_id"]
        if not isinstance(peer_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", peer_id):
            raise ValueError("invalid peer identifier")
        kem_raw = _decode(identity["kem_public"])
        sig_raw = _decode(identity["signature_public"])
        MLKEM768PublicKey.from_public_bytes(kem_raw)
        MLDSA65PublicKey.from_public_bytes(sig_raw)
        material = {
            "key_id": peer_id,
            "kem": identity["kem"],
            "kem_public": identity["kem_public"],
            "signature": identity["signature"],
            "signature_public": identity["signature_public"],
        }
        fingerprint = "SHA256:" + hashlib.sha256(_canonical(material)).hexdigest()
        return peer_id, kem_raw, sig_raw, fingerprint

    @staticmethod
    def fingerprint(identity: dict) -> str:
        return TrustStore.identity_material(identity)[3]

    def trust_peer(self, identity: dict, confirmed_fingerprint: str) -> str:
        peer_id, kem_raw, sig_raw, fingerprint = self.identity_material(identity)
        if not isinstance(confirmed_fingerprint, str) or not hmac.compare_digest(
            confirmed_fingerprint.lower(), fingerprint.lower()
        ):
            raise ValueError("peer fingerprint confirmation does not match")
        with closing(self._connect()) as db:
            current = db.execute(
                "SELECT fingerprint FROM trusted_peers WHERE peer_id = ?", (peer_id,)
            ).fetchone()
            if current and current[0] != fingerprint:
                raise RuntimeError("peer identifier is already pinned to a different key; revoke/remove it before key replacement")
            db.execute(
                """INSERT INTO trusted_peers(peer_id, kem_public, signature_public, fingerprint, trusted_at, revoked_at)
                   VALUES (?, ?, ?, ?, ?, NULL)
                   ON CONFLICT(peer_id) DO UPDATE SET revoked_at = NULL""",
                (peer_id, kem_raw, sig_raw, fingerprint, int(time.time())),
            )
        return fingerprint

    def get_peer(self, peer_id: str) -> tuple[MLKEM768PublicKey, MLDSA65PublicKey]:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT kem_public, signature_public, revoked_at FROM trusted_peers WHERE peer_id = ?",
                (peer_id,),
            ).fetchone()
        if row is None:
            raise PermissionError("peer is not trusted")
        if row[2] is not None:
            raise PermissionError("peer has been revoked locally")
        return MLKEM768PublicKey.from_public_bytes(row[0]), MLDSA65PublicKey.from_public_bytes(row[1])

    def get_fingerprint(self, peer_id: str) -> str:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT fingerprint, revoked_at FROM trusted_peers WHERE peer_id = ?", (peer_id,)
            ).fetchone()
        if row is None or row[1] is not None:
            raise PermissionError("peer is not trusted")
        return row[0]

    def revoke_peer(self, peer_id: str) -> None:
        with closing(self._connect()) as db:
            cursor = db.execute(
                "UPDATE trusted_peers SET revoked_at = ? WHERE peer_id = ? AND revoked_at IS NULL",
                (int(time.time()), peer_id),
            )
            if cursor.rowcount != 1:
                raise KeyError("trusted peer not found or already revoked")
