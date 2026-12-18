"""QORVEX ML-KEM Braid SCKA provider backed by the native Rust sidecar.

The sidecar implements an incremental ML-KEM-768 exchange. Provider state is
returned to and persisted by QorvexSparseRatchet in encrypted session storage.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
from pathlib import Path
from typing import Any


class BraidProviderError(RuntimeError):
    """The native QORVEX ML-KEM Braid provider failed or returned invalid data."""


def _b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    if not isinstance(value, str):
        raise BraidProviderError("native provider returned an invalid key")
    try:
        raw = value.encode("ascii")
        decoded = base64.b64decode(
            raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True
        )
    except Exception as exc:
        raise BraidProviderError("native provider returned an invalid key") from exc
    if _b64e(decoded) != value:
        raise BraidProviderError("native provider returned non-canonical base64url")
    return decoded


def _default_binary() -> Path | None:
    override = os.environ.get("QORVEX_BRAID_BINARY")
    if override:
        return Path(override).expanduser()
    filename = "qorvex-braid.exe" if os.name == "nt" else "qorvex-braid"
    candidates = (
        Path(__file__).parent / "bin" / filename,
        Path(__file__).parent.parent / "native" / "qorvex-braid" / "target" / "release" / filename,
    )
    return next((candidate for candidate in candidates if candidate.is_file()), None)


class BraidSckaProvider:
    """SCKA provider implementing incremental ML-KEM-768 Braid.

    This adapter is designed for QorvexSparseRatchet. It invokes the isolated
    native implementation once per SCKA send/receive operation. The complete
    serialized state is returned to the caller and should be stored only inside
    EncryptedSessionStore, not in plaintext application settings or logs.
    """

    def __init__(
        self,
        binary_path: str | Path | None = None,
        timeout: float = 30.0,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        resolved = Path(binary_path).expanduser() if binary_path else _default_binary()
        if resolved is None:
            raise FileNotFoundError(
                "QORVEX Braid native binary was not found. Build native/qorvex-braid "
                "with Cargo or set QORVEX_BRAID_BINARY."
            )
        if not resolved.is_file():
            raise FileNotFoundError(f"QORVEX Braid binary does not exist: {resolved}")
        self.binary_path = resolved.resolve()
        self.timeout = timeout

    def _call(self, request: dict[str, Any]) -> dict[str, Any]:
        try:
            completed = subprocess.run(
                [str(self.binary_path)],
                input=json.dumps(
                    request, sort_keys=True, separators=(",", ":"), ensure_ascii=True
                ),
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise BraidProviderError("native Braid operation timed out") from exc
        except OSError as exc:
            raise BraidProviderError("could not start the native Braid provider") from exc

        stdout = completed.stdout.strip()
        try:
            response = json.loads(stdout) if stdout else {}
        except json.JSONDecodeError as exc:
            detail = completed.stderr.strip()[-1000:]
            raise BraidProviderError(
                f"native Braid provider returned invalid JSON: {detail}"
            ) from exc

        if completed.returncode != 0 or "error" in response:
            message = response.get("error", completed.stderr.strip() or "unknown error")
            raise BraidProviderError(str(message))
        if not isinstance(response, dict):
            raise BraidProviderError("native Braid response must be a JSON object")
        if not isinstance(response.get("state"), dict):
            raise BraidProviderError("native Braid response omitted provider state")
        if type(response.get("epoch")) is not int or response["epoch"] < 0:
            raise BraidProviderError("native Braid response has an invalid epoch")
        return response

    @staticmethod
    def _output_key(response: dict[str, Any]) -> tuple[int, bytes] | None:
        encoded = response.get("key")
        if encoded is None:
            return None
        key = _b64d(encoded)
        if len(key) != 32:
            raise BraidProviderError("native Braid SCKA output key must be 32 bytes")
        # The wire epoch is the epoch being used to transport the SCKA message.
        # The fresh key updates the outer ratchet into the following epoch.
        return response["epoch"] + 1, key

    def initialize(self, shared_secret: bytes, role: str) -> dict[str, Any]:
        if not isinstance(shared_secret, bytes) or len(shared_secret) != 32:
            raise ValueError("Braid initial shared secret must be exactly 32 bytes")
        if role not in {"A2B", "B2A"}:
            raise ValueError("role must be 'A2B' or 'B2A'")
        response = self._call(
            {
                "operation": "initialize",
                "shared_secret": _b64e(shared_secret),
                "role": role,
            }
        )
        return response["state"]

    def send(
        self, state: dict[str, Any]
    ) -> tuple[
        dict[str, Any] | None,
        int,
        tuple[int, bytes] | None,
        dict[str, Any],
    ]:
        if not isinstance(state, dict):
            raise TypeError("Braid state must be a dictionary")
        response = self._call({"operation": "send", "state": state})
        message = response.get("message")
        if not isinstance(message, dict):
            raise BraidProviderError("native Braid send omitted its protocol message")
        return (
            message,
            response["epoch"],
            self._output_key(response),
            response["state"],
        )

    def receive(
        self, state: dict[str, Any], message: dict[str, Any] | None
    ) -> tuple[int, tuple[int, bytes] | None, dict[str, Any]]:
        if not isinstance(state, dict):
            raise TypeError("Braid state must be a dictionary")
        if message is not None and not isinstance(message, dict):
            raise TypeError("Braid message must be a dictionary or None")
        response = self._call(
            {"operation": "receive", "state": state, "message": message}
        )
        return (
            response["epoch"],
            self._output_key(response),
            response["state"],
        )
