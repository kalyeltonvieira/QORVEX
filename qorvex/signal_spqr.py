"""Isolated adapter for Signal's reference SPQR implementation.

This is a standalone SPQR engine, not an implementation of QORVEX's SckaProvider
contract. Its state, wire messages and message keys must be handled as a separate
protocol profile.
"""
from __future__ import annotations

import atexit
import base64
import json
import os
import queue
import subprocess
import threading
import time
from pathlib import Path
from types import TracebackType
from typing import Any, Self

PROFILE = "SIGNAL-SPQR-REFERENCE-1"
UPSTREAM_VERSION = "1.7.0"
UPSTREAM_COMMIT = "3a69df8f01179fce970693f072b710a8ab8dc6c2"


class SignalSpqrReferenceError(RuntimeError):
    """The isolated Signal SPQR reference process failed or returned invalid data."""


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode(value: Any, field: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise SignalSpqrReferenceError(f"native SPQR response omitted {field}")
    try:
        raw = value.encode("ascii")
        decoded = base64.b64decode(
            raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True
        )
    except Exception as exc:
        raise SignalSpqrReferenceError(f"native SPQR returned invalid {field}") from exc
    if _encode(decoded) != value:
        raise SignalSpqrReferenceError(f"native SPQR returned non-canonical {field}")
    return decoded


def _default_binary() -> Path | None:
    override = os.environ.get("QORVEX_SIGNAL_SPQR_BINARY")
    if override:
        return Path(override).expanduser()
    filename = (
        "qorvex-signal-spqr-reference.exe"
        if os.name == "nt"
        else "qorvex-signal-spqr-reference"
    )
    candidates = (
        Path(__file__).parent / "bin" / filename,
        Path(__file__).parent.parent
        / "native"
        / "signal-spqr-reference"
        / "target"
        / "release"
        / filename,
    )
    return next((candidate for candidate in candidates if candidate.is_file()), None)



class SignalSpqrReference:
    """Calls the pinned Signal SPQR crate through a reusable native worker.

    Each instance owns one native process. Calls are serialized per instance;
    no ratchet state is retained by Rust between requests. Every request still
    supplies the opaque state, and every response returns its updated state.
    """

    profile = PROFILE
    upstream_version = UPSTREAM_VERSION
    upstream_commit = UPSTREAM_COMMIT
    _MAX_RESPONSE = 32 * 1024 * 1024

    def __init__(
        self,
        binary_path: str | Path | None = None,
        timeout: float = 30.0,
        *,
        persistent: bool = True,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if type(persistent) is not bool:
            raise TypeError("persistent must be a bool")
        resolved = Path(binary_path).expanduser() if binary_path else _default_binary()
        if resolved is None:
            raise FileNotFoundError(
                "Signal SPQR reference binary was not found. Build "
                "native/signal-spqr-reference or set QORVEX_SIGNAL_SPQR_BINARY."
            )
        if not resolved.is_file():
            raise FileNotFoundError(f"Signal SPQR binary does not exist: {resolved}")
        self.binary_path = resolved.resolve()
        self.timeout = timeout
        self.persistent = persistent
        self._lock = threading.RLock()
        self._worker: subprocess.Popen[bytes] | None = None
        self._responses: queue.Queue[bytes | Exception | None] | None = None
        self._reader: threading.Thread | None = None
        self._restart_failures = 0
        self._restart_total = 0
        self._restart_after = 0.0
        self._restart_backoff_base = 0.05
        self._restart_backoff_cap = 2.0
        atexit.register(self.close)

    @property
    def process_id(self) -> int | None:
        """PID of the live persistent worker, or None when it is not running."""
        worker = self._worker
        if worker is None or worker.poll() is not None:
            return None
        return worker.pid

    def _record_worker_failure(self) -> None:
        self._restart_failures += 1
        self._restart_total += 1
        exponent = min(self._restart_failures - 1, 8)
        delay = min(
            self._restart_backoff_cap,
            self._restart_backoff_base * (2**exponent),
        )
        self._restart_after = time.monotonic() + delay

    @property
    def restart_stats(self) -> dict[str, int | float]:
        remaining = max(0.0, self._restart_after - time.monotonic())
        return {
            "consecutive_failures": self._restart_failures,
            "total_restarts": self._restart_total,
            "backoff_remaining_ms": round(remaining * 1000, 2),
        }

    def _start_worker(self) -> subprocess.Popen[bytes]:
        if self._worker is not None:
            if self._worker.poll() is None:
                return self._worker
            self._record_worker_failure()
            self._stop_worker()
        delay = self._restart_after - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        try:
            worker = subprocess.Popen(
                [str(self.binary_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
            )
        except OSError as exc:
            raise SignalSpqrReferenceError(
                "could not start the persistent reference SPQR worker"
            ) from exc
        if worker.stdin is None or worker.stdout is None:
            worker.kill()
            raise SignalSpqrReferenceError("native SPQR worker pipes were not created")
        responses: queue.Queue[bytes | Exception | None] = queue.Queue(maxsize=1)
        self._worker = worker
        self._responses = responses
        self._reader = threading.Thread(
            target=self._read_worker_output,
            args=(worker.stdout, responses),
            name="qorvex-spqr-stdout",
            daemon=True,
        )
        self._reader.start()
        return worker

    @classmethod
    def _read_worker_output(
        cls,
        stream: Any,
        responses: queue.Queue[bytes | Exception | None],
    ) -> None:
        try:
            while True:
                line = stream.readline(cls._MAX_RESPONSE + 1)
                if not line:
                    responses.put(None)
                    return
                if len(line) > cls._MAX_RESPONSE:
                    responses.put(
                        SignalSpqrReferenceError(
                            "persistent SPQR worker response exceeded the size limit"
                        )
                    )
                    return
                responses.put(line)
        except (OSError, ValueError) as exc:
            responses.put(exc)

    def _stop_worker(self) -> None:
        worker = self._worker
        self._worker = None
        self._responses = None
        self._reader = None
        if worker is None:
            return
        if worker.poll() is None:
            worker.terminate()
            try:
                worker.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait(timeout=1.0)
        for pipe in (worker.stdin, worker.stdout):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    def close(self) -> None:
        """Stop this instance's native worker; safe to call more than once."""
        with self._lock:
            self._stop_worker()
        atexit.unregister(self.close)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    @staticmethod
    def _decode_response(raw: bytes) -> dict[str, Any]:
        try:
            response = json.loads(raw.decode("utf-8").strip())
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SignalSpqrReferenceError(
                "reference SPQR returned invalid JSON"
            ) from exc
        if not isinstance(response, dict):
            raise SignalSpqrReferenceError("reference SPQR response must be an object")
        return response

    def _call_once(self, encoded: bytes) -> dict[str, Any]:
        try:
            completed = subprocess.run(
                [str(self.binary_path)],
                input=encoded + b"\n",
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SignalSpqrReferenceError("reference SPQR operation timed out") from exc
        except OSError as exc:
            raise SignalSpqrReferenceError(
                "could not start the reference SPQR process"
            ) from exc
        response = self._decode_response(completed.stdout)
        if completed.returncode != 0 and "error" not in response:
            raise SignalSpqrReferenceError(
                completed.stderr.decode("utf-8", errors="replace")[-1000:]
                or "unknown native SPQR failure"
            )
        return response

    def _call_persistent(self, encoded: bytes) -> dict[str, Any]:
        with self._lock:
            worker = self._start_worker()
            responses = self._responses
            if worker.stdin is None or responses is None:
                self._stop_worker()
                raise SignalSpqrReferenceError("persistent SPQR worker is unavailable")
            try:
                worker.stdin.write(encoded + b"\n")
                worker.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                self._record_worker_failure()
                self._stop_worker()
                raise SignalSpqrReferenceError(
                    "persistent SPQR worker exited while sending a request"
                ) from exc
            try:
                raw = responses.get(timeout=self.timeout)
            except queue.Empty as exc:
                self._record_worker_failure()
                self._stop_worker()
                raise SignalSpqrReferenceError(
                    "persistent SPQR worker operation timed out"
                ) from exc
            if raw is None:
                self._record_worker_failure()
                self._stop_worker()
                raise SignalSpqrReferenceError(
                    "persistent SPQR worker exited without a response"
                )
            if isinstance(raw, BaseException):
                self._record_worker_failure()
                self._stop_worker()
                raise SignalSpqrReferenceError(
                    f"persistent SPQR worker output failed: {raw}"
                ) from raw
            response = self._decode_response(raw)
            self._restart_failures = 0
            self._restart_after = 0.0
            return response

    def _call(self, request: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(
            request, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        response = (
            self._call_persistent(encoded)
            if self.persistent
            else self._call_once(encoded)
        )
        if "error" in response:
            raise SignalSpqrReferenceError(str(response["error"]))
        if response.get("profile") != PROFILE:
            raise SignalSpqrReferenceError("reference SPQR profile identifier mismatch")
        if response.get("upstream_version") != UPSTREAM_VERSION:
            raise SignalSpqrReferenceError("reference SPQR upstream version mismatch")
        if response.get("upstream_commit") != UPSTREAM_COMMIT:
            raise SignalSpqrReferenceError("reference SPQR upstream commit mismatch")
        _decode(response.get("state"), "serialized state")
        return response

    @staticmethod
    def _key(response: dict[str, Any]) -> bytes | None:
        encoded = response.get("key")
        if encoded is None:
            return None
        key = _decode(encoded, "message key")
        if len(key) != 32:
            raise SignalSpqrReferenceError(
                "reference SPQR message key must be exactly 32 bytes"
            )
        return key

    def initialize(self, shared_secret: bytes, role: str) -> str:
        if not isinstance(shared_secret, bytes) or len(shared_secret) != 32:
            raise ValueError("SPQR initial shared secret must be exactly 32 bytes")
        if role not in {"A2B", "B2A"}:
            raise ValueError("role must be 'A2B' or 'B2A'")
        response = self._call(
            {
                "operation": "initialize",
                "shared_secret": _encode(shared_secret),
                "role": role,
            }
        )
        return response["state"]

    def send(self, state: str) -> tuple[bytes, bytes | None, str]:
        if not isinstance(state, str):
            raise TypeError("SPQR state must be a base64url string")
        _decode(state, "serialized state")
        response = self._call({"operation": "send", "state": state})
        message = _decode(response.get("message"), "wire message")
        key = self._key(response)
        return message, key, response["state"]

    def receive(self, state: str, message: bytes) -> tuple[bytes | None, str]:
        if not isinstance(state, str):
            raise TypeError("SPQR state must be a base64url string")
        _decode(state, "serialized state")
        if not isinstance(message, bytes) or not message:
            raise TypeError("SPQR wire message must be non-empty bytes")
        response = self._call(
            {
                "operation": "receive",
                "state": state,
                "message": _encode(message),
            }
        )
        return self._key(response), response["state"]

