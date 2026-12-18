"""JSON-lines endpoint process used only by the QORVEX SPQR fault-injection lab."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from qorvex.forward import EncryptedSessionStore
from qorvex.signal_spqr_session import (
    SignalSpqrReplayError,
    SignalSpqrSession,
    SignalSpqrSessionError,
)

_STORAGE_PREFIX = "@SIGNAL-SPQR-REFERENCE@:"
_MAX_LINE = 24 * 1024 * 1024


def _decode(value: Any, name: str) -> bytes:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be base64url text")
    raw = value.encode("ascii")
    decoded = base64.urlsafe_b64decode(raw + b"=" * (-len(raw) % 4))
    canonical = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if canonical != value:
        raise ValueError(f"{name} is not canonical base64url")
    return decoded


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _response(value: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _handle(session: SignalSpqrSession, store: EncryptedSessionStore, request: dict[str, Any]) -> bool:
    operation = request.get("op")
    session_id = request.get("session_id")
    if operation == "init":
        session.create(
            session_id,
            _decode(request.get("secret"), "secret"),
            request.get("role"),
        )
        _response({"ok": True})
    elif operation == "send":
        outbound = session.send(
            session_id,
            _decode(request.get("plaintext"), "plaintext"),
            _decode(request.get("associated_data", ""), "associated_data"),
        )
        _response({"ok": True, "id": outbound.message_id, "wire": _encode(outbound.wire)})
    elif operation == "send_concurrent":
        values = request.get("messages")
        workers = request.get("workers", 4)
        if (
            not isinstance(values, list)
            or not values
            or len(values) > 64
            or type(workers) is not int
            or not 1 <= workers <= 32
        ):
            raise ValueError("send_concurrent requires 1-64 messages and 1-32 workers")
        decoded = [_decode(value, "plaintext") for value in values]
        associated_data = _decode(request.get("associated_data", ""), "associated_data")
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(session.send, session_id, payload, associated_data)
                for payload in decoded
            ]
            outbound = [future.result() for future in futures]
        _response({"ok": True, "messages": [
            {"id": item.message_id, "wire": _encode(item.wire)} for item in outbound
        ]})
    elif operation == "receive":
        try:
            received = session.receive(
                session_id,
                _decode(request.get("wire"), "wire"),
                _decode(request.get("associated_data", ""), "associated_data"),
            )
        except SignalSpqrReplayError as exc:
            _response({"ok": False, "error": "replay", "message": str(exc)})
        except SignalSpqrSessionError as exc:
            _response({"ok": False, "error": "rejected", "message": str(exc)})
        else:
            _response({
                "ok": True,
                "id": received.message_id,
                "plaintext": _encode(received.plaintext),
            })
    elif operation == "pending":
        messages = session.pending_outgoing(session_id)
        _response({"ok": True, "messages": [
            {"id": item.message_id, "wire": _encode(item.wire)} for item in messages
        ]})
    elif operation == "retransmit":
        wire = session.retransmit(session_id, request.get("id"))
        _response({"ok": True, "wire": _encode(wire)})
    elif operation == "ack":
        session.acknowledge_outgoing(session_id, request.get("id"))
        _response({"ok": True})
    elif operation == "snapshot":
        state = store.get(_STORAGE_PREFIX + session_id)
        canonical = json.dumps(
            state, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        _response({"ok": True, "digest": hashlib.sha256(canonical).hexdigest()})
    elif operation == "delete":
        session.delete(session_id)
        _response({"ok": True})
    elif operation == "shutdown":
        _response({"ok": True})
        return False
    else:
        raise ValueError("unsupported lab operation")
    return True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--database", required=True)
    args = parser.parse_args()
    password = os.environ.get("QORVEX_SIGNAL_SPQR_LAB_PASSWORD")
    if not password:
        raise RuntimeError("lab storage password is missing")
    store = EncryptedSessionStore(Path(args.database), password.encode("utf-8"))
    session = SignalSpqrSession(store)

    for line in sys.stdin:
        if len(line) > _MAX_LINE:
            _response({"ok": False, "error": "input_too_large"})
            return 2
        try:
            request = json.loads(line)
            if not isinstance(request, dict):
                raise TypeError("request must be a JSON object")
            if not _handle(session, store, request):
                return 0
        except (ValueError, TypeError, KeyError, RuntimeError, OSError) as exc:
            _response({"ok": False, "error": type(exc).__name__, "message": str(exc)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())




