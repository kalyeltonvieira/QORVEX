"""Length-prefixed TCP transport for QORVEX signed/encrypted message bytes.

Payload security is provided by QORVEX-MSG-1. TCP exposes network metadata and
does not provide a delivery receipt; use an authenticated transport separately
when deployment policy requires hiding peer/network metadata.
"""
from __future__ import annotations

import socket
import struct

from .messaging import QorvexMessenger, ReceivedMessage

_MAX_FRAME_BYTES = 16 * 1024 * 1024
_LENGTH_BYTES = 4


class TcpTransportError(ConnectionError):
    """A QORVEX TCP frame could not be sent or received."""


def create_listener(host: str = "0.0.0.0", port: int = 8765, backlog: int = 8) -> socket.socket:
    if not (0 <= port <= 65535):
        raise ValueError("port must be between 0 and 65535")
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind((host, port))
        listener.listen(backlog)
        return listener
    except Exception:
        listener.close()
        raise


def _receive_exact(connection: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        block = connection.recv(size - len(chunks))
        if not block:
            raise TcpTransportError("connection closed before complete QORVEX frame")
        chunks.extend(block)
    return bytes(chunks)


def send_once(host: str, port: int, wire_message: bytes, timeout: float = 10.0) -> int:
    """Send one QORVEX wire message. Returns bytes sent; no receipt is implied."""
    if not isinstance(wire_message, bytes) or not wire_message or len(wire_message) > _MAX_FRAME_BYTES:
        raise ValueError("wire_message must contain 1 byte to 16 MiB")
    frame = struct.pack("!I", len(wire_message)) + wire_message
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            connection.sendall(frame)
    except OSError as exc:
        raise TcpTransportError("could not send QORVEX TCP frame") from exc
    return len(wire_message)


def receive_once(
    listener: socket.socket,
    messenger: QorvexMessenger,
    recipient_key_id: str,
    expected_context: bytes,
    timeout: float = 30.0,
) -> ReceivedMessage:
    """Accept one length-prefixed frame and pass it through all QORVEX checks."""
    listener.settimeout(timeout)
    try:
        connection, _address = listener.accept()
    except OSError as exc:
        raise TcpTransportError("no QORVEX TCP connection received") from exc
    with connection:
        connection.settimeout(timeout)
        try:
            length = struct.unpack("!I", _receive_exact(connection, _LENGTH_BYTES))[0]
            if not (1 <= length <= _MAX_FRAME_BYTES):
                raise TcpTransportError("QORVEX frame length is outside the allowed range")
            wire = _receive_exact(connection, length)
        except OSError as exc:
            raise TcpTransportError("failed to read QORVEX TCP frame") from exc
    return messenger.receive_message(wire, recipient_key_id, expected_context)


def receive_bytes_once(listener: socket.socket, timeout: float = 30.0) -> bytes:
    """Accept one frame and return raw bytes for any QORVEX protocol decoder."""
    listener.settimeout(timeout)
    try:
        connection, _address = listener.accept()
    except OSError as exc:
        raise TcpTransportError("no QORVEX TCP connection received") from exc
    with connection:
        connection.settimeout(timeout)
        try:
            length = struct.unpack("!I", _receive_exact(connection, _LENGTH_BYTES))[0]
            if not (1 <= length <= _MAX_FRAME_BYTES):
                raise TcpTransportError("QORVEX frame length is outside the allowed range")
            return _receive_exact(connection, length)
        except OSError as exc:
            raise TcpTransportError("failed to read QORVEX TCP frame") from exc
