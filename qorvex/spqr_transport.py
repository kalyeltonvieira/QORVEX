"""Persistent TCP/TLS transport for QORVEX-SPQR encrypted messages.

The transport carries opaque SPQR wire messages. Session bootstrap and peer
identity authentication remain application responsibilities.
"""
from __future__ import annotations

import socket
import ssl
import struct
from typing import Self

from .spqr import QorvexSparseRatchet, SparseRatchetMessage

_MAX_FRAME_BYTES = 16 * 1024 * 1024
_LENGTH_BYTES = 4


class SpqrTransportError(ConnectionError):
    """A persistent SPQR TCP frame could not be sent or received."""


def _receive_exact(connection: socket.socket | ssl.SSLSocket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        block = connection.recv(size - len(chunks))
        if not block:
            raise SpqrTransportError("peer closed the connection mid-frame")
        chunks.extend(block)
    return bytes(chunks)


class SpqrTcpChannel:
    """A persistent, length-prefixed channel carrying SPQR-encrypted messages.

    Pass an already authenticated TLS socket or use connect_spqr/accept_spqr
    with an SSLContext. Without TLS, payloads remain SPQR-encrypted, but network
    metadata is visible and the initial shared secret must be authenticated
    out-of-band.
    """

    def __init__(
        self,
        connection: socket.socket | ssl.SSLSocket,
        ratchet: QorvexSparseRatchet,
        session_id: str,
        associated_data: bytes = b"",
        timeout: float = 30.0,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if not isinstance(associated_data, bytes):
            raise TypeError("associated_data must be bytes")
        self.connection = connection
        self.ratchet = ratchet
        self.session_id = session_id
        self.associated_data = associated_data
        self.connection.settimeout(timeout)
        self._closed = False

    def send(self, plaintext: bytes) -> int:
        if self._closed:
            raise SpqrTransportError("channel is closed")
        wire = self.ratchet.encrypt(
            self.session_id, plaintext, associated_data=self.associated_data
        )
        if not wire or len(wire) > _MAX_FRAME_BYTES:
            raise SpqrTransportError("SPQR wire message exceeds the frame limit")
        frame = struct.pack("!I", len(wire)) + wire
        try:
            self.connection.sendall(frame)
        except OSError as exc:
            raise SpqrTransportError("failed to send SPQR frame") from exc
        return len(wire)

    def receive(self) -> SparseRatchetMessage:
        if self._closed:
            raise SpqrTransportError("channel is closed")
        try:
            length = struct.unpack(
                "!I", _receive_exact(self.connection, _LENGTH_BYTES)
            )[0]
            if not 1 <= length <= _MAX_FRAME_BYTES:
                raise SpqrTransportError("SPQR frame length is outside the limit")
            wire = _receive_exact(self.connection, length)
        except SpqrTransportError:
            raise
        except OSError as exc:
            raise SpqrTransportError("failed to receive SPQR frame") from exc
        return self.ratchet.decrypt(
            self.session_id, wire, associated_data=self.associated_data
        )

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.connection.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def connect_spqr(
    host: str,
    port: int,
    ratchet: QorvexSparseRatchet,
    session_id: str,
    associated_data: bytes = b"",
    timeout: float = 30.0,
    tls_context: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
) -> SpqrTcpChannel:
    """Connect to a SPQR peer. TLS is enabled when tls_context is supplied."""
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        connection = (
            tls_context.wrap_socket(
                raw, server_hostname=server_hostname or host
            )
            if tls_context is not None
            else raw
        )
        return SpqrTcpChannel(
            connection, ratchet, session_id, associated_data, timeout
        )
    except Exception:
        raw.close()
        raise


def accept_spqr(
    listener: socket.socket,
    ratchet: QorvexSparseRatchet,
    session_id: str,
    associated_data: bytes = b"",
    timeout: float = 30.0,
    tls_context: ssl.SSLContext | None = None,
) -> SpqrTcpChannel:
    """Accept one peer and optionally wrap the connection in server-side TLS."""
    listener.settimeout(timeout)
    try:
        raw, _address = listener.accept()
    except OSError as exc:
        raise SpqrTransportError("no SPQR TCP connection received") from exc
    try:
        connection = (
            tls_context.wrap_socket(raw, server_side=True)
            if tls_context is not None
            else raw
        )
        return SpqrTcpChannel(
            connection, ratchet, session_id, associated_data, timeout
        )
    except Exception:
        raw.close()
        raise

