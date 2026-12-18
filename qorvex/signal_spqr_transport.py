"""Length-prefixed TCP/TLS transport for SIGNAL-SPQR-REFERENCE-1 sessions."""
from __future__ import annotations

import socket
import ssl
import struct
import threading
from typing import Self

from .signal_spqr_session import (
    SignalSpqrReceived,
    SignalSpqrSession,
)

_MAX_FRAME_BYTES = 16 * 1024 * 1024


class SignalSpqrTransportError(ConnectionError):
    """A reference-SPQR transport frame could not be sent or received."""


def _receive_exact(connection: socket.socket | ssl.SSLSocket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        block = connection.recv(size - len(data))
        if not block:
            raise SignalSpqrTransportError("peer closed the connection mid-frame")
        data.extend(block)
    return bytes(data)


class SignalSpqrTcpChannel:
    """Persistent framed channel for encrypted reference-SPQR session envelopes.

    The channel does not silently delete messages from the session outbox. Call
    acknowledge_outgoing only after an authenticated application-level delivery
    confirmation. If sendall fails, retransmit the same stored envelope.
    """

    def __init__(
        self,
        connection: socket.socket | ssl.SSLSocket,
        session: SignalSpqrSession,
        session_id: str,
        *,
        associated_data: bytes = b"",
        timeout: float = 30.0,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if not isinstance(associated_data, bytes):
            raise TypeError("associated_data must be bytes")
        self.connection = connection
        self.session = session
        self.session_id = session_id
        self.associated_data = associated_data
        self.connection.settimeout(timeout)
        self._send_lock = threading.Lock()
        self._receive_lock = threading.Lock()
        self._closed = False

    def _send_wire(self, wire: bytes) -> None:
        if self._closed:
            raise SignalSpqrTransportError("channel is closed")
        if not wire or len(wire) > _MAX_FRAME_BYTES:
            raise SignalSpqrTransportError("frame length is outside the allowed range")
        frame = struct.pack("!I", len(wire)) + wire
        try:
            with self._send_lock:
                self.connection.sendall(frame)
        except OSError as exc:
            raise SignalSpqrTransportError("failed to send reference-SPQR frame") from exc

    def send(self, plaintext: bytes) -> str:
        """Persist, encrypt and send one message; returns its retransmission ID."""
        outbound = self.session.send(
            self.session_id, plaintext, associated_data=self.associated_data
        )
        self._send_wire(outbound.wire)
        return outbound.message_id

    def send_pending(self, message_id: str) -> None:
        """Retransmit the exact previously stored envelope without advancing SPQR."""
        self._send_wire(self.session.retransmit(self.session_id, message_id))

    def receive(self) -> SignalSpqrReceived:
        if self._closed:
            raise SignalSpqrTransportError("channel is closed")
        try:
            with self._receive_lock:
                length = struct.unpack(
                    "!I", _receive_exact(self.connection, 4)
                )[0]
                if not 1 <= length <= _MAX_FRAME_BYTES:
                    raise SignalSpqrTransportError("frame length is outside the limit")
                wire = _receive_exact(self.connection, length)
        except SignalSpqrTransportError:
            raise
        except OSError as exc:
            raise SignalSpqrTransportError("failed to receive reference-SPQR frame") from exc
        return self.session.receive(
            self.session_id, wire, associated_data=self.associated_data
        )

    def acknowledge(self, message_id: str) -> None:
        """Remove a pending envelope after authenticated peer delivery confirmation."""
        self.session.acknowledge_outgoing(self.session_id, message_id)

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


def connect_signal_spqr(
    host: str,
    port: int,
    session: SignalSpqrSession,
    session_id: str,
    *,
    associated_data: bytes = b"",
    timeout: float = 30.0,
    tls_context: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
) -> SignalSpqrTcpChannel:
    """Connect to a peer, optionally wrapping the socket in client-side TLS."""
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        connection = (
            tls_context.wrap_socket(raw, server_hostname=server_hostname or host)
            if tls_context is not None
            else raw
        )
        return SignalSpqrTcpChannel(
            connection,
            session,
            session_id,
            associated_data=associated_data,
            timeout=timeout,
        )
    except Exception:
        raw.close()
        raise


def accept_signal_spqr(
    listener: socket.socket,
    session: SignalSpqrSession,
    session_id: str,
    *,
    associated_data: bytes = b"",
    timeout: float = 30.0,
    tls_context: ssl.SSLContext | None = None,
) -> SignalSpqrTcpChannel:
    """Accept one peer and optionally wrap the socket in server-side TLS."""
    listener.settimeout(timeout)
    try:
        raw, _address = listener.accept()
    except OSError as exc:
        raise SignalSpqrTransportError("no reference-SPQR TCP connection received") from exc
    try:
        connection = (
            tls_context.wrap_socket(raw, server_side=True)
            if tls_context is not None
            else raw
        )
        return SignalSpqrTcpChannel(
            connection,
            session,
            session_id,
            associated_data=associated_data,
            timeout=timeout,
        )
    except Exception:
        raw.close()
        raise


