"""Two-device QORVEX-SPQR TCP demonstration.

The same 32-byte QORVEX_SPQR_SECRET must be provisioned on both endpoints using
an authenticated channel. Each device uses its own local vault password.
"""
from __future__ import annotations

import argparse
import os
import ssl
from pathlib import Path

from qorvex.braid import BraidSckaProvider
from qorvex.forward import EncryptedSessionStore
from qorvex.spqr import QorvexSparseRatchet
from qorvex.spqr_transport import accept_spqr, connect_spqr
from qorvex.tcp import create_listener


def _required_environment(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"Set the environment variable {name} first.")
    return value


def _build_ratchet(args: argparse.Namespace) -> tuple[QorvexSparseRatchet, EncryptedSessionStore]:
    secret_hex = _required_environment("QORVEX_SPQR_SECRET")
    try:
        secret = bytes.fromhex(secret_hex)
    except ValueError as exc:
        raise SystemExit("QORVEX_SPQR_SECRET must be 64 hexadecimal characters.") from exc
    if len(secret) != 32:
        raise SystemExit("QORVEX_SPQR_SECRET must decode to exactly 32 bytes.")

    password = _required_environment("QORVEX_SPQR_STORE_PASSWORD").encode()
    if len(password) < 16:
        raise SystemExit("QORVEX_SPQR_STORE_PASSWORD must contain at least 16 bytes.")

    session_id = os.environ.get("QORVEX_SPQR_SESSION_ID", "qorvex-device-session-1")
    role = "B2A" if args.role == "server" else "A2B"
    root = Path(args.state_dir).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    store = EncryptedSessionStore(root / f"{args.role}-spqr.sqlite3", password)
    ratchet = QorvexSparseRatchet(store, BraidSckaProvider())
    try:
        store.get(session_id)
    except KeyError:
        ratchet.create(session_id, secret, role)
    return ratchet, store


def _tls_context(args: argparse.Namespace, parser: argparse.ArgumentParser) -> ssl.SSLContext | None:
    if args.role == "server":
        if bool(args.tls_cert) != bool(args.tls_key):
            parser.error("server TLS requires both --tls-cert and --tls-key")
        if not args.tls_cert:
            return None
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.tls_cert, args.tls_key)
        return context
    if args.tls_cert or args.tls_key:
        parser.error("--tls-cert/--tls-key are server-only options")
    if args.tls_ca:
        return ssl.create_default_context(cafile=args.tls_ca)
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("server", "client"))
    parser.add_argument("--host", default="127.0.0.1", help="server bind address or client destination")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--rounds", type=int, default=180)
    parser.add_argument("--state-dir", default=str(Path.home() / ".qorvex" / "spqr"))
    parser.add_argument("--tls-cert", help="server certificate PEM")
    parser.add_argument("--tls-key", help="server private key PEM")
    parser.add_argument("--tls-ca", help="client CA bundle for server certificate validation")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")

    ratchet, store = _build_ratchet(args)
    session_id = os.environ.get("QORVEX_SPQR_SESSION_ID", "qorvex-device-session-1")
    associated_data = b"QORVEX-SPQR-TCP-1:" + session_id.encode("ascii")
    tls_context = _tls_context(args, parser)

    if args.role == "server":
        listener = create_listener(args.host, args.port)
        print(f"Listening on {args.host}:{args.port}; waiting for the client...")
        try:
            with listener:
                channel = accept_spqr(
                    listener, ratchet, session_id, associated_data,
                    timeout=60.0, tls_context=tls_context
                )
                with channel:
                    for index in range(args.rounds):
                        incoming = channel.receive()
                        reply = b"ACK:" + incoming.plaintext
                        channel.send(reply)
                        if index % 20 == 0:
                            print(f"Received and answered {index + 1}/{args.rounds}")
        finally:
            listener.close()
    else:
        channel = connect_spqr(
            args.host, args.port, ratchet, session_id, associated_data,
            timeout=30.0, tls_context=tls_context, server_hostname=args.host
        )
        with channel:
            for index in range(args.rounds):
                payload = f"device-message-{index}".encode()
                channel.send(payload)
                reply = channel.receive().plaintext
                if reply != b"ACK:" + payload:
                    raise RuntimeError("peer returned an unexpected response")
                if index % 20 == 0:
                    print(f"Verified response {index + 1}/{args.rounds}")

    print("TCP/SPQR exchange completed.")
    print("Local SPQR epoch:", store.get(session_id)["epoch"])
    print("Encrypted SQLite session state: OK")


if __name__ == "__main__":
    main()

