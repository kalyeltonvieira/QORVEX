"""Session-context helpers; not a ratchet or replay-prevention system."""
import secrets

_PREFIX = b"QORVEX/session/v1\x00"

def new_session_context(application_id: bytes) -> bytes:
    if not isinstance(application_id, bytes) or not application_id or len(application_id) > 128:
        raise ValueError("application_id must contain 1-128 bytes")
    session_id = secrets.token_bytes(32)
    return _PREFIX + len(application_id).to_bytes(2, "big") + application_id + session_id
