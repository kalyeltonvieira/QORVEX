from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from qorvex.signal_spqr import SignalSpqrReference
from qorvex.signal_spqr_pool import SignalSpqrPool

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "fuzz/regressions/native-rust/manifest.json"
BINARY = ROOT / "native/signal-spqr-reference/target/release/qorvex-signal-spqr-reference.exe"
if os.name != "nt":
    BINARY = BINARY.with_suffix("")

def decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

def execute(engine, request: dict):
    try:
        op = request["operation"]
        if op == "initialize":
            state = engine.initialize(decode(request["shared_secret"]), request["role"])
            return ("ok", op, len(state))
        if op == "send":
            message, key, state = engine.send(request["state"])
            return ("ok", op, len(message), key is None, len(state))
        if op == "receive":
            key, state = engine.receive(request["state"], decode(request["message"]))
            return ("ok", op, key.hex() if key is not None else None, state)
        raise AssertionError(f"unsupported regression op {op}")
    except Exception as exc:  # noqa: BLE001 - compare all rejected input classes across engines
        return ("error", type(exc).__name__, str(exc))

@pytest.mark.skipif(not BINARY.is_file(), reason="release reference binary not built")
def test_minimized_cases_agree_across_one_shot_persistent_and_pool():
    if not MANIFEST.is_file():
        pytest.skip("minimized corpus manifest not generated")
    cases = json.loads(MANIFEST.read_text(encoding="utf-8")).get("cases", [])
    assert cases
    with (
        SignalSpqrReference(binary_path=BINARY, persistent=False) as one_shot,
        SignalSpqrReference(binary_path=BINARY, persistent=True) as persistent,
        SignalSpqrPool(max_workers=1, binary_path=BINARY, max_pending=4) as pool,
    ):
        for case in cases:
            request = case["request"]
            results = [execute(one_shot, request), execute(persistent, request), execute(pool, request)]
            assert results[0] == results[1] == results[2], case["id"]
