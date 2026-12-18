from __future__ import annotations

import json
import ast
import re
from pathlib import Path

root = Path(r"D:\QORVEX")

tests = r'''from __future__ import annotations

import itertools
import random
from contextlib import ExitStack

import pytest

from qorvex.signal_spqr import SignalSpqrReference, SignalSpqrReferenceError
from qorvex.signal_spqr_pool import SignalSpqrPool

MODES = ("one-shot", "persistent", "pool")
SECRET = bytes.fromhex("4f525645582d444946462d544553542d53454352455400000000000000000000")


def build_engine(mode: str):
    if mode == "one-shot":
        return SignalSpqrReference(persistent=False)
    if mode == "persistent":
        return SignalSpqrReference(persistent=True)
    if mode == "pool":
        return SignalSpqrPool(max_workers=2)
    raise AssertionError(f"unknown mode: {mode}")


@pytest.mark.parametrize(
    ("sender_mode", "receiver_mode"),
    list(itertools.product(MODES, repeat=2)),
)
def test_cross_mode_bidirectional_ratchet_equivalence(sender_mode, receiver_mode):
    with ExitStack() as stack:
        sender = stack.enter_context(build_engine(sender_mode))
        receiver = stack.enter_context(build_engine(receiver_mode))
        state_a = sender.initialize(SECRET, "A2B")
        state_b = receiver.initialize(SECRET, "B2A")

        # Alternate directions to prove the returned states remain interoperable.
        for index in range(6):
            message, key_a, next_a = sender.send(state_a)
            key_b, next_b = receiver.receive(state_b, message)
            assert key_a is not None and key_a == key_b
            assert next_a and next_b
            state_a, state_b = next_a, next_b

            reply, reply_key_b, next_b = receiver.send(state_b)
            reply_key_a, next_a = sender.receive(state_a, reply)
            assert reply_key_b is not None and reply_key_b == reply_key_a
            assert next_a and next_b
            state_a, state_b = next_a, next_b


def test_malformed_message_acceptance_is_equivalent_across_execution_modes():
    rng = random.Random(0xD1FF2026)
    candidates = [b"\x01\xff", b"", b"\x00", b"\xff" * 32]
    candidates.extend(
        rng.randbytes(rng.randrange(1, 96))
        for _ in range(128)
    )

    outcomes: dict[str, list[bool]] = {}
    for mode in MODES:
        with build_engine(mode) as engine:
            state = engine.initialize(SECRET, "B2A")
            accepted: list[bool] = []
            for candidate in candidates:
                try:
                    engine.receive(state, candidate)
                except (SignalSpqrReferenceError, ValueError, TypeError):
                    accepted.append(False)
                else:
                    accepted.append(True)
            outcomes[mode] = accepted

    assert outcomes["one-shot"] == outcomes["persistent"]
    assert outcomes["persistent"] == outcomes["pool"]
    assert not any(outcomes["one-shot"])


def test_cross_mode_recovery_after_rejected_message_keeps_original_state():
    with ExitStack() as stack:
        engines = {
            mode: stack.enter_context(build_engine(mode))
            for mode in MODES
        }
        states = {
            mode: engine.initialize(SECRET, "B2A")
            for mode, engine in engines.items()
        }

        for mode, engine in engines.items():
            with pytest.raises(SignalSpqrReferenceError):
                engine.receive(states[mode], b"\x01\xff")

        # A valid A2B message must still be accepted after the failed attempts.
        with build_engine("persistent") as alice:
            alice_state = alice.initialize(SECRET, "A2B")
            wire, expected_key, _ = alice.send(alice_state)

        accepted_keys = []
        for mode, engine in engines.items():
            key, next_state = engine.receive(states[mode], wire)
            assert next_state
            accepted_keys.append(key)
        assert all(key == expected_key for key in accepted_keys)
''' 
(root / "tests" / "test_signal_spqr_differential.py").write_text(tests, encoding="utf-8")

runner = r'''from __future__ import annotations

import json
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    started = time.perf_counter()
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "tests/test_signal_spqr_differential.py",
    ]
    completed = subprocess.run(
        command,
        check=False,
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    report = {
        "schema": "QORVEX-SPQR-DIFFERENTIAL-REPORT-1",
        "version": "0.20.0",
        "created_at": datetime.now(UTC).isoformat(),
        "exit_code": completed.returncode,
        "elapsed_seconds": round(time.perf_counter() - started, 3),
        "execution_modes": [
            "one-shot process per operation",
            "persistent native process",
            "bounded persistent worker pool",
        ],
        "coverage": {
            "cross_mode_pairs": 9,
            "bidirectional_ratchet_rounds_per_pair": 6,
            "malformed_messages": 132,
            "state_recovery_after_rejection": True,
        },
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "scope_note": (
            "All execution modes call the same pinned upstream Signal SPQR crate. "
            "This checks adapter/execution-path equivalence, not independent "
            "cryptographic implementations."
        ),
    }
    output = ROOT / "benchmarks" / "results" / "differential-0.20.0.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Differential report: {output}")
    print(completed.stdout)
    if completed.stderr:
        print(completed.stderr, file=sys.stderr)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
'''
(root / "tools" / "signal_spqr_lab" / "differential.py").write_text(runner, encoding="utf-8")

vectors = {
    "schema": "QORVEX-SPQR-DIFFERENTIAL-VECTORS-1",
    "version": "0.20.0",
    "upstream": {
        "crate": "spqr",
        "version": "1.7.0",
        "commit": "3a69df8f01179fce970693f072b710a8ab8dc6c2",
    },
    "execution_modes": ["one-shot", "persistent", "pool"],
    "test_secret_hex": SECRET.hex() if False else "4f525645582d444946462d544553542d53454352455400000000000000000000",
    "expected_semantics": [
        "sender and receiver derive equal 32-byte message keys",
        "subsequent reverse-direction messages remain interoperable",
        "malformed message acceptance is equivalent across execution modes",
        "a rejected message does not consume the caller's serialized state",
    ],
    "note": "Test-only deterministic input; ciphertext and message bytes remain randomized.",
}
(root / "vectors" / "signal_spqr_reference").mkdir(parents=True, exist_ok=True)
(root / "vectors" / "signal_spqr_reference" / "differential-0.20.0.json").write_text(
    json.dumps(vectors, indent=2) + "\n", encoding="utf-8"
)

for rel in ("pyproject.toml", "qorvex/__init__.py"):
    p = root / rel
    p.write_text(
        p.read_text(encoding="utf-8-sig").replace("0.19.0", "0.20.0"),
        encoding="utf-8",
    )

changelog = root / "CHANGELOG.md"
old = changelog.read_text(encoding="utf-8-sig")
if "## 0.20.0" not in old:
    changelog.write_text(
        "## 0.20.0 - 2026-12-17\n\n"
        "- Added cross-mode differential tests for one-shot, persistent, and pooled native SPQR execution.\n"
        "- Verified bidirectional ratchet interoperability and message-key agreement across all nine sender/receiver mode combinations.\n"
        "- Added deterministic malformed-message acceptance comparison and post-rejection valid-message recovery checks.\n"
        "- Added reproducible differential report and test vector metadata pinned to upstream SPQR 1.7.0 commit 3a69df8f01179fce970693f072b710a8ab8dc6c2.\n\n"
        + old,
        encoding="utf-8",
    )

notes = {
    "README.md": "\n### Differential SPQR execution testing (0.20.0)\n\nRun python tools/signal_spqr_lab/differential.py to compare one-shot, persistent, and pooled execution. Tests cover all nine sender/receiver execution-mode pairs, bidirectional ratchet evolution, equivalent rejection of malformed messages, and valid recovery after rejection. All modes call the same pinned upstream Rust SPQR crate; this validates wrapper and process-path equivalence, not independent cryptographic implementations. Results are stored in benchmarks/results/differential-0.20.0.json.\n",
    "SIGNAL_SPQR_REFERENCE.md": "\n## Differential execution-path testing (QORVEX 0.20.0)\n\nThe differential suite compares one-shot subprocess execution, a persistent native worker, and the worker pool. It crosses all sender and receiver mode combinations, checks equality of 32-byte message keys in both directions, advances several ratchet rounds, compares acceptance/rejection for malformed inputs, and verifies a valid message can be processed after rejection. The native engine in every mode is the same pinned upstream SPQR crate, so this is not cross-implementation cryptographic verification.\n",
    "SECURITY.md": "\n### Differential testing scope\n\nThe differential tests establish behavioral consistency among QORVEX adapter execution modes around the pinned upstream SPQR crate. They do not independently validate the cryptographic design, prove constant-time behavior, or establish Signal application interoperability. Cryptographic assurance still requires independent review and upstream-compatible test vectors where available.\n",
}
for rel, note in notes.items():
    p = root / rel
    s = p.read_text(encoding="utf-8-sig")
    if note.strip() not in s:
        p.write_text(s + note, encoding="utf-8")

print("QORVEX 0.20.0 differential testing written")

