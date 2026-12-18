from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

from qorvex.signal_spqr import PROFILE, SignalSpqrReference, SignalSpqrReferenceError
from qorvex.signal_spqr_session import (
    SignalSpqrSessionError,
    _b64e,
    _canonical,
    _message_id,
    _parse_envelope,
)

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "fuzz" / "corpus" / "signal_spqr"
ENVELOPES, NATIVE = CORPUS / "envelopes", CORPUS / "native-messages"
ARTIFACTS, RESULTS = ROOT / "fuzz" / "artifacts" / "signal_spqr", ROOT / "fuzz" / "results"
SESSION_ID = "fuzzsess_0001"
TARGET_FILES = {"signal_spqr.py", "signal_spqr_session.py"}

class LineCoverage:
    """Collect Python source lines reached in the SPQR adapter/parser."""
    def __init__(self):
        self.lines, self.previous = set(), None
    def _trace(self, frame, event, arg):
        if event == "line" and Path(frame.f_code.co_filename).name in TARGET_FILES:
            self.lines.add((Path(frame.f_code.co_filename).name, frame.f_lineno))
        return self._trace
    def __enter__(self):
        self.previous = sys.gettrace()
        sys.settrace(self._trace)
        return self
    def __exit__(self, exc_type, exc, tb):
        sys.settrace(self.previous)

def make_envelope_seed(spqr_message: bytes = b"\x01\x02\x03") -> bytes:
    nonce, ciphertext = bytes(range(12)), bytes(range(16))
    mid = _message_id(SESSION_ID, spqr_message, nonce)
    return _canonical({"v": 1, "profile": PROFILE, "session_id": SESSION_ID,
                       "message_id": mid, "spqr": _b64e(spqr_message),
                       "nonce": _b64e(nonce), "ct": _b64e(ciphertext)})

def mutate(data: bytes, rng: random.Random, maximum: int = 65536) -> bytes:
    if not data:
        data = b"\x00"
    raw, op = bytearray(data), rng.randrange(7)
    if op == 0:
        for _ in range(rng.randint(1, min(4, len(raw)))):
            i = rng.randrange(len(raw)); raw[i] ^= 1 << rng.randrange(8)
    elif op == 1:
        raw[rng.randrange(len(raw))] = rng.randrange(256)
    elif op == 2 and len(raw) > 1:
        i = rng.randrange(len(raw)); del raw[i:i + rng.randint(1, min(16, len(raw)-i))]
    elif op == 3:
        i = rng.randrange(len(raw)+1); raw[i:i] = rng.randbytes(rng.randint(1, 8))
    elif op == 4:
        raw = raw[:rng.randrange(1, len(raw)+1)]
    elif op == 5:
        i = rng.randrange(len(raw)); chunk = raw[i:i+rng.randint(1, min(8, len(raw)-i))]

        pos = rng.randrange(len(raw)+1); raw[pos:pos] = chunk
    else:
        raw.extend(rng.randbytes(rng.randint(1, 8)))
    return bytes(raw[:maximum])

def files(directory: Path):
    directory.mkdir(parents=True, exist_ok=True)
    return sorted(p for p in directory.iterdir() if p.is_file())

def save(directory: Path, data: bytes):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / (hashlib.sha256(data).hexdigest() + ".bin")).write_bytes(data)

def parse_case(data: bytes):
    with LineCoverage() as cov:
        try:
            _, message, _, _ = _parse_envelope(data, SESSION_ID)
            result = "envelope-accepted"
        except SignalSpqrSessionError as exc:
            message, result = None, "envelope:" + str(exc)[:100]
    return cov.lines, message, result

def native_case(engine: SignalSpqrReference, state: str, data: bytes):
    with LineCoverage() as cov:
        try:
            engine.receive(state, data)
            result = "native-accepted"
        except SignalSpqrReferenceError as exc:
            result = "native-rejected:" + str(exc)[:100]
    return cov.lines, result

def run_campaign(iterations: int = 512, seed: int = 0x1120, max_input: int = 65536):
    if not 1 <= iterations <= 100000:
        raise ValueError("iterations must be between 1 and 100000")
    rng, env_seed = random.Random(seed), make_envelope_seed()
    save(ENVELOPES, env_seed)
    sender, receiver = SignalSpqrReference(persistent=True), SignalSpqrReference(persistent=True)
    try:
        shared = hashlib.sha256(b"QORVEX-1.12 deterministic fuzz bootstrap").digest()
        send_state, recv_state = sender.initialize(shared, "A2B"), receiver.initialize(shared, "B2A")
        valid_msg, expected_key, _ = sender.send(send_state)
        actual_key, _ = receiver.receive(recv_state, valid_msg)
        if expected_key != actual_key:
            raise RuntimeError("native seed interoperability check failed")
        save(NATIVE, valid_msg)
        coverage, outcomes, interesting, crashes = set(), Counter(), 0, 0
        started = time.perf_counter()
        for path in files(ENVELOPES):
            lines, msg, outcome = parse_case(path.read_bytes())
            coverage.update(lines); outcomes[outcome] += 1
            if msg:
                nl, no = native_case(receiver, recv_state, msg)
                coverage.update(nl); outcomes[no] += 1
        nl, no = native_case(receiver, recv_state, valid_msg)
        coverage.update(nl); outcomes[no] += 1
        for index in range(iterations):
            use_env = index % 2 == 0
            directory = ENVELOPES if use_env else NATIVE
            entries = files(directory)
            parent = rng.choice(entries)
            candidate = mutate(parent.read_bytes(), rng, max_input)
            try:
                if use_env:
                    lines, msg, outcome = parse_case(candidate); outcomes[outcome] += 1
                    novel = lines - coverage
                    if novel:
                        coverage.update(novel); save(ENVELOPES, candidate); interesting += 1
                    if msg:
                        nl, no = native_case(receiver, recv_state, msg); outcomes[no] += 1
                        novel = nl - coverage
                        if novel:
                            coverage.update(novel); save(NATIVE, msg); interesting += 1
                else:
                    lines, outcome = native_case(receiver, recv_state, candidate); outcomes[outcome] += 1
                    novel = lines - coverage
                    if novel:
                        coverage.update(novel); save(NATIVE, candidate); interesting += 1
            except Exception as exc:  # noqa: BLE001 - preserve unexpected fuzz failures as reproducible artifacts
                crashes += 1
                ARTIFACTS.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256(candidate).hexdigest()
                (ARTIFACTS / (digest + ".bin")).write_bytes(candidate)
                (ARTIFACTS / (digest + ".txt")).write_text(f"{type(exc).__name__}: {exc}", encoding="utf-8")
                outcomes["unexpected:" + type(exc).__name__] += 1
        elapsed = time.perf_counter() - started
        summary = {
            "version": "0.21.0", "phase": "1.12",
            "campaign": "coverage-guided SPQR adapter and envelope parser fuzzing",
            "seed": seed, "iterations": iterations, "elapsed_seconds": round(elapsed, 3),
            "executions_per_second": round(iterations / elapsed, 2) if elapsed else None,
            "unique_python_lines": len(coverage),
            "covered_lines": [{"file": f, "line": n} for f, n in sorted(coverage)],
            "interesting_inputs": interesting, "unexpected_exceptions": crashes,
            "envelope_corpus_entries": len(files(ENVELOPES)),
            "native_corpus_entries": len(files(NATIVE)),
            "outcomes": dict(sorted(outcomes.items())),
            "native_reference": {"crate": "SPQR 1.7.0", "commit": "3a69df8f01179fce970693f072b710a8ab8dc6c2",
                                 "validated_seed_message": True},
            "coverage_scope": "Python line coverage for qorvex/signal_spqr.py and qorvex/signal_spqr_session.py. Native Rust parsing was exercised through the real worker, but Rust compiler branch/edge coverage is not collected.",
            "limitations": ["Not LLVM/libFuzzer coverage of Rust internals.",
                            "All adapter modes use the same pinned upstream SPQR crate.",
                            "Fuzz results are not a cryptographic security audit."]
        }
        RESULTS.mkdir(parents=True, exist_ok=True)
        (RESULTS / "coverage-1.12.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return summary
    finally:
        sender.close(); receiver.close()

def main():
    parser = argparse.ArgumentParser(description="QORVEX Phase 1.12 coverage-guided fuzz campaign")
    parser.add_argument("--iterations", type=int, default=512)
    parser.add_argument("--seed", type=int, default=0x1120)
    parser.add_argument("--max-input", type=int, default=65536)
    args = parser.parse_args()
    print(json.dumps(run_campaign(args.iterations, args.seed, args.max_input), indent=2))

if __name__ == "__main__":
    main()

