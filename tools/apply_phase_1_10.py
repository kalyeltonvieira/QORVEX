from pathlib import Path
import re
import ast

root = Path(r"D:\QORVEX")

# --- Harden Rust line-oriented protocol against unbounded line allocation. ---
rust = root / "native" / "signal-spqr-reference" / "src" / "main.rs"
rs = rust.read_text(encoding="utf-8-sig")
start = rs.index("fn run() -> Result<()> {")
end = rs.index("\nfn main() {", start)
replacement = r'''fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    maximum: usize,
) -> io::Result<Option<bool>> {
    line.clear();
    let capacity = maximum.saturating_add(2);
    let mut received_any = false;
    let mut oversized = false;

    loop {
        let (consumed, found_newline) = {
            let buffer = reader.fill_buf()?;
            if buffer.is_empty() {
                if !received_any {
                    return Ok(None);
                }
                break;
            }

            let consumed = buffer
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|index| index + 1)
                .unwrap_or(buffer.len());

            let copy_length = consumed.min(capacity.saturating_sub(line.len()));
            line.extend_from_slice(&buffer[..copy_length]);
            if copy_length < consumed {
                oversized = true;
            }
            (consumed, buffer[consumed - 1] == b'\n')
        };

        received_any = true;
        reader.consume(consumed);
        if found_newline {
            break;
        }
    }

    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.len() > maximum {
        oversized = true;
    }
    Ok(Some(oversized))
}

fn run() -> Result<()> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let mut line = Vec::new();

    loop {
        let oversized = match read_bounded_line(&mut input, &mut line, MAX_INPUT)
            .context("could not read request from stdin")?
        {
            Some(value) => value,
            None => break,
        };
        if oversized {
            serde_json::to_writer(
                &mut output,
                &json!({ "error": "request exceeds size limit" }),
            )
            .context("could not write size-limit response")?;
            output
                .write_all(b"\n")
                .context("could not terminate response line")?;
            output.flush().context("could not flush response")?;
            continue;
        }
        if line.is_empty() {
            continue;
        }

        let result = (|| -> Result<Response> {
            let request: Request =
                serde_json::from_slice(&line).context("request is not valid JSON")?;
            process(request)
        })();

        match result {
            Ok(response) => {
                serde_json::to_writer(&mut output, &response)
                    .context("could not write response")?;
            }
            Err(error) => {
                serde_json::to_writer(&mut output, &json!({ "error": format!("{error:#}") }))
                    .context("could not write error response")?;
            }
        }
        output
            .write_all(b"\n")
            .context("could not terminate response line")?;
        output.flush().context("could not flush response")?;
    }
    Ok(())
}'''
rs = rs[:start] + replacement + rs[end:]

# Add unit coverage for truncation, oversized-line draining, and CRLF.
if "bounded_line_reader_caps_and_resynchronizes" not in rs:
    insert_at = rs.index("    #[test]\n    fn initialize_emits_reference_profile_state")
    unit = r'''    #[test]
    fn bounded_line_reader_caps_and_resynchronizes() {
        use std::io::Cursor;

        let input = b"ok\r\n12345678901234567890\nend\n";
        let mut reader = Cursor::new(input);
        let mut line = Vec::new();

        assert_eq!(
            super::read_bounded_line(&mut reader, &mut line, 4).expect("read first"),
            Some(false)
        );
        assert_eq!(line, b"ok");

        assert_eq!(
            super::read_bounded_line(&mut reader, &mut line, 4).expect("read oversized"),
            Some(true)
        );
        assert!(line.len() <= 6);

        assert_eq!(
            super::read_bounded_line(&mut reader, &mut line, 4).expect("read after oversized"),
            Some(false)
        );
        assert_eq!(line, b"end");
        assert_eq!(
            super::read_bounded_line(&mut reader, &mut line, 4).expect("eof"),
            None
        );
    }

'''
    rs = rs[:insert_at] + unit + rs[insert_at:]
rust.write_text(rs, encoding="utf-8")

# --- Deterministic envelope, worker-protocol, state and persistence fuzz tests. ---
fuzz_tests = r'''from __future__ import annotations

import base64
import hashlib
import json
import random
import subprocess
from pathlib import Path

import pytest

from qorvex.forward import EncryptedSessionStore
from qorvex.signal_spqr import SignalSpqrReference, SignalSpqrReferenceError
from qorvex.signal_spqr_pool import SignalSpqrPool
from qorvex.signal_spqr_session import (
    SignalSpqrSession,
    SignalSpqrSessionError,
)

PASSWORD = b"qorvex-fuzz-test-database-password"
SESSION_ID = "fuzz-envelope-01"
SECRET = hashlib.sha256(b"QORVEX phase 1.10 deterministic fuzz seed").digest()
AAD = b"QORVEX/fuzz/1.10"


def make_pair(tmp_path, engine):
    alice_store = EncryptedSessionStore(tmp_path / "fuzz-alice.sqlite3", PASSWORD)
    bob_store = EncryptedSessionStore(tmp_path / "fuzz-bob.sqlite3", PASSWORD)
    alice = SignalSpqrSession(alice_store, engine=engine)
    bob = SignalSpqrSession(bob_store, engine=engine)
    alice.create(SESSION_ID, SECRET, "A2B")
    bob.create(SESSION_ID, SECRET, "B2A")
    return alice, bob, bob_store


def mutate_wire(rng: random.Random, original: bytes, index: int) -> bytes:
    mode = index % 5
    if mode == 0:
        cut = rng.randrange(0, len(original))
        return original[:cut]
    if mode == 1:
        position = rng.randrange(len(original))
        changed = bytearray(original)
        changed[position] ^= rng.randrange(1, 256)
        return bytes(changed)
    if mode == 2:
        return original + rng.randbytes(rng.randrange(1, 12))
    if mode == 3:
        # Insert a duplicate JSON member or corrupt a structural separator.
        return original.replace(b',"v":', b',"v":1,"v":', 1)
    position = rng.randrange(len(original))
    return original[:position] + bytes([rng.randrange(0, 32)]) + original[position + 1:]


def test_seeded_envelope_mutation_fuzz_never_mutates_receiver_state(tmp_path):
    with SignalSpqrPool(max_workers=2) as engine:
        alice, bob, bob_store = make_pair(tmp_path, engine)
        outbound = alice.send(SESSION_ID, b"fuzz target envelope", AAD)
        storage_id = "@SIGNAL-SPQR-REFERENCE@:" + SESSION_ID
        pristine = bob_store.get(storage_id)
        rng = random.Random(0x514F5256)

        failures = 0
        for index in range(512):
            candidate = mutate_wire(rng, outbound.wire, index)
            try:
                bob.receive(SESSION_ID, candidate, AAD)
            except (SignalSpqrSessionError, SignalSpqrReferenceError):
                failures += 1
            else:
                pytest.fail(f"mutated envelope unexpectedly accepted at case {index}")
            assert bob_store.get(storage_id) == pristine, (
                f"receiver state changed after malformed input case {index}"
            )

        assert failures == 512
        accepted = bob.receive(SESSION_ID, outbound.wire, AAD)
        assert accepted.plaintext == b"fuzz target envelope"


def test_native_line_protocol_survives_malformed_json_and_schema_fuzz():
    engine = SignalSpqrReference()
    process = subprocess.Popen(
        [str(engine.binary_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
    )
    assert process.stdin is not None
    assert process.stdout is not None
    rng = random.Random(0x53505152)
    try:
        malformed = [
            b"{",
            b"[]",
            b"null",
            b'{"operation":',
            b'{"operation":"initialize","unknown":true}',
            b'{"operation":17}',
            b'{"operation":"send","state":[]}',
        ]
        malformed.extend(
            b"{" + rng.randbytes(rng.randrange(1, 48)) + b"}"
            for _ in range(64)
        )

        for index, line in enumerate(malformed):
            process.stdin.write(line + b"\n")
            process.stdin.flush()
            response_line = process.stdout.readline()
            assert response_line, f"native worker exited at malformed case {index}"
            response = json.loads(response_line)
            assert isinstance(response, dict) and "error" in response

        encoded_secret = base64.urlsafe_b64encode(SECRET).rstrip(b"=").decode("ascii")
        valid_request = json.dumps(
            {
                "operation": "initialize",
                "shared_secret": encoded_secret,
                "role": "A2B",
            },
            separators=(",", ":"),
        ).encode("utf-8")
        process.stdin.write(valid_request + b"\n")
        process.stdin.flush()
        valid_response = json.loads(process.stdout.readline())
        assert valid_response["profile"] == SignalSpqrReference.profile
        assert valid_response["upstream_version"] == SignalSpqrReference.upstream_version
        assert valid_response["state"]
    finally:
        process.stdin.close()
        process.terminate()
        process.wait(timeout=5)
        engine.close()


def test_failed_sqlite_mutation_keeps_ratchet_state_unchanged(tmp_path, monkeypatch):
    store = EncryptedSessionStore(tmp_path / "fuzz-write-failure.sqlite3", PASSWORD)
    alice = SignalSpqrSession(store)
    alice.create(SESSION_ID, SECRET, "A2B")
    storage_id = "@SIGNAL-SPQR-REFERENCE@:" + SESSION_ID
    before = store.get(storage_id)

    def fail_mutation(*args, **kwargs):
        raise OSError("injected SQLite persistence failure")

    monkeypatch.setattr(store, "mutate", fail_mutation)
    with pytest.raises(OSError, match="injected SQLite"):
        alice.send(SESSION_ID, b"must not advance on write failure", AAD)
    monkeypatch.undo()

    assert store.get(storage_id) == before
    outbound = alice.send(SESSION_ID, b"state still usable", AAD)
    assert outbound.wire


def test_seeded_random_payload_roundtrips_across_two_sessions(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    with SignalSpqrPool(max_workers=2) as engine:
        alice_store = EncryptedSessionStore(tmp_path / "random-alice.sqlite3", PASSWORD)
        bob_store = EncryptedSessionStore(tmp_path / "random-bob.sqlite3", PASSWORD)
        alice = SignalSpqrSession(alice_store, engine=engine)
        bob = SignalSpqrSession(bob_store, engine=engine)
        session_ids = ("fuzz-session-alpha", "fuzz-session-beta")
        for session_id in session_ids:
            secret = hashlib.sha256(session_id.encode()).digest()
            alice.create(session_id, secret, "A2B")
            bob.create(session_id, secret, "B2A")

        rng = random.Random(0xA11CE)
        expected = {}
        outgoing = []
        for session_id in session_ids:
            for index in range(64):
                payload = rng.randbytes(rng.randrange(1, 2049))
                message = alice.send(session_id, payload, AAD)
                expected[message.message_id] = (session_id, payload)
                outgoing.append(message)

        rng.shuffle(outgoing)

        def receive_one(message):
            session_id, payload = expected[message.message_id]
            result = bob.receive(session_id, message.wire, AAD)
            assert result.plaintext == payload
            return result.message_id

        with ThreadPoolExecutor(max_workers=4) as executor:
            received_ids = list(executor.map(receive_one, outgoing))
        assert set(received_ids) == set(expected)
'''
(root / "tests" / "test_signal_spqr_fuzz.py").write_text(fuzz_tests, encoding="utf-8")

# Fuzzing runner useful to repeat independently and preserve a JSON report.
fuzz_runner = r'''from __future__ import annotations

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
        "tests/test_signal_spqr_fuzz.py",
    ]
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    elapsed = time.perf_counter() - started
    report = {
        "schema": "QORVEX-SPQR-FUZZ-REPORT-1",
        "version": "0.19.0",
        "created_at": datetime.now(UTC).isoformat(),
        "exit_code": completed.returncode,
        "elapsed_seconds": round(elapsed, 3),
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "scope": [
            "512 seeded mutated application envelopes",
            "71 malformed JSON and schema requests followed by a valid native request",
            "injected SQLite persistence failure",
            "128 randomized payload round-trips across two sessions with shuffled delivery",
        ],
        "interpretation": "Reproducible local robustness tests, not a cryptographic audit.",
    }
    output = ROOT / "benchmarks" / "results" / "fuzz-0.19.0.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Fuzz report: {output}")
    print(completed.stdout)
    if completed.stderr:
        print(completed.stderr, file=sys.stderr)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
'''
(root / "tools" / "signal_spqr_lab" / "fuzz.py").write_text(fuzz_runner, encoding="utf-8")

# Version, changelog and documentation.
for rel in ("pyproject.toml", "qorvex/__init__.py"):
    p = root / rel
    p.write_text(p.read_text(encoding="utf-8-sig").replace("0.18.0", "0.19.0"), encoding="utf-8")

changelog = root / "CHANGELOG.md"
old = changelog.read_text(encoding="utf-8-sig")
if "## 0.19.0" not in old:
    changelog.write_text(
        "## 0.19.0 - 2026-12-17\n\n"
        "- Added deterministic mutation fuzzing for application envelopes, seeded malformed native JSON/schema requests, randomized multi-session payload round-trips, and injected SQLite write failures.\n"
        "- Hardened the Rust line-oriented native worker parser with a bounded per-line reader that drains oversized inputs without unbounded allocation and continues processing subsequent requests.\n"
        "- Added Rust tests for CRLF handling, line-size caps, overlong-line draining, and parser resynchronization.\n"
        "- Added a reproducible fuzz runner and JSON report output; fuzz results are explicitly not represented as a cryptographic audit.\n\n"
        + old,
        encoding="utf-8",
    )

notes = {
    "README.md": "\n### Parser fuzzing and bounded native input (0.19.0)\n\nRun python tools/signal_spqr_lab/fuzz.py to repeat the deterministic robustness suite. It mutates application envelopes, feeds malformed JSON/schema records to the native line protocol, exercises randomized independent sessions, and injects a persistence failure. The Rust worker now bounds line-buffer growth before parsing oversized requests and drains the rejected line to resynchronize. Results are stored in benchmarks/results/fuzz-0.19.0.json.\n",
    "SIGNAL_SPQR_REFERENCE.md": "\n## Native input limits and fuzz coverage (QORVEX 0.19.0)\n\nThe long-running Rust worker reads bounded lines: it retains at most the configured request limit plus CRLF allowance, drains the rest of oversized input, emits a size error, and continues with the next request. Tests cover malformed JSON, schema rejection, oversized-line draining, CRLF, and valid follow-up requests. Python tests include 512 seeded envelope mutations with state snapshots, randomized payload delivery across independent sessions, and an injected SQLite mutation failure.\n",
    "SECURITY.md": "\n### Parser fuzzing boundaries\n\nThe native line reader caps retained request bytes and drains oversized lines before resuming. This bounds line-buffer growth for a single request; OS pipe buffering, total process memory, CPU exhaustion, and rate limiting remain separate deployment concerns. Deterministic fuzz tests provide regression coverage only and do not replace independent review, coverage-guided fuzzing, memory-safety analysis, or cryptographic auditing.\n",
}
for rel, note in notes.items():
    p = root / rel
    s = p.read_text(encoding="utf-8-sig")
    if note.strip() not in s:
        p.write_text(s + note, encoding="utf-8")

print("QORVEX 0.19.0 bounded parser and deterministic fuzz suite written")

