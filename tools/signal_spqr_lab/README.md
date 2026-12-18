# QORVEX SIGNAL-SPQR-REFERENCE-1 fault-injection lab

This is a deterministic scenario harness, not a cryptographic proof and not a
Signal-client interoperability suite.

## Components

- endpoint.py: a JSON-lines test endpoint. Each instance is its own Python OS
  process and owns a separate AES-GCM encrypted SQLite session database.
- tests/test_signal_spqr_lab.py: launches two real endpoint processes and
  relays serialized application envelopes between them.
- vectors/cases.json: fixed session IDs, initial secrets, roles, AAD and
  plaintexts for repeatable scenario execution.

The endpoint accepts its test-only local database password through the
QORVEX_SIGNAL_SPQR_LAB_PASSWORD environment variable. Never use the fixture
password from the test code for real sessions. No production secrets are stored
in the vector manifest.

## Run

From the project root, after building the pinned reference SPQR adapter:

    .\.venv\Scripts\python.exe -m pytest -q tests/test_signal_spqr_lab.py

Run the full validation suite:

    .\.venv\Scripts\python.exe -m pytest -q
    .\.venv\Scripts\ruff.exe check qorvex tests tools/signal_spqr_lab
    .\.venv\Scripts\python.exe -m compileall -q qorvex tests tools/signal_spqr_lab

## Fault scenarios

1. Two separate processes exchange messages using opposite SPQR directions.
2. A sent frame is dropped; the sender process is killed; after restart the
   exact pending envelope is recovered from encrypted storage and retransmitted.
3. Six messages are sent, one is deliberately dropped, and the others are
   delivered in a fixed reverse/late order. The missing message is later
   retransmitted from the sender's durable outbox.
4. A corrupted packet is rejected without changing the receiver's persisted
   SPQR state; the valid frame is then accepted, and a duplicate is rejected.
5. A receiver is killed and restarted; its persistent replay cache still
   rejects a previously accepted envelope.

The relay is a deterministic test scheduler that drops, duplicates, corrupts
and reorders already serialized frames. It is not a full Internet emulator:
packet timing, congestion, TLS negotiation and kernel-level network faults are
outside this lab. The dedicated TCP framing channel has separate socket tests.

## Vector determinism

The scenario inputs and expected plaintext are fixed. The actual SPQR wire
bytes are intentionally nondeterministic because the upstream implementation
uses an operating-system cryptographic random number generator. The tests assert
protocol invariants and plaintext recovery, not fixed ciphertext bytes or
reproducible random KEM outputs.

## Security scope

A passing run proves only that these tested executions behaved as expected on
this implementation and platform. It does not establish formal security,
post-compromise security for QORVEX as a whole, production readiness, Signal
mobile-app compatibility, PQXDH support or Triple Ratchet interoperability.
