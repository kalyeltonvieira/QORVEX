# QORVEX security status

**Release:** 0.9.0  
**Status:** experimental cryptographic research software. Do not use for production secrets, financial data, identity documents or safety-critical systems.

## Implemented controls

- ML-KEM-768 and ML-DSA-65 primitives are provided through established cryptographic libraries.
- QORVEX-FS-1 uses signed one-time ML-KEM prekeys, one-use consumption, directional HMAC message chains and replay/skip-window checks.
- QORVEX-SPQR-1 uses per-epoch directional chains, AES-256-GCM, bounded skipped keys and transactional rollback when authentication fails.
- The experimental QORVEX-MLKEM-BRAID-1 provider uses incremental ML-KEM-768, authenticated protocol chunks and Reed-Solomon recovery.
- Encrypted SQLite session state is used by the SPQR engine.
- 0.6.1 added a persistent framed TCP channel. TLS can be enabled by supplying a correctly configured Python SSLContext; the example supports server certificates and client CA validation.

## Finite-state model checking (0.8.0)

The abstract outer-SPQR TLA+ model was checked with TLC 1.8.0 under the
finite constants documented in formal/results/0.8.0-tlc-report.md.
The completed run generated 2,895,377 states (465,311 distinct), reached
depth 20 and found no invariant violation. It covers abstract epoch movement,
both message directions, reordering, skipped-key bounds, replay/tampering
rejection and retention.

This does not verify the implementation or the concrete Braid SCKA state
machine. The model assumes authenticated abstract SCKA updates and at most
one unmatched epoch update at a time; it does not model cryptographic
algorithms, identity bootstrap, transports, side channels or real compromise.
It is not a cryptographic proof or audit.

## SPQR delayed-message and concurrency validation

The 0.7.0 test suite includes a delayed-message test across a retained outer epoch. A stale Braid control message reports its original epoch and leaves current SCKA state unchanged; the outer SPQR engine accepts it only when the old chain still exists, the counter is unused and AES-GCM authenticates it. Tests also cover concurrent sends, a racing replay, real Braid state restart and transactional rollback after ciphertext tampering.

These tests cover specified schedules and fixtures only. They do not establish correctness for every possible message schedule or prove the protocol secure.

## Post-compromise recovery: what has and has not been shown

The new tests/test_pcs_recovery.py copies one endpoint's encrypted session database at a known compromise point, proves the replica can initially decrypt a control message, then compares that stale replica with the live endpoint while fresh ratchet entropy is exchanged.

A passing test is evidence for this specific controlled snapshot/eavesdropping scenario only. It is **not** a formal PCS proof, an independent audit, or a guarantee against an attacker who retains endpoint access, compromises both endpoints, rolls back live state, captures new secrets, exploits implementation flaws, or controls the initial bootstrap. The custom SCKA profile has not been independently reviewed. No production PCS guarantee is claimed.

## Protocol and deployment limitations

- QORVEX-MLKEM-BRAID-1 is a QORVEX-specific experimental profile. It is not wire-compatible with Signal SPQR/Braid.
- The 32-byte initial shared secret must be provisioned through an authenticated independent mechanism. A shared secret alone does not provide public-key identity or protect against a malicious bootstrap.
- The TCP transport does not hide IP addresses, timing or traffic volume. Use TLS with validated certificates or a trusted VPN on untrusted networks.
- The SPQR AEAD authenticates the wire contents under session keys; it does not independently prove a human or device identity.
- The Braid provider stores intermediate private keys in its serialized state. Keep that state only in EncryptedSessionStore and protect passwords, ACLs and backups.
- Python/Rust memory, OS paging, SSD wear leveling, filesystem snapshots and backups are not guaranteed to be securely erased.
- The packaged native executable is Windows x86-64 GNU. Other platforms must build the native crate for their target.
- No formal verification of the concrete Python/Rust implementation or the cryptographic construction has been completed. The finite TLA+ abstraction is not an implementation proof.
- No third-party interoperability assessment, side-channel review or independent cryptographic audit has been completed.

## QORVEX-FS-1 limits

- A stolen current chain key can reveal future messages in that direction until independent entropy is mixed in.
- Deleting a consumed one-time prekey file does not guarantee physical erasure.
- Peer fingerprints and signed prekeys must be verified against an identity obtained through an independent authenticated channel.
- The one-time prekey distribution pool and allocation service remain application responsibilities.

## Reporting

Report suspected vulnerabilities privately. Do not include private keys, shared secrets, session databases or user plaintext in a report.


## QORVEX-AUTH-1 authenticated bootstrap (0.9.0)

QORVEX-AUTH-1 adds a four-message authenticated key-establishment flow. It
requires both parties to pin the other party's ML-DSA-65 identity beforehand.
The initiator encapsulates to a responder's signed one-time ML-KEM-768 prekey;
the responder contributes a fresh ephemeral ML-KEM-768 key; both contributions
are combined with HKDF-SHA-384. ML-DSA-65 signatures bind the messages and
roles, and distinct HMAC-SHA-384 confirmations provide bilateral key
confirmation before both parties install matching SPQR session roots.

The transcript binds protocol and fixed suite, identities, roles, session ID,
context, prekey ID, nonces, KEM ciphertexts and message hashes. Unsupported
versions or suites are rejected; no silent downgrade is implemented.
Pending private material is stored in the encrypted SQLite session store.
The one-time prekey is consumed atomically. The responder deletes its
ephemeral private-key bytes and first KEM secret from pending state after
installing its SPQR session; physical erasure is not guaranteed.

This custom handshake is experimental and has not had independent review,
formal verification, interoperability testing, or cryptographic audit.
It is not Signal PQXDH and does not claim Signal compatibility. First-contact
identity verification remains an application/operator responsibility.

## Optional Signal SPQR reference backend

SIGNAL-SPQR-REFERENCE-1 is a separate experimental adapter around the upstream SPQR library. It is not integrated into QORVEX-SPQR-1 or QORVEX-MLKEM-BRAID-1. Do not use the two profiles interchangeably. The integration has not received an independent security audit or formal verification.


## SIGNAL-SPQR-REFERENCE-1 persisted sessions and transport

The optional session manager stores opaque upstream SPQR state through
EncryptedSessionStore. It separately derives an application AES-256-GCM key
from each SPQR message key using HKDF-SHA256 and binds the envelope metadata,
SPQR wire message and application associated data to the AEAD operation.

The encrypted outbox retains exact envelopes for retransmission. Removing an
outbox item requires an authenticated application-level delivery confirmation;
the TCP transport does not establish that confirmation on its own. The receiver
stores a bounded replay cache and also relies on the upstream SPQR key-chain
replay/retention checks. Old out-of-order messages can become unavailable once
the upstream retention window is exceeded.

The TCP channel is length-prefixed and can be wrapped in caller-configured TLS.
Unauthenticated raw TCP should not be used as a substitute for authenticated
peer establishment. The shared secret used to initialize SPQR must already be
authenticated. QORVEX-AUTH-1 is a proprietary experimental handshake and is not
Signal PQXDH.

The session envelope and its persistence/transport integration are QORVEX
application code around the upstream standalone SPQR crate. They are not a
Signal application wire format, do not add Signal PQXDH or Triple Ratchet, and
have not been independently audited or formally verified.

## SPQR fault-injection laboratory

The multi-process laboratory is a deterministic behavioral test harness. It
uses two separate Python endpoint processes and independent encrypted SQLite
stores, then injects loss, duplication, corruption, reordering and process
restarts at the serialized-envelope boundary. Its endpoint password is a
test-only fixture; it must not be reused for real sessions.

The vector file fixes the scenario inputs, but not encrypted wire bytes. The
upstream cryptographic RNG makes the generated SPQR messages nondeterministic.
The laboratory is not a network stack model, cryptographic proof, formal
verification, third-party audit, or compatibility test against a Signal client.

## Performance and stress-test boundaries

The performance benchmark exercises a local test harness with two endpoint
processes and separate encrypted SQLite stores. It includes persistent message
operations, a bounded concurrent send burst and a process-restart recovery
probe. It is not a security test, side-channel assessment, denial-of-service
assessment, production capacity certification or independent audit. Memory
measurements are sampled at round-trip checkpoints rather than continuously.

### Persistent SPQR worker boundary

The persistent native worker is a performance optimization only. It receives complete serialized state for each operation and does not maintain session state between requests. The Python wrapper serializes concurrent access to each worker, limits response-line size, and kills a worker that times out or exits unexpectedly. The worker runs with the same OS privileges as the parent process; this is not a sandbox. Close adapter instances deterministically, and do not treat process reuse as a new cryptographic security boundary.

### Persistent worker stress coverage

Regression coverage now includes concurrent independent session states sharing one worker and restart after forced native-process termination. Recovery succeeds because the caller re-submits the serialized ratchet state; it is not recovered from volatile worker memory. Benchmark timing is diagnostic only and provides no security assurance.

### Native worker pool boundary

The worker pool is a throughput optimization, not a new cryptographic protocol or isolation boundary. Each native worker runs with the parent process privileges. Ratchet state is passed to and returned from each operation, rather than stored only in worker memory. Per-worker calls are serialized; the pool bounds waiting work and raises an explicit overload error when full. Configure worker count conservatively for the host machine.

### Pooled session integration

The worker pool can be injected into the persistent Signal SPQR session manager through a stateless engine protocol. Each encrypted session retains its own database state, outbox, and replay cache. Integration tests cover authentication failure rollback, replay rejection, worker restart, independent concurrent sessions, and TCP framing. TCP delivery is not itself an authenticated application acknowledgement; pending outbox entries must only be cleared after peer-level confirmation.

### Resilience and resource telemetry

Restart backoff limits rapid process respawn after repeated native failures. It is an availability control, not a cryptographic recovery protocol. A failed operation is not automatically replayed by the adapter; callers must retry from the same durable serialized ratchet state, and application-level idempotency still applies. Graceful shutdown drains in-flight calls; a timeout does not kill active workers. CPU and RSS metrics are observational and may be unavailable on unsupported platforms.

### Parser fuzzing boundaries

The native line reader caps retained request bytes and drains oversized lines before resuming. This bounds line-buffer growth for a single request; OS pipe buffering, total process memory, CPU exhaustion, and rate limiting remain separate deployment concerns. Deterministic fuzz tests provide regression coverage only and do not replace independent review, coverage-guided fuzzing, memory-safety analysis, or cryptographic auditing.

### Differential testing scope

The differential tests establish behavioral consistency among QORVEX adapter execution modes around the pinned upstream SPQR crate. They do not independently validate the cryptographic design, prove constant-time behavior, or establish Signal application interoperability. Cryptographic assurance still requires independent review and upstream-compatible test vectors where available.
