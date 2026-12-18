## 0.20.0 - 2026-12-17

- Added cross-mode differential tests for one-shot, persistent, and pooled native SPQR execution.
- Verified bidirectional ratchet interoperability and message-key agreement across all nine sender/receiver mode combinations.
- Added deterministic malformed-message acceptance comparison and post-rejection valid-message recovery checks.
- Added reproducible differential report and test vector metadata pinned to upstream SPQR 1.7.0 commit 3a69df8f01179fce970693f072b710a8ab8dc6c2.

## 0.19.0 - 2026-12-17

- Added deterministic mutation fuzzing for application envelopes, seeded malformed native JSON/schema requests, randomized multi-session payload round-trips, and injected SQLite write failures.
- Hardened the Rust line-oriented native worker parser with a bounded per-line reader that drains oversized inputs without unbounded allocation and continues processing subsequent requests.
- Added Rust tests for CRLF handling, line-size caps, overlong-line draining, and parser resynchronization.
- Added a reproducible fuzz runner and JSON report output; fuzz results are explicitly not represented as a cryptographic audit.

## 0.18.0 - 2026-12-17

- Added bounded exponential restart backoff and restart counters to persistent native workers.
- Added per-worker process health telemetry, CPU time and resident-memory sampling where supported by the host OS.
- Added adaptive additive-increase/multiplicative-decrease queue admission, with a fixed-queue option for deterministic deployments.
- Made graceful pool shutdown drain active operations and raise on timeout without terminating in-flight workers.
- Added 1,000-operation soak regression and a 2,000-operation resource-monitoring report tool.

## 0.17.0 - 2026-12-17

- Integrated the bounded native SPQR worker pool through a structural engine protocol accepted by persistent sessions.
- Added end-to-end tests for multiple isolated sessions, bidirectional messages, database and pool restart, TCP transport, application acknowledgements, replay rejection, authentication failure rollback, and worker crash recovery.
- Preserved the existing encrypted session record and envelope formats; the pool does not own persistent ratchet state.

## 0.16.0 - 2026-12-17

- Added a bounded pool of persistent Signal SPQR reference workers, round-robin dispatch, per-worker in-flight limits, bounded waiting queue, lifecycle management, and worker statistics.
- Exposed SignalSpqrPool as a compatible engine interface for SignalSpqrSession.
- Added crash-recovery, overload, concurrency, and pool-size benchmark coverage for 1, 2, 4, and 8 workers.
- Set the default pool size to 2 based on the local 16-caller benchmark; larger pools remain configurable.

## 0.15.0 - 2026-12-17

- Added comparative SPQR worker benchmark for one-shot versus persistent execution, including sequential latency, concurrent load, and forced native-worker crash recovery.
- Added regression tests for automatic worker restart and concurrent independent sessions sharing a worker.
- Added reproducible JSON benchmark output and explicitly scoped performance findings to the local test environment.

## 0.14.0 - 2026-12-17

- Added a persistent line-oriented Rust worker for the isolated Signal SPQR adapter, avoiding one process launch per ratchet operation.
- Serialized concurrent requests per adapter instance, bounded response-line reads, added timeouts, explicit close/context-manager support, and worker restart after closure or unexpected exit.
- Retained an opt-in one-shot mode for compatibility and added native-worker lifecycle regression tests.
- Kept the worker stateless with respect to sessions: serialized SPQR state remains supplied and returned on every operation.

# Changelog

## 0.13.0
- Added a repeatable performance harness for the isolated SIGNAL-SPQR-REFERENCE-1 session path.
- Added latency distributions for send/persist, receive/persist, acknowledgement/persist and end-to-end application-envelope round trips across 64 B, 1 KiB, 16 KiB, 64 KiB and a separate 1 MiB maximum-payload run.
- Added message and payload throughput, sampled endpoint working-set measurements, multi-threaded send stress and abrupt-process-restart/outbox-recovery timing.
- Added concurrent send integration coverage (24 messages, four caller threads, reverse receive) and a bounded outbox acknowledgement-capacity test.
- Stored machine-specific benchmark JSON reports under benchmarks/results; results are diagnostics, not general performance guarantees.

## 0.12.0
- Added a deterministic fault-injection laboratory with two independent Python endpoint processes and separate encrypted SQLite databases.
- Added fixed scenario vectors for both SPQR directions, including fixed test secrets, roles, associated data and plaintexts; generated wire bytes remain intentionally randomized by the upstream CSPRNG.
- Added reproducible packet loss, outbox retransmission after abrupt sender crash/restart, reverse/late delivery, corrupted frame rejection, duplicate rejection and replay-cache preservation after receiver restart.
- Tightened the reordering test to assert the exact plaintext associated with every delivered message ID.
- Added lab instructions and security-scope documentation; explicitly distinguishes behavioral tests from network emulation, formal proof, security audit or Signal-app interoperability.

## 0.11.0
- Added persistent SIGNAL-SPQR-REFERENCE-1 sessions backed by the existing AES-GCM encrypted SQLite session store under a separate ID namespace.
- Added a domain-separated HKDF-SHA256 plus AES-256-GCM application envelope using SPQR message keys and optional application associated data.
- Added a bounded durable outgoing queue with exact-byte retransmission and explicit authenticated-application acknowledgement.
- Added persistent duplicate/replay detection, transactional receive rollback on authentication failure and out-of-order message support within the upstream retention window.
- Added a dedicated length-prefixed TCP transport with optional caller-configured TLS; it remains separate from QORVEX-SPQR-1 transport.
- Added persistence/restart, eight-message reverse-order delivery, duplicate/replay, racing replay, retransmission, wrong-AAD rollback, malformed-envelope and socket-pair transport tests.
- Documents the need for authenticated bootstrap and confirms this does not implement Signal PQXDH, Triple Ratchet or Signal-app interoperability.

## 0.10.0
- Added an isolated optional adapter for Signal's public SPQR 1.7.0 API, pinned to upstream commit 3a69df8f01179fce970693f072b710a8ab8dc6c2.
- Added a separate Rust executable and Python wrapper for initialize/send/receive with opaque serialized states and SPQR message keys.
- Added Rust two-endpoint message-key agreement tests and malformed-message rejection tests, plus a Python integration test against the real executable.
- Kept SIGNAL-SPQR-REFERENCE-1 separate from QORVEX-MLKEM-BRAID-1 and QORVEX-SPQR-1; no cross-profile state or implicit protocol negotiation is allowed.
- Recorded the upstream AGPL-3.0-only license and isolated the executable from the main Python package pending distribution/license review.
- Pinned the Protocol Buffers compiler used by the Windows build helper and verify its downloaded archive with SHA-256.
- Explicitly does not claim Signal application, PQXDH, Triple Ratchet or end-to-end deployment interoperability.

## 0.9.0
- Added QORVEX-AUTH-1 four-message mutual identity-authenticated bootstrap using signed one-time ML-KEM-768 prekeys and a fresh responder ephemeral ML-KEM key.
- Added ML-DSA-65 transcript signatures, fixed-suite/downgrade rejection, context/role/session binding and bilateral HMAC-SHA-384 key confirmation.
- Integrated the derived master key directly into SPQR session installation; no manual initial shared secret is exposed to the caller.
- Stored pending handshake state and the responder ephemeral private key inside EncryptedSessionStore; added transactional session-row deletion for initiator pending state cleanup.
- Added an end-to-end real Braid/SPQR bootstrap demo and 14 bootstrap tests, including restart, replay, revocation, tampering and downgrade cases.
- Bumped Python and native crate package metadata to 0.9.0.
- Explicitly documents the experimental, unaudited, non-interoperable status and out-of-band identity pinning requirement.

## 0.8.0
- Added an abstract TLA+ model for the outer SPQR two-party state machine.
- Ran TLC 1.8.0 to completion: 2,895,377 generated states, 465,311 distinct states, depth 20, no invariant violation under the documented finite bounds.
- Added a reproducible model-checking report, finite configuration, tool checksum and scope/limitations documentation.
- Bumped Python and Rust crate metadata to 0.8.0.
- Explicitly distinguishes the abstract model result from verification of the concrete Braid implementation or cryptographic security.

## 0.7.0
- Fixed stale Braid message epoch reporting: delayed SCKA messages preserve their original outer SPQR epoch without mutating current provider state.
- Rejects invalid zero-valued Braid message epochs.
- Added cross-epoch delayed delivery tests within the retained SPQR window.
- Added real Braid session restart and AES-GCM failure rollback/retry tests.
- Added concurrent-send serialization and racing-replay exactly-once tests.
- Exported the persistent SPQR TCP/TLS transport API from the package root.
- Rebuilt the native Braid sidecar and bumped the Python/native release versions to 0.7.0.

## 0.6.1
- Added a persistent bidirectional SPQR TCP channel with strict length framing and optional TLS wrapping.
- Added a two-device client/server example with persistent encrypted session state.
- Added a loopback TCP integration test and a controlled compromised-state snapshot recovery regression test.
- Consolidated SECURITY.md and removed stale 0.5.0 claims that no concrete SCKA provider exists.
- Continues to label the custom Braid profile experimental, unaudited and without a formal PCS proof.

## 0.6.0
- Added a native Rust SCKA sidecar using incremental ML-KEM-768 from libcrux-ml-kem.
- Added the QORVEX-specific QORVEX-MLKEM-BRAID-1 state machine and BraidSckaProvider adapter.
- Added authenticated header and ciphertext chunks, per-epoch HMAC-SHA-256 authenticators, HKDF-SHA-256 SCKA output keys, and Reed-Solomon erasure recovery.
- Connected the Braid provider to QORVEX-SPQR-1 and encrypted SQLite session-state persistence.
- Added tests for header loss/reordering, tampered authenticated headers, bidirectional ML-KEM key agreement across epochs, and full SPQR integration.
- Added a native two-party demonstration and third-party license notices.
- Documents that the custom QORVEX profile is not wire-compatible with Signal and remains unaudited.

## 0.5.0
- Added QORVEX-SPQR-1 generic Sparse Post-Quantum Ratchet engine.
- Added pluggable SCKA provider interface with strict epoch progression and 32-byte output-key checks.
- Added root-key updates and separate A2B/B2A per-epoch message chains using HKDF-SHA-384.
- Added AES-256-GCM message envelopes with canonical authenticated headers and external associated data.
- Added transactional receive processing: AEAD failures roll back provider state, replay counters and receive-chain advancement.
- Added bounded skipped-message keys for out-of-order delivery and old-epoch pruning.
- Added tests for epoch updates, both directions, out-of-order messages, replay, authentication rollback, associated data, restart and persistence.
- Explicitly shipped no concrete ML-KEM Braid provider in version 0.5.0.

## 0.4.0
- Added QORVEX-FS-1 signed one-time ML-KEM-768 prekey bundles.
- Added initial secret derivation and independent directional message chains.
- Added per-message one-way HMAC-SHA-384 chain updates and ML-DSA-65 signed wire messages.
- Added bounded out-of-order delivery and replay rejection by per-direction counters.
- Added encrypted SQLite session state and one-time prekey consumption/deletion.
- Added generic TCP byte-frame receiver and forward-secure loopback demo.
- Added tests for prekey authenticity/use-once, bidirectional communication, out-of-order delivery, replay, state restart, concurrency, and TCP.
- Explicitly documents that post-compromise recovery is not yet implemented.

## 0.3.0
- Added QORVEX-MSG-1 canonical signed device messages.
- Added peer identity pinning, durable SQLite replay protection and optional TCP framing.

## 0.2.0
- Added ML-KEM-768, ML-DSA-65, QORVEX-PQ-2 envelope, encrypted private-key storage and local identity lifecycle.

## 0.1.0
- Initial HKDF-SHA-384 and AES-256-GCM envelope prototype.





## 0.21.0 — Phase 1.12: coverage-guided fuzzing

- Added a reproducible mutation-based greybox fuzz campaign for the SPQR application envelope and Python adapter.
- Corpus entries are retained when they discover new Python source lines; separate envelope and native-message corpora are persistent.
- Unexpected exceptions are saved as binary artifacts for regression.
- Exercises the real persistent Rust SPQR worker and verifies a valid seed-message round trip before mutations.
- Scope limitation: coverage feedback currently measures Python line execution only; Rust parser branch/edge coverage is not collected.

## 0.22.0 — Phase 1.13: native Rust branch-probe fuzzing

- Added an isolated Cargo feature named coverage-guided with native probes in JSON parsing, base64url validation, operation dispatch, role validation, SPQR initialize/send/receive outcomes, and bounded line reading.
- Added a one-shot native fuzz entry point returning branch-probe IDs; the normal production executable is unchanged.
- Added mutation-based corpus guidance that sends candidates directly to the native Rust target and retains inputs exposing new probes.
- Persists the native JSON corpus, unexpected-failure artifacts, and a structured campaign report.
- The host MinGW toolchain lacks profiler_builtins, so LLVM compiler coverage could not be built. SPQR receive is invoked directly, but upstream internal branches are not independently instrumented; receive outcomes are categorized at the native boundary.

## 0.23.0 — Phase 1.14: corpus minimization and regression
- Added deterministic delta-debugging and JSON-aware shrinking for native fuzz corpus entries.
- Original corpus remains untouched; minimized inputs are stored separately with hashes, byte counts, reduction percentages, preserved probe IDs and native outcomes.
- Added a generated manifest and automated replay of supported requests through one-shot, persistent and pool modes.
- Successful receive cases compare derived keys and next states; errors must agree on type and message.
