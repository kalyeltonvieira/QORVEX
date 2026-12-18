# QORVEX
**QORVEX 0.10.0 â€” Post-Quantum Cryptographic Framework**

STANDALONE Â· OPEN SOURCE Â· MODULAR

QORVEX composes NIST-standardized post-quantum primitives with versioned encrypted envelopes, signed device messages, pinned peer identities, replay protection, and an initial forward-secure session protocol.

> Experimental and unaudited. This is a research prototype, not a production security product. Correct primitive selection does not by itself prove protocol or implementation security.

## Architecture
- QORVEX-KEM: ML-KEM-768 key generation, encapsulation and decapsulation.
- QORVEX-KDF: HKDF-SHA-384 and HMAC-SHA-384 domain-separated chains.
- QORVEX-AEAD: AES-256-GCM.
- QORVEX-SIGN: ML-DSA-65 signing and verification.
- QORVEX-KEY: encrypted PKCS#8 private-key storage, identities, rotation and local revocation.
- QORVEX-ENVELOPE: QORVEX-PQ-2 KEM + AEAD message envelope.
- QORVEX-TRUST: explicit peer pinning through SHA-256 fingerprints.
- QORVEX-MESSAGING: QORVEX-MSG-1 signed messages, expiry and replay protection.
- QORVEX-FS: QORVEX-FS-1 signed one-time ML-KEM prekeys plus per-message symmetric key chains.
- QORVEX-SPQR: epoch-based post-quantum ratchet engine with per-epoch directional chains, AEAD and replay/skip handling.
- QORVEX-BRAID: experimental QORVEX-MLKEM-BRAID-1 SCKA provider using incremental ML-KEM-768, authenticated protocol chunks and Reed-Solomon loss recovery.
- QORVEX-SESSION: encrypted local session-state storage and application-scoped context.
- QORVEX-TCP: optional length-prefixed byte transport. TCP is not TLS.

## Requirements and install
Python 3.11+ and a backend that supports ML-KEM and ML-DSA. Tested Windows environment: Python 3.14.10, cryptography 51.0.1.

    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -e ".[dev]"
    pytest -q

## Forward-secure session example

Each device creates an identity with ML-KEM-768 and ML-DSA-65. The recipient generates one-time KEM prekeys and signs each public prekey with its long-term ML-DSA identity key. The initiator verifies the prekey signature against a pinned identity, encapsulates to that one-time public key, and creates the initial session message.

    from qorvex.forward import (
        EncryptedSessionStore, OneTimePreKeyStore, QorvexForwardSecure
    )
    from qorvex.key_manager import KeyManager
    from qorvex.trust import TrustStore

    password = b"a-unique-long-vault-password"
    alice_keys = KeyManager("alice-vault", password)
    bob_keys = KeyManager("bob-vault", password)
    alice_keys.create_identity()
    bob_keys.create_identity()

    alice_trust = TrustStore("alice-trust.sqlite3")
    bob_trust = TrustStore("bob-trust.sqlite3")
    alice_trust.trust_peer(
        bob_keys.active_identity(),
        confirmed_fingerprint=TrustStore.fingerprint(bob_keys.active_identity()),
    )
    bob_trust.trust_peer(
        alice_keys.active_identity(),
        confirmed_fingerprint=TrustStore.fingerprint(alice_keys.active_identity()),
    )

    alice = QorvexForwardSecure(
        alice_keys, alice_trust,
        OneTimePreKeyStore("alice-prekeys", alice_keys, password),
        EncryptedSessionStore("alice-sessions.sqlite3", password),
    )
    bob = QorvexForwardSecure(
        bob_keys, bob_trust,
        OneTimePreKeyStore("bob-prekeys", bob_keys, password),
        EncryptedSessionStore("bob-sessions.sqlite3", password),
    )

    # Exchange this bundle through an authenticated channel after comparing
    # identity fingerprints independently.
    bob_bundle = bob.publish_prekeys(count=20)[0]
    context = b"my-app/conversation-123"
    session_id, initial_wire = alice.initiate(
        bob_bundle, b"Initial confidential message", context
    )
    first = bob.accept_initial(initial_wire, context)
    assert first.plaintext == b"Initial confidential message"

    wire = alice.send(session_id, b"Next message in the chain")
    received = bob.receive(wire, context)
    assert received.plaintext == b"Next message in the chain"

The example is an API sketch. It omits production-grade identity exchange, network service lifecycle, retries, queue management, backups and error recovery. Public identities and prekey bundles must not be trusted solely because they arrived over the same untrusted channel they are intended to secure.

## Run the local TCP demonstration

This creates both endpoints locally, exchanges bytes over loopback TCP, and demonstrates one-time prekey consumption, out-of-order delivery, and replay rejection:

    .\.venv\Scripts\python.exe examples\forward_secure_demo.py

For a real LAN, the application must bind to an intentional interface, configure firewall rules, independently verify peer fingerprints, protect the databases and vault passwords, and provide reliable message queuing. TCP exposes IP addresses, message sizes and timing. The QORVEX payload remains encrypted and signed end-to-end.

## What QORVEX-FS-1 provides

- A signed, single-use ML-KEM-768 recipient prekey for initial session establishment.
- Initial secret derivation bound to both identity IDs, the prekey ID, session ID and application context.
- A separate sending and receiving chain for each direction.
- A fresh message key for every counter, derived with a one-way HMAC-SHA-384 chain step.
- ML-DSA-65 signatures over the full message header and ciphertext.
- A bounded out-of-order receive window (128 skipped message keys).
- Encrypted local session state using Scrypt-derived AES-256-GCM storage encryption.
- Atomic SQLite state updates, one-time prekey consumption and counter advancement.

After a successful initial handshake the receiver marks the prekey consumed and deletes the encrypted private-key file. Each generated prekey bundle must be allocated to exactly one initiator; do not distribute the same bundle to multiple senders. QORVEX does not yet include a network prekey-distribution/reservation server, so the application must assign distinct prekey IDs. File deletion is best-effort; Python and the operating system cannot guarantee memory zeroization or physical erasure on SSDs, snapshots, backups or forensic images.

## Security boundaries

- **Forward secrecy is conditional.** Earlier messages are protected against later compromise of long-term identity keys only when one-time prekey private material and prior chain state have not been retained or recovered.
- **No post-compromise recovery.** If an attacker obtains a current sending or receiving chain key, that attacker can derive future message keys in that direction until new independent entropy is mixed into the session. QORVEX-FS-1 does not yet implement an independent post-quantum continuous key-agreement ratchet.
- **Post-compromise recovery remains experimental.** Version 0.6.0 ships QORVEX-MLKEM-BRAID-1, a QORVEX-specific incremental ML-KEM-768 SCKA provider connected to SPQR. It is not wire-compatible with Signal's SPQR/Braid implementation and has not received an independent cryptographic audit or formal verification. Do not treat it as production-ready or as proof of post-compromise security.
- **No classical Double Ratchet or Triple Ratchet.** No classical DH ratchet or hybrid EC+PQ construction is included.
- **Skipped keys remain sensitive.** Up to 128 skipped message keys are retained for out-of-order delivery and deleted after successful decryption.
- **Encrypted state is not secure deletion.** SQLite secure-delete and rollback journaling reduce old-state remnants, but disk snapshots, backups, wear leveling and forensic recovery may retain previous data.
- **One-time prekey exhaustion.** There is no last-resort static prekey fallback. The recipient must replenish the pool.
- **Static identity authentication.** ML-DSA signatures authenticate control of a pinned key, not a real-world identity without out-of-band verification.
- **No global revocation, key transparency, HSM custody, group messaging, streaming files or automatic network service.**
- Do not use for production secrets before independent protocol and implementation review.

## Standards and design references
- NIST FIPS 203 â€” ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204 â€” ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- NIST SP 800-227 â€” KEM recommendations: https://csrc.nist.gov/pubs/sp/800/227/final
- Signal PQXDH specification: https://signal.org/docs/specifications/pqxdh/
- Signal Double Ratchet specification: https://signal.org/docs/specifications/doubleratchet/
- Signal ML-KEM Braid specification: https://signal.org/docs/specifications/mlkembraid/


## Generic Sparse Post-Quantum Ratchet engine

Version 0.5.0 adds the generic QORVEX-SPQR-1 epoch and message-key engine. It follows the SCKA-facing shape of the Sparse Post-Quantum Ratchet: an SCKA provider emits an optional protocol message, a sending or receiving epoch, and optionally a new 32-byte epoch secret. QORVEX mixes each new secret into a root key, creates separate A2B/B2A chains for that epoch, and derives one-use message keys from each chain.

The engine encrypts message bodies with AES-256-GCM and authenticates the canonical header (session ID, epoch, counter and SCKA message) as associated data. Decryption, replay/skip processing and encrypted session-state replacement occur inside one SQLite transaction. Invalid AEAD tags do not consume a receive-chain key. Up to 128 skipped message keys are retained for out-of-order messages; old epochs are pruned as the SCKA send/receive epochs advance.

An application supplies an object implementing the SckaProvider contract:

- initialize(shared_secret, role) returns provider_state
- send(provider_state) returns (scka_message, sending_epoch, optional_(key_epoch, key), new_provider_state)
- receive(provider_state, scka_message) returns (receiving_epoch, optional_(key_epoch, key), new_provider_state)

The provider state and protocol messages must be JSON-serializable. The provider is responsible for SCKA correctness, peer authentication and epoch agreement. QORVEX rejects non-sequential output-key epochs and refuses to silently substitute a static key when the provider cannot advance.

**Historical note:** QORVEX 0.5.0 shipped the generic SPQR interface without a concrete ML-KEM Braid provider. Version 0.6.0 later introduced the experimental QORVEX-MLKEM-BRAID-1 provider. The current 0.8.0 tree includes that experimental provider, but it remains unaudited, non-interoperable with Signal and without a production PCS guarantee.


## Incremental ML-KEM Braid SCKA provider

QORVEX 0.6.0 includes a native Rust sidecar and the Python adapter:

    from qorvex.braid import BraidSckaProvider
    from qorvex.spqr import QorvexSparseRatchet
    from qorvex.forward import EncryptedSessionStore

    ratchet = QorvexSparseRatchet(
        EncryptedSessionStore("sessions.sqlite3", b"unique-vault-password"),
        BraidSckaProvider(),
    )

The provider uses the incremental ML-KEM-768 API and stores its complete state through the encrypted SPQR session store. The sidecar binary bundled for Windows is located at qorvex/bin/qorvex-braid.exe. Set the QORVEX_BRAID_BINARY environment variable to select another executable.

Run the two-party demonstration:

    .\.venv\Scripts\python.exe examples\braid_two_device_demo.py

The demonstration creates a random shared secret locally. A real application MUST derive and authenticate the initial shared secret through a separately authenticated session-establishment protocol. The Braid SCKA authenticates its protocol chunks using a key derived from that shared secret; it does not independently authenticate a human identity or establish trust in a public key.

QORVEX-MLKEM-BRAID-1 is a QORVEX-specific wire profile. It uses its own JSON message envelope and chunk framing; it is not interoperable with Signal's SPQR/Braid protocol. The implementation has not undergone formal verification, independent review or cryptographic audit. The existence of incremental ML-KEM and matching two-party test vectors is not a proof of post-compromise security. Treat this as experimental research software.

The native crate source, build instructions and direct dependency licenses are in native/qorvex-braid. Third-party notices are listed in THIRD_PARTY_NOTICES.md.



## 0.6.1 â€” persistent SPQR network channel

The release adds qorvex.spqr_transport.SpqrTcpChannel, a persistent length-prefixed TCP channel for QorvexSparseRatchet messages. It supports one connection carrying repeated messages in both directions and can wrap sockets in a configured TLS context.

The two-device example is examples/spqr_tcp_two_device.py. Run it with the server role on one endpoint and the client role on the other. Both endpoints must receive the same 32-byte hex secret in QORVEX_SPQR_SECRET, provisioned through an authenticated independent channel. Set a local QORVEX_SPQR_STORE_PASSWORD on each device. For untrusted networks, configure --tls-cert/--tls-key on the server and --tls-ca on the client, or use a trusted VPN.

tests/test_pcs_recovery.py adds a controlled test in which an attacker replica first decrypts from a copied endpoint database and then is expected to fall behind after fresh post-snapshot ratchet entropy. A passing test is not a formal proof or independent audit; see SECURITY.md.


## 0.7.0 â€” SPQR state consistency and delayed-message handling

This release makes the Braid sidecar report the original outer SPQR epoch when it receives a delayed, already superseded Braid message. The SCKA state is left unchanged; SPQR then decides whether the corresponding old message chain is still retained and whether its AEAD authentication succeeds.

It adds tests for delayed delivery across retained epochs, real Braid session restart, AEAD rollback with a retry, concurrent sends, racing replay attempts, and stale Braid messages. The persistent transport API is now exported from the top-level qorvex package.

Validation is still experimental. Test fixtures verify the stated cases, not every asynchronous schedule or attacker strategy; see SECURITY.md.


## 0.8.0 â€” finite-state model checking

The project now includes an abstract TLA+ model of the outer SPQR state
machine under formal/model/. The model was checked with the official TLC
1.8.0 command-line tools. The completed finite configuration generated
2,895,377 states, of which 465,311 were distinct, and completed at depth 20
without an invariant violation. See formal/results/0.8.0-tlc-report.md for
the exact constants and checked invariants.

This is a bounded check of the abstract SPQR transition model. It does not
verify the concrete Rust Braid state machine or the Python implementation,
cryptographic primitives, identity bootstrap, channels, side channels or
memory behavior. It is not a formal proof of cryptographic security or a
production PCS guarantee.


## 0.9.0 â€” mutually authenticated post-quantum bootstrap

QORVEX 0.10.0 adds the experimental QORVEX-AUTH-1 four-message bootstrap.
It uses existing out-of-band pinned ML-DSA-65 identities and a signed
one-time ML-KEM-768 prekey published by the responder.

Handshake flow:

1. Initiator encapsulates to the responder's signed one-time prekey and sends
   a transcript-bound ML-DSA signature.
2. Responder verifies the initiator's pinned identity, consumes the one-time
   prekey, creates a fresh ephemeral ML-KEM-768 key pair, and signs its reply.
3. Initiator verifies the responder signature, encapsulates to the responder's
   ephemeral key and sends a signed HMAC-SHA-384 key-confirmation message.
4. Responder decapsulates, verifies the signature and confirmation MAC, installs
   its SPQR session and returns a distinct transcript-bound confirmation MAC.
   Initiator installs its SPQR session only after verifying this final MAC.

Both KEM shared secrets are combined by HKDF-SHA-384. The transcript binds the
protocol version, fixed algorithm suite, roles, both identity IDs, session ID,
application context, one-time prekey ID, nonces, KEM ciphertexts and signatures.
There is no algorithm fallback or caller-supplied shared secret.

### API

    from qorvex.bootstrap import AuthenticatedBootstrap

    # ratchet and sessions must share the same EncryptedSessionStore.
    alice = AuthenticatedBootstrap(alice_keys, alice_trust, alice_prekeys,
                                   alice_sessions, alice_ratchet)
    bob = AuthenticatedBootstrap(bob_keys, bob_trust, bob_prekeys,
                                  bob_sessions, bob_ratchet)

    bundle = bob_prekeys.generate(count=1)[0]
    context = b"app/conversation-123"

    session_id, message_1 = alice.initiate(bundle, context)
    message_2 = bob.respond(message_1, context)
    message_3 = alice.finish(message_2)
    message_4 = bob.complete(message_3)
    alice.confirm(message_4)  # installs Alice's SPQR session

Run a local end-to-end demonstration with a real SPQR + Braid provider:

    .\\.venv\\Scripts\\python.exe examples\\authenticated_bootstrap_demo.py

### Security boundaries

- Each party must already have pinned the other party's complete public
  identity in TrustStore after independently comparing its fingerprint.
  QORVEX-AUTH-1 does not solve first-contact identity verification or key
  transparency.
- Handshake messages are application payload bytes; the protocol does not
  provide a network listener, reliable delivery queue or traffic-metadata
  protection. Use the persistent transport with TLS or another authenticated
  network channel on untrusted networks.
- The responder consumes the one-time prekey before completing the handshake.
  If a crash occurs after consumption, the session fails closed and a new
  prekey is required.
- Ephemeral responder private material and pending key material are stored
  inside EncryptedSessionStore while the handshake is pending. The ephemeral
  private key and first KEM secret are removed from the pending record after
  successful installation; SQLite/SSD physical erasure is not guaranteed.
- The handshake is QORVEX-specific, experimental and not interoperable with
  Signal PQXDH or another standardized key exchange. It has not been formally
  verified or independently audited.
- Successful key confirmation demonstrates matching derived key material in
  the tested flow; it is not a proof of cryptographic security.

See SECURITY.md and SPECIFICATION.md before any deployment.

## Optional Signal SPQR reference backend

See [SIGNAL_SPQR_REFERENCE.md](SIGNAL_SPQR_REFERENCE.md) for the isolated adapter, its pinned upstream version, build procedure and AGPL licensing boundary.



## Persistent Signal SPQR reference sessions

QORVEX 0.11.0 adds an optional session manager and length-prefixed TCP transport
for SIGNAL-SPQR-REFERENCE-1. This profile stays separate from
QORVEX-MLKEM-BRAID-1 and QORVEX-SPQR-1.

- Persistent SPQR states, replay cache and outbox are stored through
  EncryptedSessionStore; session IDs are namespaced to avoid collisions.
- Application messages use the SPQR message key as input to a domain-separated
  HKDF-SHA256 derivation, then AES-256-GCM with a fresh 96-bit nonce.
- Application associated data can be bound to each envelope.
- The outbox retains the exact encrypted frame for retransmission after a lost
  connection or process restart. A pending message is removed only after the
  application calls acknowledge_outgoing following authenticated peer delivery
  confirmation. The TCP channel does not invent or silently assume such an ACK.
- The receiver stores accepted message IDs and rejects duplicates. The
  reference SPQR library's own chain-key checks remain active as a second layer.
- Out-of-order delivery is supported within the reference SPQR key-retention
  window; the test suite exercises reversed delivery of eight messages.
- The TCP transport supports externally configured TLS. Use authenticated TLS
  or another authenticated channel; the session's initial shared secret must
  come from an authenticated key-establishment process.

See SIGNAL_SPQR_REFERENCE.md for the standalone backend, its limitations,
pinned upstream source and AGPL licensing boundary.

## SPQR fault-injection lab

QORVEX 0.12.0 adds a deterministic fault-injection lab for the optional
SIGNAL-SPQR-REFERENCE-1 backend. It launches two independent Python endpoint
processes with separate encrypted databases and simulates packet loss,
retransmission after a crash, message reordering, corruption, duplication and
receiver restart. See tools/signal_spqr_lab/README.md and
vectors/signal_spqr_reference/cases.json.

The wire bytes are intentionally randomized by the upstream cryptographic RNG;
the fixed vectors reproduce scenario inputs and expected invariants, not fixed
ciphertext bytes. Passing these tests is not a formal security proof and does
not demonstrate Signal application, PQXDH or Triple Ratchet compatibility.

## SPQR performance benchmark — QORVEX 0.13.0

A repeatable local benchmark is available at
tools/signal_spqr_lab/benchmark.py, with methodology in
tools/signal_spqr_lab/BENCHMARK.md. It measures the separate encrypted SQLite
peer stores, Python and native SPQR process path, application-envelope latency,
throughput, sampled working set, concurrent sends and recovery after a sender
crash. Machine-specific reports are stored under benchmarks/results.

The benchmark is diagnostic only. Results are specific to the recorded hardware,
OS, Python and native build and must not be presented as universal throughput,
security or production-readiness claims.

### Persistent native SPQR worker (0.14.0)

The isolated Signal SPQR reference adapter now keeps one native worker alive per SignalSpqrReference instance. Requests are serialized per instance and still carry the complete opaque SPQR state; the Rust worker does not own or persist ratchet state. Use close() or a context manager for deterministic cleanup. One-shot mode remains available with SignalSpqrReference(persistent=False). This is a process-launch optimization, not a protocol or cryptographic change.

### Worker comparison and stress test (0.15.0)

Run python tools/signal_spqr_lab/benchmark_worker.py --count 40 --warmup 5 --concurrency 8 --output benchmarks/results/worker-comparison-0.15.0.json to compare one-shot and persistent SPQR worker execution on the current machine. The report includes sequential latency, concurrent independent-session load, and automatic recovery after forcibly terminating the native worker. Results are local diagnostics, not portable performance guarantees.

### Native SPQR worker pool (0.16.0)

SignalSpqrPool(max_workers=2) provides a bounded pool of persistent native SPQR workers. It implements the same initialize, send, and receive engine surface as SignalSpqrReference, so it can be supplied as the engine argument to SignalSpqrSession. Calls are distributed among idle workers; the waiting queue is bounded and overload is explicit. Use a context manager or call close().

### Pooled persistent sessions (0.17.0)

SignalSpqrSession now accepts any stateless engine implementing initialize, send, and receive. SignalSpqrPool satisfies this protocol and can be injected as the engine, allowing multiple encrypted sessions to share bounded native workers without changing their on-disk state or envelope format. The integration tests cover independent sessions, bidirectional traffic, restarts, crash recovery, and TCP transport.

### Worker resilience and soak diagnostics (0.18.0)

Persistent workers now use bounded exponential restart backoff. The pool exposes per-worker CPU and resident-memory telemetry when supported, adaptive queue backpressure, and graceful draining on shutdown. Set adaptive_queue=False for a fixed admission limit. Run python tools/signal_spqr_lab/soak_pool.py for a 2,000-operation local soak report.

### Parser fuzzing and bounded native input (0.19.0)

Run python tools/signal_spqr_lab/fuzz.py to repeat the deterministic robustness suite. It mutates application envelopes, feeds malformed JSON/schema records to the native line protocol, exercises randomized independent sessions, and injects a persistence failure. The Rust worker now bounds line-buffer growth before parsing oversized requests and drains the rejected line to resynchronize. Results are stored in benchmarks/results/fuzz-0.19.0.json.

### Differential SPQR execution testing (0.20.0)

Run python tools/signal_spqr_lab/differential.py to compare one-shot, persistent, and pooled execution. Tests cover all nine sender/receiver execution-mode pairs, bidirectional ratchet evolution, equivalent rejection of malformed messages, and valid recovery after rejection. All modes call the same pinned upstream Rust SPQR crate; this validates wrapper and process-path equivalence, not independent cryptographic implementations. Results are stored in benchmarks/results/differential-0.20.0.json.

### Phase 1.12 fuzzing

Run from the repository root: python tools/signal_spqr_lab/coverage_fuzz.py --iterations 512 --seed 4384
Corpus: fuzz/corpus/signal_spqr. Unexpected-exception artifacts: fuzz/artifacts/signal_spqr. JSON campaign result: fuzz/results/coverage-1.12.json. Coverage feedback currently tracks Python line execution; Rust internals are exercised through the native worker but are not compiler-instrumented for branch coverage.

### Phase 1.13 native Rust fuzzing

Build the separate feature-enabled target from native/signal-spqr-reference, setting PROTOC to the bundled protoc-37.0 executable and adding C:\msys64\mingw64\bin to PATH. Run cargo +stable-x86_64-pc-windows-gnu build --locked --features coverage-guided --target-dir target\coverage-guided. Then run tools/signal_spqr_lab/native_coverage_fuzz.py with the project virtualenv. The feature-enabled executable exposes --coverage-one-shot. Native request corpus: fuzz/corpus/native-rust/requests; crash artifacts: fuzz/artifacts/native-rust; report: fuzz/results/native-coverage-1.13.json. These are explicit Rust branch probes in QORVEX's adapter and receive outcome categories, not full LLVM branch coverage of the upstream SPQR crate.

### Phase 1.14 corpus minimization
Run the project virtualenv with tools/signal_spqr_lab/minimize_corpus.py. Original entries remain in fuzz/corpus/native-rust/requests. Minimized entries are written to fuzz/regressions/native-rust/minimized, with manifest fuzz/regressions/native-rust/manifest.json. Replay tests: tests/test_signal_spqr_native_regressions.py. The cross-mode suite checks supported operations only; malformed JSON remains a native parser fixture.
