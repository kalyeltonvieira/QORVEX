# QORVEX Technical Specification — Draft 0.4
**Core profile:** QORVEX-PQ-2 · **Signed message:** QORVEX-MSG-1 · **Forward-secure session:** QORVEX-FS-1  
**Status:** experimental design; not a standard; not independently audited.

## 1. Cryptographic suite
- KEM: ML-KEM-768 (NIST FIPS 203)
- KDF: HKDF-SHA-384 and HMAC-SHA-384
- AEAD: AES-256-GCM
- Digital signature: ML-DSA-65 (NIST FIPS 204)
- Randomness: OS-backed CSPRNG through the cryptographic backend
- Peer fingerprint: SHA-256 over canonical identity key material

QORVEX does not invent lattice arithmetic, a hash, KDF, cipher or signature primitive. The project defines the envelope/session formats, protocol composition, domain separation, peer pinning and lifecycle APIs.

## 2. Modules
| Module | Responsibility |
| --- | --- |
| QORVEX-KEM | ML-KEM-768 key generation, encapsulation, decapsulation |
| QORVEX-KDF | Domain-separated HKDF-SHA-384 and HMAC-SHA-384 chain steps |
| QORVEX-AEAD | AES-256-GCM |
| QORVEX-SIGN | ML-DSA-65 signing and verification |
| QORVEX-KEY | Encrypted PKCS#8 storage, identity, rotation and local revocation |
| QORVEX-ENVELOPE | QORVEX-PQ-2 encrypted payload format |
| QORVEX-TRUST | Explicit pinning of peer KEM and ML-DSA public keys |
| QORVEX-MESSAGING | Signed message envelope, validity and replay prevention |
| QORVEX-FS | One-time PQ prekey establishment and message key chains |
| QORVEX-SESSION | Encrypted SQLite session state |
| QORVEX-TCP | Optional length-prefixed transport of arbitrary QORVEX wire bytes |

## 3. QORVEX-FS-1 one-time prekey bundle

The recipient creates a set of independent ML-KEM-768 keypairs. For each, it produces this canonical signed object:
- v: integer 1
- protocol: QORVEX-FS-1-PREKEY
- recipient_kid: recipient's long-term identity key ID
- prekey_id: base64url 16-byte random identifier
- kem: ML-KEM-768
- public_key: base64url 1184-byte ML-KEM-768 public key
- issued_at and expires_at: Unix timestamps
- signature: ML-DSA-65 signature over all preceding fields

Signature context: QORVEX/FS-1/prekey. The initiator must resolve recipient_kid in its local TrustStore, verify the signature with the pinned ML-DSA public key, and reject expired, malformed or unsupported bundles. No static-key fallback exists when the one-time prekey pool is empty. Each published bundle must be allocated to one initiator only; this release does not include a network service to reserve and distribute unique prekey IDs, so the deploying application must prevent duplicate allocation.

Private prekeys are stored as encrypted PKCS#8 PEM files. The recipient atomically marks a prekey consumed before loading its private key. After processing the initial signed message, the private file is unlinked. A restart performs cleanup of consumed prekey files left behind by a crash.

## 4. Initial secret and directional chains

The initiator encapsulates to the signed one-time prekey and obtains a 32-byte shared secret and the 1088-byte KEM ciphertext.

The two parties derive:
- CK_A2B = HKDF-SHA384(shared_secret, salt=session_id, info=QORVEX-FS-1 initial-chain domain || prekey_id || initiator_id || responder_id || SHA384(context))[0:32]
- CK_B2A is the second 32-byte output from the same 64-byte HKDF expansion.

Initiator uses A2B as its sending chain and B2A as its receiving chain. Responder uses the reverse. Session ID is 32 random bytes.

## 5. QORVEX-FS-1 wire message

Canonical JSON UTF-8 object, with exactly:
- v: integer 1
- protocol: QORVEX-FS-1
- kind: init or message
- session_id: base64url 32-byte identifier
- sender_kid, recipient_kid
- prekey_id: string for init, null for chained messages
- kem_ct: base64url 1088-byte ML-KEM ciphertext for init, null for chained messages
- n: per-direction non-negative message counter
- context: base64url application/session context
- issued_at, expires_at: signed Unix timestamps
- nonce: base64url 12-byte AES-GCM nonce
- ct: base64url AES-GCM ciphertext including 16-byte tag
- signature: base64url ML-DSA-65 signature

Maximum message size is 16 MiB. Duplicate JSON keys, non-canonical encodings, extra/missing fields, invalid identifiers, wrong algorithms, invalid timestamps and malformed KEM ciphertexts are rejected.

The AES-GCM associated data is canonical JSON of every field except ct and signature. ML-DSA-65 signs canonical JSON containing the associated-data fields plus ct. Signature context: QORVEX/FS-1/message. Maximum message lifetime is 7 days; receiver permits 300 seconds of future clock skew.

## 6. Symmetric message-chain ratchet

For a 32-byte chain key CK:
- MK = HMAC-SHA384(CK, "QORVEX/FS-1/message-key")[0:32]
- CK_next = HMAC-SHA384(CK, "QORVEX/FS-1/chain-step")[0:32]

Each directional message counter consumes one MK; only CK_next and the counter remain in current state. The message key is not persisted in session state. Send and receive chains are independent.

The receiver accepts messages out of order within a window of at most 128 skipped message keys. Skipped keys are retained only until the corresponding messages arrive. A consumed counter without a retained skipped key is rejected as replay. Chain updates and state persistence occur in one SQLite write transaction; failed authentication rolls the state mutation back.

## 7. Forward secrecy properties and limits

QORVEX-FS-1 aims to provide:
1. **Initial post-quantum forward secrecy against later identity-key compromise:** an archived initial KEM ciphertext should not be decapsulable using the recipient's long-term identity key, because the session uses a separate one-time ML-KEM private key that is consumed and deleted.
2. **Per-message forward security of symmetric chains:** later chain state does not mathematically derive earlier message keys, assuming prior chain keys and message keys were not retained or recovered.

It does **not** provide:
- Post-compromise recovery / break-in recovery. A stolen current chain key reveals future keys in that direction until fresh independent entropy is mixed in.
- A classical Double Ratchet, Sparse Post-Quantum Ratchet, or Triple Ratchet.
- A continuous post-quantum key-agreement ratchet or key healing.
- Guaranteed secure deletion of private files, Python objects, OS paging data, SSD blocks, filesystem snapshots or backups.
- Global one-time prekey distribution, prekey reservation across devices, pool replenishment or static fallback.

Session state is encrypted at rest with a Scrypt-derived key and AES-256-GCM. SQLite is configured for rollback journaling and secure_delete. These are best-effort mitigations; they cannot guarantee removal of historical database pages from snapshots, backups or flash translation layers.

## 8. Key lifecycle and transport
The protocol relies on the existing local KeyManager, TrustStore, and encrypted key files. Peer fingerprints must be checked through an independent authenticated channel. One-time prekeys are consumed once; prekey pool exhaustion causes a hard failure rather than fallback to a long-lived static key.

The optional TCP framing helper moves opaque wire bytes; it is not TLS and exposes addresses, timing and message sizes. Applications control listener lifecycle, retries, persistence, firewall policy, delivery receipts and queueing.

## 9. Next security milestone
A future post-compromise-recovery layer should use a reviewed sparse continuous key-agreement protocol (SCKA) or another independently analyzed post-quantum ratchet. Do not improvise a new KEM braid or claim healing from the symmetric chain alone.

## 10. Production gate
Independent protocol review, official NIST test vectors and errata tracking, conformance/interoperability tests, fuzzing, dependency audit, side-channel review, operational key custody, replay/prekey lifecycle review and cryptographic audit.


# QORVEX-SPQR-1 — Generic Sparse Post-Quantum Ratchet Engine

Status: Draft 0.5.0. This section specifies the QORVEX ratchet-engine interface. It does not specify a concrete SCKA protocol and is not an ML-KEM Braid implementation.

## 1. SCKA provider contract

An application MUST inject an SCKA provider with the following operations:

- initialize(shared_secret, role) -> provider_state
- send(provider_state) -> (scka_message, sending_epoch, output_key, new_state)
- receive(provider_state, scka_message) -> (receiving_epoch, output_key, new_state)

provider_state and scka_message MUST be JSON objects or null where allowed. The provider MUST guarantee session key consistency, per-participant epoch uniqueness, sender epoch knowledge, receiver epoch knowledge and epoch agreement. The application MUST authenticate the peer and the SCKA protocol messages. QORVEX does not infer identity from an AEAD tag.

An output_key is either null or a pair (key_epoch, key), where key_epoch MUST equal the locally incorporated epoch plus one and key MUST be exactly 32 bytes. Epochs are unsigned integers represented in the wire format as JSON integers. Implementations MUST fail closed on gaps, duplicate output epochs or malformed provider state.

## 2. Root and chain derivation

Let SK be the initial 32-byte shared secret. QORVEX derives 96 bytes with HKDF-SHA-384, using the domain string QORVEX/SPQR-1/init. The outputs are RK0, CK_A2B, CK_B2A. An A2B endpoint uses CK_A2B for sending and CK_B2A for receiving; a B2A endpoint reverses the assignment.

For each new SCKA output secret K_e, derive 96 bytes with HKDF-SHA-384, with the previous root key as salt and QORVEX/SPQR-1/root || I2OSP(e, 8) as info. The outputs replace the root key and create new A2B/B2A sending and receiving chain keys.

For a chain key CK and one-based counter N, derive:
- CK_next = HMAC-SHA-384(CK, QORVEX/SPQR-1/chain || I2OSP(N, 8))[0:32]
- MK = HMAC-SHA-384(CK, QORVEX/SPQR-1/message || I2OSP(N, 8))[0:32]

## 3. Message protection

Each message contains v, protocol, session_id, epoch, n, scka, nonce and ct. The JSON encoding MUST be canonical (sorted keys, compact separators, UTF-8) and duplicate object keys MUST be rejected. The AEAD is AES-256-GCM with a fresh 96-bit nonce. Associated data is the canonical encoding of v, protocol, session_id, epoch, n and scka, followed by a zero byte and application-supplied associated data.

The message counter is one-based and monotonic within each epoch. A receiver MAY accept out-of-order messages by retaining up to 128 skipped message keys across epochs. A consumed counter MUST be rejected as replay. Implementations MUST reject message counters outside the configured skip window.

The decrypt operation MUST authenticate the AEAD before committing SCKA state, counters, skipped keys or chain-key advancement. QORVEX implements this property by performing decryption and encrypted session-state replacement inside one SQLite transaction.

## 4. Epoch retention and limits

The implementation prunes epoch and skipped-key state at least two epochs behind the relevant sending or receiving epoch. This reduces retained secret material but also limits delayed-message recovery. Deployments with different delivery requirements need an explicitly specified retention policy.

## 5. Security requirements and non-goals

The generic SPQR engine does not itself create fresh post-quantum entropy. Post-compromise security depends on the injected SCKA provider producing independent, authenticated, correctly synchronized epoch secrets after compromise. Version 0.5.0 ships no production SCKA or ML-KEM Braid provider and therefore MUST NOT be described as providing post-compromise recovery in an out-of-the-box deployment.

The SPQR AEAD layer authenticates ciphertext and headers but does not authenticate the sender's real-world identity. The surrounding protocol MUST bind the session and provider state to pinned peer identities. No classical Double Ratchet, Triple Ratchet, group protocol, multi-device protocol, formal proof or independent cryptographic audit is claimed.


# QORVEX-MLKEM-BRAID-1 — Experimental incremental ML-KEM SCKA profile

Status: Experimental draft, version 0.6.0. This is a QORVEX-specific protocol profile, not a wire-compatible implementation of Signal SPQR/Braid.

## 1. Primitive and initial state

The profile uses the incremental ML-KEM-768 API exposed by libcrux-ml-kem. It separates the public-key material into a 64-byte incremental header and a 1152-byte encapsulation-key vector. The incremental ML-KEM ciphertext is represented as CT1 (960 bytes) and CT2 (128 bytes); the ML-KEM shared secret is 32 bytes.

The two peers begin with the same 32-byte authenticated initial secret. The initial secret MUST come from an authenticated session-establishment protocol; this SCKA profile does not perform identity pinning or authenticate real-world identities on its own.

## 2. Authenticator

The profile keeps a 32-byte root key and a 32-byte HMAC key. For each update at epoch E, concatenate the previous root key and the update secret to form IKM, use a 32-byte all-zero salt, and expand 64 bytes with HKDF-SHA-256 using the info string:

QORVEX_MLKEM_BRAID_1_MLKEM768_SHA-256:Authenticator Update || I2OSP(E, 8)

The first 32 bytes replace the root key; the next 32 bytes replace the HMAC key.

The header authenticator is HMAC-SHA-256 over the profile identifier, the label :ekheader, the epoch and the 64-byte incremental header. The ciphertext authenticator is HMAC-SHA-256 over the profile identifier, the label :ciphertext, the epoch and CT1 || CT2. Tags are 32 bytes and MUST be verified before accepting the corresponding transition.

## 3. SCKA output secret

For an incremental ML-KEM shared secret SS and epoch E, derive the 32-byte SCKA output secret using HKDF-SHA-256 with an all-zero 32-byte salt and info:

QORVEX_MLKEM_BRAID_1_MLKEM768_SHA-256:SCKA Key || I2OSP(E, 8)

The output secret updates the outer SPQR root and creates new directional message chains. The SCKA provider reports the epoch in which its protocol message is sent and identifies the newly derived key as the next outer SPQR epoch.

## 4. Chunk transport

The incremental header, encapsulation-key vector, CT1 and CT2-plus-authenticator are split into fixed 64-byte data shards. The implementation adds Reed-Solomon parity shards, with parity count equal to the ceiling of half the data-shard count. Each frame carries a random transfer identifier, shard counts, shard index, payload length and shard bytes.

A receiver rejects mismatched transfer identifiers, inconsistent shard metadata, conflicting duplicates, oversized frames and non-zero reconstructed padding. The encoder cycles through shards so a lost frame can be retransmitted by later protocol messages. A receiver reconstructs a payload when enough distinct shards are available.

The JSON SCKA messages carry a version, protocol identifier, epoch, message kind and optional encoded chunk. The message kinds are Hdr, Ek, EkCt1Ack, Ct1, Ct2, Ct1Ack and None. State transitions are persisted as part of the outer encrypted SPQR state.

## 5. Security requirements and limitations

The outer SPQR AEAD authenticates the complete SCKA message as part of its canonical associated-data header. The inner Braid authenticator additionally binds the incremental header and CT1 || CT2 to the evolving SCKA authentication key. The initial secret MUST be bound to the intended peer identities by the application.

The implementation is a custom research protocol. It has no interoperability claim with Signal, no formal security proof, no independent audit and no verified PCS guarantee. Correct two-party operation, authenticated chunks and Reed-Solomon recovery tests do not prove post-compromise security. Applications MUST NOT use this profile for production secrets without independent cryptographic review.



# QORVEX 0.6.1 implementation addendum

The earlier 0.5.0 SPQR section above is historical. Release 0.6.0 added the experimental QORVEX-MLKEM-BRAID-1 provider described in this document. Release 0.6.1 adds a persistent TCP framing adapter in qorvex.spqr_transport:

- Four-byte unsigned network-order frame length followed by one canonical SPQR wire message.
- A persistent connection can carry multiple messages in both directions.
- The receiver enforces a 16 MiB frame ceiling and delegates protocol, replay and AEAD checks to QorvexSparseRatchet.
- connect_spqr and accept_spqr accept an optional configured ssl.SSLContext.
- The application remains responsible for authenticated initial-secret provisioning, certificate validation policy, identity binding, availability and delivery acknowledgements.

The 0.6.1 PCS regression test models a passive replica with a copied encrypted endpoint database. It checks initial compromise capability and whether that stale snapshot stops tracking after live peers exchange later SCKA entropy. This is a test of one scenario, not a proof of PCS or a substitute for independent review. The custom Braid profile remains experimental and non-interoperable with Signal.



# QORVEX 0.7.0 implementation addendum — delayed messages and state consistency

For an outer SPQR message containing a Braid control message with inner Braid epoch E, the corresponding outer ratchet epoch is E-1. When the Braid provider receives a control message whose epoch is older than its current SCKA state, it MUST leave current provider state unchanged and report E-1 to the SPQR engine. The SPQR engine MUST then accept or reject that delayed message using its normal retained-chain, counter, replay-window and AEAD checks. It MUST NOT roll back the SCKA provider state.

Braid messages with inner epoch zero are invalid because the experimental profile begins at epoch one. The 0.7.0 tests cover delayed messages within the configured two-epoch retention window, encrypted-state restart, AEAD rollback, concurrent sends and racing replay attempts.

These implementation rules and tests do not provide a formal security proof or independent audit. The custom ML-KEM Braid profile remains experimental.


# QORVEX 0.8.0 — abstract SPQR model-checking record

formal/model/QorvexSPQR.tla describes a bounded abstract two-party SPQR
state machine. It represents both message directions, epoch transitions,
queues, reordering, skipped-message keys, replay, tampering rejection and
retention pruning. The SCKA update is abstracted as an authenticated epoch
update; ML-KEM Braid internals and cryptographic operations are not modeled.

The completed TLC 1.8.0 run used MaxEpoch=2, MaxN=2, MaxSkip=1, Retention=2,
MaxQueue=2 and MaxId=4. It generated 2,895,377 states (465,311 distinct),
reached depth 20 and found no violation of the invariants listed in
formal/results/0.8.0-tlc-report.md.

This record establishes only that the abstract transition system satisfied
those invariants for that finite configuration. It is not a proof of
implementation correctness, cryptographic security, Braid correctness or
post-compromise security. A larger initial bidirectional run was interrupted
before completion and is not part of the passing result.



# QORVEX-AUTH-1 — four-message authenticated bootstrap (0.9.0)

## Parameters

- Protocol: QORVEX-AUTH-1
- Fixed suite: ML-KEM-768+ML-DSA-65+HKDF-SHA384+HMAC-SHA384
- Signature contexts:
  - QORVEX/AUTH-1/init
  - QORVEX/AUTH-1/response
  - QORVEX/AUTH-1/finish
- Maximum application context: 1024 bytes.
- Maximum handshake validity: 300 seconds.
- Identity identifiers are ASCII [A-Za-z0-9_-]{8,64}.
- Session IDs are 32 random bytes encoded as canonical base64url.

Both peers MUST already have the complete peer identity pinned in TrustStore
after independent fingerprint verification. There is no trust-on-first-use
fallback and no caller-supplied initial shared secret.

## Message 1 — initiator to responder

The initiator validates the responder's signed one-time prekey bundle against
the pinned responder ML-DSA identity. It creates a random session ID and nonce,
encapsulates to the one-time ML-KEM-768 public key, and signs the canonical
message. The signature covers protocol version, fixed suite, roles, both
identity IDs, session ID, application context, one-time prekey ID, bundle hash,
KEM ciphertext, nonce and timestamps.

## Message 2 — responder to initiator

The responder verifies the initiator signature using its pinned identity,
checks the application context and local one-time prekey bundle binding, and
atomically consumes the one-time prekey. It decapsulates the first KEM
ciphertext, generates a fresh ephemeral ML-KEM-768 key pair, and signs a
response containing the ephemeral public key, Message-1 hash, both identities,
roles, context hash, prekey ID and responder nonce.

The responder stores the ephemeral private key and first KEM secret only inside
the encrypted session store while the handshake is pending.

## Message 3 — initiator to responder

The initiator validates the responder signature and Message-1 transcript hash.
It encapsulates to the responder's ephemeral ML-KEM public key, producing a
second independent shared secret.

Let ss1 and ss2 be the two 32-byte ML-KEM shared secrets. Let T12 be
SHA-384 over the canonical Message-1 and Message-2 encodings with the
QORVEX-AUTH-1 domain separator. The HKDF-SHA-384 input key material is
ss1 || ss2; the salt is T12; the info binds protocol, roles, identity IDs,
session ID, context hash and prekey ID. HKDF emits three 32-byte values:
K_session, K_initiator_finished, and K_responder_finished.

The initiator sends the second KEM ciphertext, a MAC under
K_initiator_finished, and an ML-DSA-65 signature over the complete finish
message. The MAC and signature bind the finish payload to T12.

## Message 4 — responder to initiator

The responder verifies the initiator signature, decapsulates the second KEM
ciphertext, derives the same key schedule, and verifies the initiator key
confirmation. It then installs its SPQR session with role B2A and returns a
distinct MAC under K_responder_finished over the full three-message
transcript.

The initiator verifies the responder confirmation and installs its SPQR
session with role A2B. The derived 32-byte K_session is passed directly
into SPQR; the API does not expose it to the application.

## Persistent state and replay rules

Pending initiator and responder states are keyed by a reserved bootstrap
session ID in EncryptedSessionStore. Repeated identical Message 1 and Message 3
messages can receive their cached response/confirmation idempotently. Conflicting
messages for a previously used session ID are rejected. The initiator removes
its pending state after confirmation. The responder retains a completed
acknowledgement record for retry, but clears its ephemeral private key, first
KEM secret and master key after SPQR installation.

The one-time prekey is consumed before response publication. A crash after
consumption may abort that handshake; a fresh prekey is required. This is a
fail-closed tradeoff, not an automatic retry guarantee.

## Security scope

QORVEX-AUTH-1 is a QORVEX-specific experimental construction. It is not
Signal PQXDH and is not interoperable with Signal. It provides no identity
discovery or first-contact authentication: trust must be established
out-of-band. It does not protect traffic metadata. It has not received
independent cryptographic review, formal proof or interoperability testing.
The SPQR and Braid components retain their existing experimental limitations.
