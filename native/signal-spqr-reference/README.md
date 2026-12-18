# Signal SPQR reference adapter

This directory contains an isolated JSON/stdin adapter around the public API of
Signal's spqr crate. It is intentionally a separate executable and profile.

- Upstream repository: https://github.com/signalapp/SparsePostQuantumRatchet
- Upstream package: spqr 1.7.0
- Pinned commit: 3a69df8f01179fce970693f072b710a8ab8dc6c2
- Upstream license: AGPL-3.0-only (see UPSTREAM-LICENSE.txt)
- The adapter does not change or replace QORVEX-MLKEM-BRAID-1.

Build from PowerShell using .\build.ps1. The script obtains the official
Protocol Buffers compiler 37.0 only when absent and verifies its SHA-256 before
using it. It runs the Rust tests and builds the Windows GNU release executable.

The API operates on opaque, base64url-encoded SPQR serialized states and
messages. initialize requires a 32-byte shared secret and role A2B or B2A;
send returns a SPQR wire message, updated state and optional message key;
receive accepts the wire message and returns the updated state and optional
message key.

The opaque SPQR state contains authentication/bootstrap material in the form
defined by the upstream library. Persist it only in encrypted storage. The
secret used to initialize both parties must come from an authenticated key
establishment protocol. QORVEX-AUTH-1 is a proprietary experimental handshake
and is not Signal PQXDH.

This adapter exposes the SPQR crate's standalone API; it does not make QORVEX
wire-compatible with Signal's mobile applications, PQXDH, or Triple Ratchet.
Cross-implementation interoperability remains unverified until independent
test vectors and endpoint tests pass.

Distribution of the upstream crate and this linked adapter has AGPL-3.0-only
implications. Review the license and obtain legal advice before redistributing
this executable as part of a product under a different license.
