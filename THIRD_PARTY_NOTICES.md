# Third-party notices

QORVEX's Python framework is licensed under the repository MIT license. The native qorvex-braid crate is dual-licensed under MIT OR Apache-2.0.

The native binary statically links or incorporates third-party Rust crates. Direct dependencies and their declared package licenses at the time of the QORVEX 0.6.0 build:

| Crate | Version | Declared license |
|---|---:|---|
| libcrux-ml-kem | 0.0.13 | Apache-2.0 |
| reed-solomon-erasure | 6.0.0 | MIT |
| anyhow | 1.0.105 | MIT OR Apache-2.0 |
| base64 | 0.22.1 | MIT OR Apache-2.0 |
| hkdf | 0.13.0 | MIT OR Apache-2.0 |
| hmac | 0.13.0 | MIT OR Apache-2.0 |
| rand | 0.10.5 | MIT OR Apache-2.0 |
| serde | 1.0.230 | MIT OR Apache-2.0 |
| serde_json | 1.0.157 | MIT OR Apache-2.0 |
| sha2 | 0.11.3 | MIT OR Apache-2.0 |

The native crate's Cargo.lock records the complete resolved dependency graph. Transitive dependencies may carry additional notices and license requirements. Consult each crate's manifest and the Cargo registry source corresponding to the locked version before redistributing modified builds.

libcrux-ml-kem source: https://github.com/cryspen/libcrux
reed-solomon-erasure source: https://github.com/darrenldl/reed-solomon-erasure


## TLA+ command-line model checker

- Project: TLA+ tools, tla2tools.jar, version 1.8.0.
- Source/release: https://github.com/tlaplus/tlaplus/tree/v1.8.0
- License: MIT (see the upstream repository license).
- Exact binary checksum: formal/tools/SHA256SUMS.txt.

The TLA+ jar is distributed unmodified. Any bundled third-party components
retain their respective upstream licenses and notices; consult the upstream
TLA+ release/source distribution before redistributing a modified jar.
## Signal Sparse Post-Quantum Ratchet reference adapter

The optional standalone binary under native/signal-spqr-reference depends on
Signal Messenger's SparsePostQuantumRatchet crate:

- Project: https://github.com/signalapp/SparsePostQuantumRatchet
- Package: spqr 1.7.0
- Pinned source commit: 3a69df8f01179fce970693f072b710a8ab8dc6c2
- License: AGPL-3.0-only
- Upstream license text: native/signal-spqr-reference/UPSTREAM-LICENSE.txt

The adapter process is isolated from the existing QORVEX-MLKEM-BRAID-1 binary.
The upstream Rust crate is linked into this separate executable. Its license
obligations must be reviewed before redistribution, especially if the adapter
is included in a larger product or exposed as a network service. The QORVEX
project MIT license does not replace the upstream AGPL terms.

The build helper downloads Protocol Buffers compiler 37.0 from the official
Protocol Buffers release and verifies archive SHA-256:
52c6d9c7e3172f1b4fdd4fe4701f6f743acd95a0cb8cbc8d780cf540ce98ec54.
