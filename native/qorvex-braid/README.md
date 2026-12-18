# QORVEX native ML-KEM Braid provider

This crate builds the qorvex-braid sidecar used by qorvex.braid.BraidSckaProvider.

It uses the incremental ML-KEM-768 API from libcrux-ml-kem to implement the QORVEX-specific QORVEX-MLKEM-BRAID-1 SCKA profile. It is not a port of Signal's Rust source and it is not wire-compatible with Signal SPQR/Braid.

## Windows build

The tested build on the maintainer's Windows environment used Rust stable with the GNU target and MSYS2 MinGW-w64:

    $env:PATH = "C:\msys64\mingw64\bin;" + $env:PATH
    cargo +stable-x86_64-pc-windows-gnu build --release

The resulting executable is:

    target\release\qorvex-braid.exe

Copy it to:

    ..\..\qorvex\bin\qorvex-braid.exe

The Python adapter finds the bundled Windows executable automatically. Set QORVEX_BRAID_BINARY to override the path.

## State handling

The sidecar accepts one JSON request on stdin and returns one JSON response on stdout. It does not keep long-lived process memory between calls. The serialized SCKA state contains private and intermediate protocol state, so the caller must store it only through QORVEX's encrypted session store and must never log it.

## Cryptographic status

This is experimental research code. It has not been formally verified, independently audited, or tested for interoperability with Signal. No production post-compromise-security guarantee is made. See the repository SECURITY.md.
