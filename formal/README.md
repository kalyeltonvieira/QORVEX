# QORVEX formal model — phase 0.8

This directory contains an abstract TLA+ model of the outer QORVEX-SPQR state
machine and a pinned copy of the official TLA+ command-line model checker.

## Successful finite-state check

The model in model/QorvexSPQR.tla was checked with TLC 1.8.0. The exact result
and constants are recorded in results/0.8.0-tlc-report.md.

The completed run generated 2,895,377 states, of which 465,311 were distinct,
reached search depth 20, left 0 states in the queue, and found no invariant
violation.

## Exact reproduction command

Requires Java 11+:

    cd formal/model
    java -XX:+UseParallelGC -jar ../tools/tla2tools.jar -config QorvexSPQR.cfg QorvexSPQR.tla

The binary used for the recorded result is pinned in tools/SHA256SUMS.txt.
It is TLA+ tools 1.8.0 from the official tlaplus/tlaplus project.

## Scope and limitations

This is an abstract model of the outer SPQR epoch/message-chain state machine.
It explores two peers, both traffic directions, bounded epochs, messages,
arbitrary delivery order, a bounded skipped-key set, replay and tampering
rejection, and epoch retention.

The model treats SCKA output as an abstract authenticated update. It does not
model ML-KEM arithmetic, the Rust incremental Braid state machine, HMAC/HKDF/
AES algorithms, TCP/TLS, side channels, memory safety, real endpoint
compromise, or initial-secret authentication. It assumes at most one
unmatched epoch update at a time. The successful check only applies to the
finite constants in model/QorvexSPQR.cfg.

The first, larger bidirectional search was stopped before completion because
of state-space growth. It is not counted as a verified result. The successful
report describes the smaller, completed configuration precisely.

A TLC pass is not a proof of the Python/Rust implementation, not a
cryptographic security proof, not a third-party audit and not a production
post-compromise-security guarantee.

## Upstream

- TLA+ tools: https://github.com/tlaplus/tlaplus
- Release v1.8.0: https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0
- TLA+ tools usage / Java 11+: https://github.com/tlaplus/tlaplus/blob/master/USE.md
