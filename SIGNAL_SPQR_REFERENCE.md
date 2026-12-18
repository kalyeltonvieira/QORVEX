# Signal SPQR reference backend (experimental)

QORVEX now has an optional isolated adapter for the public SPQR API from Signal's
SparsePostQuantumRatchet repository. It is a separate protocol implementation
and must not be substituted for the QORVEX SCKA provider.

## Build

From PowerShell:

    Set-Location D:\QORVEX\native\signal-spqr-reference
    .\build.ps1

The build script downloads Protocol Buffers 37.0 only if it is not cached locally,
verifies the official Windows x64 archive against SHA-256
52c6d9c7e3172f1b4fdd4fe4701f6f743acd95a0cb8cbc8d780cf540ce98ec54, sets PROTOC,
runs the Rust test suite and builds the standalone executable.

## Python API

    from qorvex.signal_spqr import SignalSpqrReference

    engine_a = SignalSpqrReference()
    engine_b = SignalSpqrReference()

    state_a = engine_a.initialize(shared_secret_32_bytes, "A2B")
    state_b = engine_b.initialize(shared_secret_32_bytes, "B2A")

    message, sending_key, state_a = engine_a.send(state_a)
    receiving_key, state_b = engine_b.receive(state_b, message)

    assert sending_key == receiving_key

Each side must independently have the same authenticated 32-byte initialization
secret and use opposite directions. The serialized state is opaque protocol
state; persist it only through encrypted storage. Keep the returned SPQR message
and message key associated: the key is the SPQR transport/message key, not an
SCKA secret for QORVEX-SPQR-1.

## Boundaries

- Pinned upstream commit: 3a69df8f01179fce970693f072b710a8ab8dc6c2.
- Upstream library: spqr 1.7.0.
- Upstream code license: AGPL-3.0-only; see
  native/signal-spqr-reference/UPSTREAM-LICENSE.txt.
- The build pins the upstream commit, but does not prove wire compatibility with
  a Signal client deployment.
- This adapter does not implement Signal PQXDH or Triple Ratchet.
- QORVEX-AUTH-1 is not Signal PQXDH.
- The current QORVEX Braid SCKA and the reference SPQR backend remain separate.
- The optional backend has not been independently audited or formally verified
  as integrated into QORVEX.

Review AGPL obligations before redistribution, and do not imply that the
project's MIT license overrides the upstream code's AGPL-3.0-only terms.

## Persistência e transporte na QORVEX 0.11.0

O wrapper de sessão e transporte fica nos módulos
qorvex.signal_spqr_session e qorvex.signal_spqr_transport. Ele reutiliza
EncryptedSessionStore em uma namespace de IDs separada.

Exemplo de inicialização e envio:

    from qorvex.forward import EncryptedSessionStore
    from qorvex.signal_spqr_session import SignalSpqrSession

    store = EncryptedSessionStore("sessions.sqlite3", storage_password)
    session = SignalSpqrSession(store)
    session.create("chat-session-01", authenticated_secret_32_bytes, "A2B")

    outbound = session.send("chat-session-01", b"hello", associated_data=b"chat-v1")
    # Deliver outbound.wire using an authenticated transport.

No receptor, o peer cria a mesma sessão com a direção B2A e o mesmo segredo
autenticado, então chama receive(session_id, outbound.wire, associated_data).
O retorno inclui message_id e plaintext autenticado.

### Retentativa e confirmação

pending_outgoing(session_id) recupera envelopes não confirmados;
retransmit(session_id, message_id) devolve exatamente os mesmos bytes sem
avançar o ratchet; acknowledge_outgoing remove a entrada depois que a camada
de aplicação recebeu confirmação autenticada do peer. O canal TCP não cria um
ACK de aplicação por conta própria.

A recepção aceita entregas fora de ordem dentro da janela de retenção configurada
pela referência SPQR. A camada QORVEX também mantém um cache limitado de IDs
recentes e rejeita replay. Mensagens muito antigas podem deixar de ser
decifráveis quando expiram as chaves de recepção da referência.

O transporte fornece framing de comprimento e TLS opcional por SSLContext.
TLS precisa estar configurado corretamente para autenticar o peer; o segredo
inicial do SPQR também precisa vir de um processo autenticado.

A integração continua experimental. Ela não altera a crate oficial, não produz
o formato de mensagens do aplicativo Signal e não implementa PQXDH nem Triple
Ratchet. Estados e mensagens desse perfil não podem ser usados no backend
QORVEX-MLKEM-BRAID-1.

## Laboratório de falhas multi-processo — QORVEX 0.12.0

O laboratório em tools/signal_spqr_lab/endpoint.py inicia cada peer como um
processo Python independente, com banco SQLite criptografado próprio. A suíte
tests/test_signal_spqr_lab.py coordena os processos e injeta falhas nos frames
serializados: perda, reordenação, duplicação, corrupção e reinício abrupto.

Os vetores em vectors/signal_spqr_reference/cases.json fixam segredo de teste,
papéis, sessão, associated data e plaintexts. Os bytes do wire não são fixos,
pois a referência usa RNG criptográfico do sistema operacional. O objetivo é
reproduzir cenários e verificar invariantes, não publicar ciphertexts estáticos.

Execute com:
    .\.venv\Scripts\python.exe -m pytest -q tests/test_signal_spqr_lab.py

Os cenários não simulam todos os comportamentos da Internet, TLS, congestionamento
ou falhas de kernel e não constituem prova formal, auditoria ou teste de
compatibilidade com o aplicativo Signal.

## Persistent worker (QORVEX 0.14.0)

The Python adapter reuses a line-oriented native process per SignalSpqrReference instance. Each JSON line is one independent request and each response is one JSON line. The adapter serializes calls to that worker, enforces timeouts and response-size limits, and exposes close(), context-manager support, and process_id. The native process retains no session or ratchet state: each request includes the complete serialized state and each response returns the next state. For one-process-per-operation compatibility, pass persistent=False.

## Worker comparison and recovery test (QORVEX 0.15.0)

The worker benchmark compares persistent=False with the default persistent mode under the same local native binary. It reports median/P95 latency, throughput, concurrency behavior, PID reuse, and recovery after an unexpected native process exit. The stress regression tests use independent serialized ratchet states and verify that one worker can safely serve concurrent callers by serializing requests. No cryptographic state is held only in the worker.

## Native worker pool (QORVEX 0.16.0)

The optional SignalSpqrPool accepts between 1 and 8 workers and a bounded pending queue. It implements the same stateless engine interface as SignalSpqrReference, so SignalSpqrSession can use it without changing the persisted session format. Every operation still supplies its serialized ratchet state. Run python tools/signal_spqr_lab/benchmark_pool.py to compare 1, 2, 4, and 8 workers using 32 independent sessions and up to 16 concurrent callers.

## Session-manager integration (QORVEX 0.17.0)

The session manager now types its engine dependency through a structural SignalSpqrEngine protocol. A single SignalSpqrReference or a SignalSpqrPool can be supplied. The same encrypted state format, per-session namespace, application envelope, outbox, inbox replay cache, and delivery-confirmation semantics remain in use. Pool workers are execution resources only; they do not hold session state.

## Worker resilience (QORVEX 0.18.0)

Unexpected native worker exits are tracked and subsequent starts use exponential backoff from 50 ms up to 2 seconds. Pool statistics include PID, alive state, operation/error counts, restart counters, CPU time/percentage and RSS where available. Queue admission uses AIMD: slow/error operations reduce the pending limit, while sustained fast operations raise it gradually up to max_pending. Set adaptive_queue=False to disable adaptation. Graceful close stops admission and waits for active calls; a drain timeout leaves workers alive and can be retried. The soak tool performs 2,000 operations and records periodic resource samples.

## Native input limits and fuzz coverage (QORVEX 0.19.0)

The long-running Rust worker reads bounded lines: it retains at most the configured request limit plus CRLF allowance, drains the rest of oversized input, emits a size error, and continues with the next request. Tests cover malformed JSON, schema rejection, oversized-line draining, CRLF, and valid follow-up requests. Python tests include 512 seeded envelope mutations with state snapshots, randomized payload delivery across independent sessions, and an injected SQLite mutation failure.

## Differential execution-path testing (QORVEX 0.20.0)

The differential suite compares one-shot subprocess execution, a persistent native worker, and the worker pool. It crosses all sender and receiver mode combinations, checks equality of 32-byte message keys in both directions, advances several ratchet rounds, compares acceptance/rejection for malformed inputs, and verifies a valid message can be processed after rejection. The native engine in every mode is the same pinned upstream SPQR crate, so this is not cross-implementation cryptographic verification.
