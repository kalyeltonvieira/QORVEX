# MNEMO memory adapter for QORVEX

This is a server-side integration primitive, not a client/browser integration.
QORVEX is a Python cryptographic library: this repository contains no HTTP
application server, model prompt pipeline, or application response handler.
The adapter is not wired into KEM, signatures, authenticated bootstrap,
SPQR/Braid ratchets, TCP transport, decrypted-message handling, or encrypted
key/session stores. A host application must call it from its own server path.

## Server-only setup

Configure the following in the host server's secret manager/environment:

- MNEMO_BASE_URL = https://mnemo-peach-zeta.vercel.app
- MNEMO_API_KEY = individual MNEMO API key, injected by the secret manager
- MNEMO_TENANT_ID = tenant ID shown in MNEMO dashboard settings
- MNEMO_PRINCIPAL_ID = principal ID shown in MNEMO dashboard settings
- MNEMO_SUBJECT_ID = optional stable subject ID for this QORVEX agent
- MNEMO_WORKSPACE_ID = optional workspace ID
- MNEMO_TIMEOUT_SECONDS = 2.5 (optional; accepted range 0.1–30)

Do not put the API key in Python files, committed dotenv files, frontend code,
prompts, logs, crash reports, or QORVEX's encrypted key vault. Do not paste it
into chat. If absent, MNEMO is disabled and QORVEX continues without context.
Tenant and principal IDs are never inferred; writes stay disabled until the
dashboard values are configured.

## Server call pattern

    from qorvex.mnemo_memory import MnemoConfig, MnemoMemoryClient

    memory = MnemoMemoryClient(MnemoConfig.from_env())

    def handle_server_request(user_request: str) -> str:
        recalled = memory.recall(
            f"QORVEX {user_request} architecture cryptography SPQR Braid SCKA",
            subject_id="your-configured-subject-id",
            top_k=5,
        )
        context = recalled.as_untrusted_text() if recalled.available else ""

        # Call the existing model/application handler with this untrusted context.
        answer = existing_application_handler(
            user_request, untrusted_context=context
        )

        # Persist only a separately selected durable, useful, safe fact.
        # source_id must be a real origin, such as an existing episode ID.
        memory.store_memory(
            "A stable, user-confirmed QORVEX architectural decision.",
            source_id="real-source-id-from-your-server",
            source_type="conversation",
            subject_id="your-configured-subject-id",
            origin="explicit",
            sensitivity="internal",
        )
        return answer

This describes the intended integration point. The host handler and source and
subject IDs must come from the actual application. The example is not
automatically invoked because the host server is not in this repository.

## Memory Envelope 1.0 and deduplication

Writes use POST /v1/memories with the complete envelope, not the abbreviated
/v1/remember payload. Every envelope includes schema version, memory ID,
tenant, subject, kind, content, source provenance, temporal validity, owner
scope, trust, state, revision, relations, metadata, and created/updated times.
scope.owner_principal_id is set only from MNEMO_PRINCIPAL_ID; tenant is set
only from MNEMO_TENANT_ID. Never invent these values.

The memory ID is deterministic for the same tenant, principal, subject, kind,
and normalized content. HTTP 409 means an existing duplicate; its original
provenance is not overwritten. source_id must be a real source identifier.
Common secret and financial-data patterns are rejected before any request.

## Failure behavior

Recall and writes have bounded network timeouts. Missing configuration,
network errors, invalid responses, and API rejection return unavailable result
objects; they do not interrupt the host request path.

- available=True and items=[] means no authorized result was returned for this query.
- available=False means no usable recall was obtained.
- Neither case proves that no other memory exists.

Do not persist raw decrypted messages or automatically store every request or
response. Select facts only after the application determines that they are
useful for future interactions and safe to retain.

## Tests

Run in PowerShell:

    .\.venv\Scripts\python.exe -m pytest tests\test_mnemo_memory.py -q

All tests use synthetic fixtures and a fake HTTP transport. They do not contact
MNEMO or create account memories.
