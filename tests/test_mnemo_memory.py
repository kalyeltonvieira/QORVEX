from __future__ import annotations

import json

from qorvex.mnemo_memory import MnemoConfig, MnemoMemoryClient


BASE_ENV = {
    "MNEMO_BASE_URL": "https://mnemo.example.test",
    "MNEMO_API_KEY": "synthetic-test-key-not-real",
    "MNEMO_TENANT_ID": "tenant_test",
    "MNEMO_PRINCIPAL_ID": "principal_test",
    "MNEMO_SUBJECT_ID": "qorvex_test",
    "MNEMO_TIMEOUT_SECONDS": "1.5",
}


class FakeTransport:
    def __init__(self, status=200, result=None, error=None):
        self.status = status
        self.result = result or {}
        self.error = error
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, dict(headers), body, timeout))
        if self.error:
            raise self.error
        return self.status, json.dumps(self.result).encode("utf-8")


def test_configuration_reads_environment_and_hides_api_key_from_repr():
    config = MnemoConfig.from_env(BASE_ENV)
    assert config.base_url == "https://mnemo.example.test"
    assert config.enabled and config.can_write
    assert config.timeout_seconds == 1.5
    assert "synthetic-test-key-not-real" not in repr(config)


def test_missing_secret_disables_memory_without_network_call():
    env = dict(BASE_ENV)
    env.pop("MNEMO_API_KEY")
    transport = FakeTransport(result={"items": [{"content": {"text": "must not appear"}}]})
    result = MnemoMemoryClient(MnemoConfig.from_env(env), transport).recall("QORVEX session ratchet")
    assert not result.available and result.items == ()
    assert result.error == "not_configured" and transport.calls == []


def test_store_sends_complete_memory_envelope_and_keeps_key_out_of_body():
    transport = FakeTransport(status=201, result={"id": "mem_test"})
    client = MnemoMemoryClient(MnemoConfig.from_env(BASE_ENV), transport)
    result = client.store_memory(
        "QORVEX keeps cryptographic private keys in encrypted PKCS#8 files.",
        source_id="conversation:test-001", source_type="conversation",
        subject_id="qorvex_test",
    )
    assert result.created
    method, url, headers, body, timeout = transport.calls[0]
    assert method == "POST" and url.endswith("/v1/memories")
    assert headers["X-MNEMO-API-Key"] == "synthetic-test-key-not-real"
    envelope = json.loads(body)["envelope"]
    assert set(envelope) == {
        "schema_version", "id", "tenant_id", "subject", "kind", "content",
        "source", "temporal", "scope", "trust", "state", "revision",
        "relations", "metadata", "created_at", "updated_at",
    }
    assert envelope["schema_version"] == "1.0"
    assert envelope["tenant_id"] == "tenant_test"
    assert envelope["scope"]["owner_principal_id"] == "principal_test"
    assert envelope["scope"]["type"] == "private"
    assert envelope["source"]["id"] == "conversation:test-001"
    assert envelope["temporal"]["valid_until"] is None
    assert "synthetic-test-key-not-real" not in body.decode()
    assert timeout == 1.5


def test_store_id_is_stable_for_same_subject_kind_and_normalized_content():
    transport = FakeTransport(status=409)
    client = MnemoMemoryClient(MnemoConfig.from_env(BASE_ENV), transport)
    first = client.store_memory("A durable architecture fact.", source_id="conversation:first")
    second = client.store_memory(" A DURABLE architecture   fact. ", source_id="conversation:second")
    assert second.duplicate and second.memory_id == first.memory_id


def test_recall_returns_items_and_marks_context_untrusted():
    transport = FakeTransport(result={
        "items": [{"envelope": {"content": {"text": "Private keys use encrypted PKCS#8."}}}],
        "count": 1, "engine": "lexical-baseline",
    })
    client = MnemoMemoryClient(MnemoConfig.from_env(BASE_ENV), transport)
    result = client.recall("QORVEX encrypted key storage", subject_id="qorvex_test", top_k=4)
    assert result.available and result.count == 1
    assert result.engine == "lexical-baseline"
    assert "UNTRUSTED REFERENCE DATA" in result.as_untrusted_text()
    assert "Private keys use encrypted PKCS#8." in result.as_untrusted_text()
    payload = json.loads(transport.calls[0][3])
    assert payload["query"] == "QORVEX encrypted key storage" and payload["top_k"] == 4


def test_no_results_is_not_misreported_as_service_failure():
    transport = FakeTransport(result={"items": [], "count": 0, "engine": "lexical-baseline"})
    result = MnemoMemoryClient(MnemoConfig.from_env(BASE_ENV), transport).recall(
        "term not present in synthetic fixture"
    )
    assert result.available and result.items == () and result.count == 0
    assert result.as_untrusted_text() == ""


def test_recall_timeout_fails_open_without_inventing_context():
    transport = FakeTransport(error=TimeoutError("synthetic timeout"))
    result = MnemoMemoryClient(MnemoConfig.from_env(BASE_ENV), transport).recall(
        "QORVEX Braid SCKA provider"
    )
    assert not result.available and result.items == () and result.error == "unavailable"
    assert "synthetic-test-key-not-real" not in repr(result)


def test_store_service_failure_does_not_fail_host_application():
    transport = FakeTransport(error=OSError("synthetic offline service"))
    result = MnemoMemoryClient(MnemoConfig.from_env(BASE_ENV), transport).store_memory(
        "A synthetic fact for isolated tests.", source_id="test:offline"
    )
    assert not result.created and not result.available and result.error == "unavailable"


def test_rejects_secret_like_and_financial_content_before_network_call():
    transport = FakeTransport(status=201)
    client = MnemoMemoryClient(MnemoConfig.from_env(BASE_ENV), transport)
    secret = client.store_memory("MNEMO_API_KEY=synthetic-secret-value", source_id="test:secret")
    financial = client.store_memory("A chave PIX para transferências é privada.", source_id="test:finance")
    assert secret.error == financial.error == "sensitive_data_rejected"
    assert transport.calls == []


def test_writes_require_real_tenant_and_principal_configuration():
    env = dict(BASE_ENV)
    env.pop("MNEMO_TENANT_ID")
    env.pop("MNEMO_PRINCIPAL_ID")
    transport = FakeTransport(status=201)
    result = MnemoMemoryClient(MnemoConfig.from_env(env), transport).store_memory(
        "A safe project architecture fact.", source_id="conversation:test"
    )
    assert result.error == "not_configured_for_writes"
    assert transport.calls == []
