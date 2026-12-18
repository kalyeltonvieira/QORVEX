import base64
import os

import pytest

from qorvex.braid import BraidProviderError, BraidSckaProvider
from qorvex.forward import EncryptedSessionStore
from qorvex.spqr import QorvexSparseRatchet


def _providers():
    provider_a = BraidSckaProvider()
    provider_b = BraidSckaProvider()
    secret = os.urandom(32)
    state_a = provider_a.initialize(secret, "A2B")
    state_b = provider_b.initialize(secret, "B2A")
    return provider_a, provider_b, state_a, state_b


def test_braid_header_recovers_after_loss_and_reordering():
    provider_a, provider_b, state_a, state_b = _providers()

    messages = []
    for _ in range(3):
        message, epoch, key, state_a = provider_a.send(state_a)
        assert epoch == 0
        assert key is None
        messages.append(message)

    # Header is 96 bytes: two data chunks and one parity chunk.
    # Lose the first chunk and deliver the remaining chunks in reverse order.
    epoch, key, state_b = provider_b.receive(state_b, messages[2])
    assert epoch == 0
    assert key is None
    epoch, key, state_b = provider_b.receive(state_b, messages[1])
    assert epoch == 0
    assert key is None

    message, sending_epoch, output_key, state_b = provider_b.send(state_b)
    assert sending_epoch == 0
    assert output_key is not None
    assert output_key[0] == 1
    assert len(output_key[1]) == 32
    assert message["kind"] == "Ct1"


def test_braid_two_party_exchange_derives_matching_mlkem_keys_across_epochs():
    provider_a, provider_b, state_a, state_b = _providers()
    generated = {}
    matched_epochs = set()

    for _ in range(180):
        message_a, epoch_a, key_a, state_a = provider_a.send(state_a)
        received_epoch_b, received_key_b, state_b = provider_b.receive(
            state_b, message_a
        )
        assert received_epoch_b == epoch_a
        if key_a is not None:
            generated[("A", key_a[0])] = key_a[1]
        if received_key_b is not None:
            generated[("B", received_key_b[0])] = received_key_b[1]

        message_b, epoch_b, key_b, state_b = provider_b.send(state_b)
        received_epoch_a, received_key_a, state_a = provider_a.receive(
            state_a, message_b
        )
        assert received_epoch_a == epoch_b
        if key_b is not None:
            generated[("B", key_b[0])] = key_b[1]
        if received_key_a is not None:
            generated[("A", received_key_a[0])] = received_key_a[1]

        for key_epoch in {epoch for _, epoch in generated}:
            left = generated.get(("A", key_epoch))
            right = generated.get(("B", key_epoch))
            if left is not None and right is not None:
                assert left == right
                matched_epochs.add(key_epoch)
        if len(matched_epochs) >= 2:
            return

    pytest.fail(
        f"Braid completed only {len(matched_epochs)} matching key epochs in 180 rounds"
    )


def test_braid_rejects_tampered_authenticated_header():
    provider_a, provider_b, state_a, state_b = _providers()

    messages = []
    for _ in range(3):
        message, _, _, state_a = provider_a.send(state_a)
        messages.append(message)

    tampered = dict(messages[0])
    frame = bytearray(
        base64.urlsafe_b64decode(
            tampered["data"] + "=" * (-len(tampered["data"]) % 4)
        )
    )
    frame[32] ^= 0x01  # Change the first data byte but keep the valid chunk frame.
    tampered["data"] = base64.urlsafe_b64encode(frame).rstrip(b"=").decode("ascii")

    _, _, state_b = provider_b.receive(state_b, messages[1])
    with pytest.raises(BraidProviderError, match="authentication"):
        provider_b.receive(state_b, tampered)


def test_braid_provider_integrates_with_qorvex_sparse_ratchet_across_epochs(tmp_path):
    secret = os.urandom(32)
    password = b"qorvex-braid-integration-storage"
    session_id = "qorvex-braid-integration"

    store_a = EncryptedSessionStore(tmp_path / "alice.sqlite3", password)
    store_b = EncryptedSessionStore(tmp_path / "bob.sqlite3", password)
    alice = QorvexSparseRatchet(store_a, BraidSckaProvider())
    bob = QorvexSparseRatchet(store_b, BraidSckaProvider())
    alice.create(session_id, secret, "A2B")
    bob.create(session_id, secret, "B2A")

    for index in range(180):
        wire_a = alice.encrypt(session_id, f"alice-{index}".encode())
        received_b = bob.decrypt(session_id, wire_a)
        assert received_b.plaintext == f"alice-{index}".encode()

        wire_b = bob.encrypt(session_id, f"bob-{index}".encode())
        received_a = alice.decrypt(session_id, wire_b)
        assert received_a.plaintext == f"bob-{index}".encode()

        state_a = store_a.get(session_id)
        state_b = store_b.get(session_id)
        if state_a["epoch"] >= 2 and state_b["epoch"] >= 2:
            return

    pytest.fail(
        "QORVEX SPQR did not complete two authenticated Braid key updates "
        "on both endpoints"
    )


def test_braid_provider_rejects_invalid_shared_secret():
    provider = BraidSckaProvider()
    with pytest.raises(ValueError, match="32 bytes"):
        provider.initialize(b"short", "A2B")


def test_braid_recovers_after_repeated_message_loss():
    provider_a, provider_b, state_a, state_b = _providers()
    observed = {}

    for step in range(240):
        message_a, epoch_a, key_a, state_a = provider_a.send(state_a)
        if key_a is not None:
            observed[("A", key_a[0])] = key_a[1]
        if step % 9 != 0:
            received_epoch_b, received_key_b, state_b = provider_b.receive(
                state_b, message_a
            )
            assert received_epoch_b == epoch_a
            if received_key_b is not None:
                observed[("B", received_key_b[0])] = received_key_b[1]

        message_b, epoch_b, key_b, state_b = provider_b.send(state_b)
        if key_b is not None:
            observed[("B", key_b[0])] = key_b[1]
        if step % 13 != 0:
            received_epoch_a, received_key_a, state_a = provider_a.receive(
                state_a, message_b
            )
            assert received_epoch_a == epoch_b
            if received_key_a is not None:
                observed[("A", received_key_a[0])] = received_key_a[1]

        matching = {
            epoch
            for participant, epoch in observed
            if observed.get(("A", epoch)) is not None
            and observed.get(("B", epoch)) is not None
            and observed[("A", epoch)] == observed[("B", epoch)]
        }
        if len(matching) >= 2:
            return

    pytest.fail("Braid failed to recover after deterministic message loss")


def test_braid_stale_message_reports_original_outer_epoch_without_state_change():
    provider_a, provider_b, state_a, state_b = _providers()
    stale_message = None
    stale_outer_epoch = None

    for _ in range(240):
        message_a, outer_a, _key_a, state_a = provider_a.send(state_a)
        if stale_message is None and message_a["epoch"] == 1:
            stale_message = message_a
            stale_outer_epoch = outer_a
        received_epoch_b, _received_key_b, state_b = provider_b.receive(
            state_b, message_a
        )
        assert received_epoch_b == outer_a

        message_b, outer_b, _key_b, state_b = provider_b.send(state_b)
        received_epoch_a, _received_key_a, state_a = provider_a.receive(
            state_a, message_b
        )
        assert received_epoch_a == outer_b

        if stale_message is not None and state_b["epoch"] >= 4:
            break
    else:
        pytest.fail("Braid did not advance far enough for stale-message testing")

    assert stale_message is not None
    assert stale_outer_epoch is not None
    before = state_b.copy()
    old_epoch, output_key, after = provider_b.receive(state_b, stale_message)

    assert old_epoch == stale_outer_epoch
    assert output_key is None
    assert after == before
