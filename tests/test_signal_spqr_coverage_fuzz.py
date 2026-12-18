import random

from qorvex.signal_spqr_session import _parse_envelope
from tools.signal_spqr_lab.coverage_fuzz import (
    SESSION_ID,
    LineCoverage,
    make_envelope_seed,
    mutate,
)


def test_mutations_are_deterministic_and_bounded():
    a, b = random.Random(1234), random.Random(1234)
    source = b"QORVEX coverage-guided fuzz seed"
    left = [mutate(source, a, 128) for _ in range(80)]
    right = [mutate(source, b, 128) for _ in range(80)]
    assert left == right
    assert all(isinstance(x, bytes) and len(x) <= 128 for x in left)

def test_envelope_seed_is_valid_and_canonical():
    _, message, nonce, ciphertext = _parse_envelope(make_envelope_seed(), SESSION_ID)
    assert message == b"\x01\x02\x03"
    assert len(nonce) == 12 and len(ciphertext) == 16

def test_line_coverage_observes_parser_execution():
    with LineCoverage() as coverage:
        _parse_envelope(make_envelope_seed(), SESSION_ID)
    assert any(name == "signal_spqr_session.py" for name, _ in coverage.lines)
