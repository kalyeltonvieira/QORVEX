import json
import random

from tools.signal_spqr_lab.native_coverage_fuzz import (
    compact,
    mutate_bytes,
    mutate_request,
)


def test_mutation_is_deterministic_and_bounded():
    a,b=random.Random(123),random.Random(123)
    seed=b"valid SPQR message"
    x=[mutate_bytes(seed,a,128) for _ in range(50)]
    y=[mutate_bytes(seed,b,128) for _ in range(50)]
    assert x==y and all(len(item)<=128 for item in x)

def test_structured_receive_mutation_stays_single_json_line():
    request={"operation":"receive","state":"AA","message":"AQ"}
    changed=mutate_request(compact(request),random.Random(18))
    assert b"\n" not in changed and b"\r" not in changed
    assert isinstance(json.loads(changed),dict)

def test_invalid_json_mutation_stays_single_line():
    rng=random.Random(8)
    for _ in range(100):
        changed=mutate_request(b'{"operation":',rng)
        assert b"\n" not in changed and b"\r" not in changed
