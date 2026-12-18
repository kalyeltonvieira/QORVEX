from pathlib import Path
p = Path(r"D:\QORVEX\tests\test_signal_spqr_differential.py")
s = p.read_text(encoding="utf-8")
start = s.index("def test_malformed_message_acceptance_is_equivalent_across_execution_modes():")
end = s.index("\n\ndef test_cross_mode_recovery_after_rejected_message", start)
new = '''def test_malformed_message_acceptance_is_equivalent_across_execution_modes():
    rng = random.Random(0xD1FF2026)
    candidates = [b"\\\\x01\\\\xff", b"", b"\\\\x00", b"\\\\xff" * 32]
    candidates.extend(
        rng.randbytes(rng.randrange(1, 96))
        for _ in range(128)
    )

    outcomes = {}
    for mode in MODES:
        with build_engine(mode) as engine:
            state = engine.initialize(SECRET, "B2A")
            results = []
            for candidate in candidates:
                try:
                    key, next_state = engine.receive(state, candidate)
                except (SignalSpqrReferenceError, ValueError, TypeError):
                    results.append((False, None, None))
                else:
                    results.append((True, key, next_state))
            outcomes[mode] = results

    baseline = outcomes["one-shot"]
    assert outcomes["persistent"] == baseline
    assert outcomes["pool"] == baseline
    assert all(not accepted for accepted, _, _ in baseline[:4])

    # Random byte strings that the upstream parser accepts must be accepted
    # identically by every execution path, with the same key and next state.
    assert len(baseline) == 132
    assert all(
        (not accepted) or isinstance(next_state, str)
        for accepted, _, next_state in baseline
    )
'''
p.write_text(s[:start] + new + s[end:], encoding="utf-8")
print("Differential fuzz now compares semantic outcomes instead of assuming all random bytes are invalid")
