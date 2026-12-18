from pathlib import Path
p = Path(r"D:\QORVEX\tests\test_signal_spqr_resilience.py")
s = p.read_text(encoding="utf-8")
old = '''    with SignalSpqrPool(
        max_workers=1,
        max_pending=16,
        adaptive_queue=True,
        target_latency_ms=1,
    ) as pool:
        state = pool.initialize(bytes([0x72]) * 32, "A2B")
        before = pool.stats["queue_limit"]
        pool.send(state)
        after = pool.stats["queue_limit"]
'''
new = '''    with SignalSpqrPool(
        max_workers=1,
        max_pending=16,
        adaptive_queue=True,
        target_latency_ms=10000,
    ) as pool:
        state = pool.initialize(bytes([0x72]) * 32, "A2B")
        before = pool.stats["queue_limit"]
        pool.target_latency_ms = 1
        pool.send(state)
        after = pool.stats["queue_limit"]
'''
if old not in s:
    raise SystemExit("Adaptive queue test body not found")
p.write_text(s.replace(old, new, 1), encoding="utf-8")
print("Adaptive queue test made deterministic")
