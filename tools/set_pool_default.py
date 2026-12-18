from pathlib import Path
root = Path(r"D:\QORVEX")
p = root / "qorvex" / "signal_spqr_pool.py"
s = p.read_text(encoding="utf-8")
s = s.replace("max_workers: int = 4,", "max_workers: int = 2,", 1)
p.write_text(s, encoding="utf-8")
p = root / "README.md"
s = p.read_text(encoding="utf-8-sig").replace(
    "SignalSpqrPool(max_workers=4)",
    "SignalSpqrPool(max_workers=2)",
)
p.write_text(s, encoding="utf-8")
p = root / "CHANGELOG.md"
s = p.read_text(encoding="utf-8-sig")
s = s.replace(
    "- Added crash-recovery, overload, concurrency, and pool-size benchmark coverage for 1, 2, 4, and 8 workers.\n",
    "- Added crash-recovery, overload, concurrency, and pool-size benchmark coverage for 1, 2, 4, and 8 workers.\n"
    "- Set the default pool size to 2 based on the local 16-caller benchmark; larger pools remain configurable.\n",
    1,
)
p.write_text(s, encoding="utf-8")
t = root / "tests" / "test_signal_spqr_pool.py"
s = t.read_text(encoding="utf-8")
if "def test_pool_default_size_matches_local_baseline" not in s:
    s += '''

def test_pool_default_size_matches_local_baseline() -> None:
    pool = SignalSpqrPool()
    try:
        assert pool.max_workers == 2
    finally:
        pool.close()
'''
t.write_text(s, encoding="utf-8")
print("Default pool size set to 2 from measured local benchmark")
