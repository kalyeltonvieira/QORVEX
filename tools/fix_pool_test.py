from pathlib import Path
p = Path(r"D:\QORVEX\tests\test_signal_spqr_pool.py")
s = p.read_text(encoding="utf-8")
start = s.index("def test_pool_reports_bounded_queue_overload() -> None:")
s = s[:start] + '''def test_pool_reports_bounded_queue_overload() -> None:
    pool = SignalSpqrPool(max_workers=1, max_pending=0)
    entered = threading.Event()
    release = threading.Event()
    original = pool._engines[0].initialize

    def blocked_initialize(secret: bytes, role: str) -> str:
        entered.set()
        release.wait(5)
        return original(secret, role)

    pool._engines[0].initialize = blocked_initialize
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(
                pool.initialize, bytes([0x61]) * 32, "A2B"
            )
            assert entered.wait(2)
            with pytest.raises(SignalSpqrPoolOverloaded):
                pool.initialize(bytes([0x62]) * 32, "A2B")
            release.set()
            assert future.result(timeout=10)
    finally:
        release.set()
        pool.close()
'''
p.write_text(s, encoding="utf-8")
print("Overload test now propagates worker-thread failures")
