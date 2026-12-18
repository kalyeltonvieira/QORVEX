from pathlib import Path
p = Path(r"D:\QORVEX\qorvex\signal_spqr.py")
s = p.read_text(encoding="utf-8-sig")
s = s.replace("import base64\n", "import atexit\nimport base64\n", 1)
s = s.replace("from typing import Any\n", "from types import TracebackType\nfrom typing import Any\n", 1)
s = s.replace("queue.Queue[bytes | BaseException | None]", "queue.Queue[bytes | Exception | None]")
s = s.replace("except BaseException as exc:\n            responses.put(exc)", "except Exception as exc:\n            responses.put(exc)")
s = s.replace(
    "        self._reader: threading.Thread | None = None\n",
    "        self._reader: threading.Thread | None = None\n        atexit.register(self.close)\n",
    1,
)
s = s.replace(
    "        with self._lock:\n            self._stop_worker()\n\n    def __enter__(self) -> \"SignalSpqrReference\":\n",
    "        with self._lock:\n            self._stop_worker()\n        atexit.unregister(self.close)\n\n    def __enter__(self) -> SignalSpqrReference:\n",
    1,
)
old = '''    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
'''
new = '''    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
'''
if old not in s:
    raise SystemExit("Could not locate worker cleanup methods")
s = s.replace(old, new, 1)
p.write_text(s, encoding="utf-8")
print("Worker lifecycle and typing fixed")
