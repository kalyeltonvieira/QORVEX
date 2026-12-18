from pathlib import Path
p = Path(r"D:\QORVEX\qorvex\signal_spqr.py")
s = p.read_text(encoding="utf-8-sig")
s = s.replace("from typing import Any\n", "from typing import Any, Self\n", 1)
s = s.replace("except Exception as exc:\n            responses.put(exc)", "except (OSError, ValueError) as exc:\n            responses.put(exc)", 1)
s = s.replace("def __enter__(self) -> SignalSpqrReference:", "def __enter__(self) -> Self:")
p.write_text(s, encoding="utf-8")
print("Final Ruff adjustments applied")
