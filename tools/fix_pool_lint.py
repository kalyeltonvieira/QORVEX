import ast, re
from pathlib import Path
root = Path(r"D:\QORVEX")
p = root / "qorvex" / "__init__.py"
s = p.read_text(encoding="utf-8-sig")
m = re.search(r"__all__ = \[(.*?)\n\]", s, re.S)
if not m:
    raise SystemExit("Could not locate __all__")
items = ast.literal_eval("[" + m.group(1) + "\n]")
new = "__all__ = [\n" + "".join(f"    {item!r},\n" for item in sorted(items)) + "]"
p.write_text(s[:m.start()] + new + s[m.end():], encoding="utf-8")
t = root / "tests" / "test_signal_spqr_pool.py"
s = t.read_text(encoding="utf-8")
s = s.replace("set(pid for pid in alice.worker_pids if pid is not None)", "{pid for pid in alice.worker_pids if pid is not None}")
s = s.replace("list[BaseException]", "list[Exception]")
s = s.replace("except BaseException as exc:", "except Exception as exc:")
t.write_text(s, encoding="utf-8")
print("Ruff fixes applied")
