import ast, re
from pathlib import Path
root = Path(r"D:\QORVEX")
p = root / "qorvex" / "__init__.py"
s = p.read_text(encoding="utf-8-sig")
if '"SignalSpqrEngine",' not in s:
    s = s.replace(
        '    "SignalSpqrPoolOverloaded",\n',
        '    "SignalSpqrPoolOverloaded",\n    "SignalSpqrEngine",\n',
        1,
    )
m = re.search(r"__all__ = \[(.*?)\n\]", s, re.S)
items = ast.literal_eval("[" + m.group(1) + "\n]")
items = sorted(set(items))
rendered = "__all__ = [\n" + "".join(f"    {item!r},\n" for item in items) + "]"
s = s[:m.start()] + rendered + s[m.end():]
p.write_text(s, encoding="utf-8")
t = root / "tests" / "test_signal_spqr_pool_integration.py"
s = t.read_text(encoding="utf-8").replace(
    "alice, _, alice_pool, bob_pool, _, _ = pair",
    "alice, _, alice_pool, _bob_pool, _, _ = pair",
)
t.write_text(s, encoding="utf-8")
print("Pool integration lint fixes applied")
