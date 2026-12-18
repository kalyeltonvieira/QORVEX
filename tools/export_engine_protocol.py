import ast, re
from pathlib import Path
p = Path(r"D:\QORVEX\qorvex\__init__.py")
s = p.read_text(encoding="utf-8-sig")
m = re.search(r"__all__ = \[(.*?)\n\]", s, re.S)
items = ast.literal_eval("[" + m.group(1) + "\n]")
if "SignalSpqrEngine" not in items:
    items.append("SignalSpqrEngine")
items = sorted(items)
rendered = "__all__ = [\n" + "".join(f"    {item!r},\n" for item in items) + "]"
s = s[:m.start()] + rendered + s[m.end():]
p.write_text(s, encoding="utf-8")
print("SignalSpqrEngine added to public exports")
