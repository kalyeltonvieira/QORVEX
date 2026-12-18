from pathlib import Path
p = Path(r"D:\QORVEX\tools\apply_phase_1_11.py")
s = p.read_text(encoding="utf-8-sig")
needle = "from __future__ import annotations\n\nimport ast\n"
if needle not in s:
    raise SystemExit("Installer import block not found")
s = s.replace(needle, "from __future__ import annotations\n\nimport json\nimport ast\n", 1)
p.write_text(s, encoding="utf-8")
print("Corrected installer import block")
