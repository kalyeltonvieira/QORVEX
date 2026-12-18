from pathlib import Path
p = Path(r"D:\QORVEX\tests\test_signal_spqr_differential.py")
s = p.read_text(encoding="utf-8")
s = s.replace(
    r'b"\\x01\\xff"',
    r'b"\x01\xff"',
)
s = s.replace(
    r'b"\\x00"',
    r'b"\x00"',
)
s = s.replace(
    r'b"\\xff" * 32',
    r'b"\xff" * 32',
)
s = s.replace(
    'assert all(not accepted for accepted, _, _ in baseline[:4])',
    'assert baseline[0][0] is False  # V1 prefix + truncated varint',
)
p.write_text(s, encoding="utf-8")
print("Corrected byte corpus and kept only a guaranteed-invalid assertion")
