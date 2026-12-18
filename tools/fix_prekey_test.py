from pathlib import Path
p = Path(r"D:\QORVEX\tests\test_forward.py")
s = p.read_text(encoding="utf-8-sig")
old = '''    bundle["public_key"] = bundle["public_key"][:-1] + (
        "A" if bundle["public_key"][-1] != "A" else "B"
    )
'''
new = '''    bundle["public_key"] = (
        ("A" if bundle["public_key"][0] != "A" else "B")
        + bundle["public_key"][1:]
    )
'''
if old not in s:
    raise SystemExit("Expected brittle Base64 mutation not found")
p.write_text(s.replace(old, new, 1), encoding="utf-8")
print("Made prekey tampering test use a valid canonical Base64url string")
