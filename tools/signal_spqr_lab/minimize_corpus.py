from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import time
from pathlib import Path
from typing import Any

from native_coverage_fuzz import CORPUS as SOURCE_CORPUS
from native_coverage_fuzz import DEFAULT_BINARY, run_one

ROOT = Path(__file__).resolve().parents[2]
REGRESSION_ROOT = ROOT / "fuzz/regressions/native-rust"
MINIMIZED = REGRESSION_ROOT / "minimized"
MANIFEST = REGRESSION_ROOT / "manifest.json"

def preserves(binary: Path, candidate: bytes, target: frozenset[int]) -> bool:
    try:
        features, _ = run_one(binary, candidate)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return False
    return frozenset(features) == target

def minimize_bytes(binary: Path, original: bytes, target: frozenset[int]) -> bytes:
    current = original.replace(b"\r", b" ").replace(b"\n", b" ")
    granularity = 2
    while len(current) >= 2:
        chunk = math.ceil(len(current) / granularity)
        reduced = False
        for start in range(0, len(current), chunk):
            candidate = current[:start] + current[start + chunk:]
            if candidate and len(candidate) < len(current) and preserves(binary, candidate, target):
                current = candidate
                granularity = max(2, granularity - 1)
                reduced = True
                break
        if not reduced:
            if granularity >= len(current):
                break
            granularity = min(len(current), granularity * 2)
    try:
        obj = json.loads(current)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return current
    if not isinstance(obj, dict):
        return current
    for key in list(obj):
        candidate_obj = dict(obj)
        candidate_obj.pop(key)
        candidate = json.dumps(candidate_obj, sort_keys=True, separators=(",", ":")).encode()
        if candidate and preserves(binary, candidate, target):
            current, obj = candidate, candidate_obj
    for key, value in list(obj.items()):
        if not isinstance(value, str):
            continue
        replacements = ["", value[:1], value[-1:]]
        width = len(value)
        while width > 1:
            width //= 2
            replacements.extend((value[:width], value[-width:]))
        for replacement in dict.fromkeys(replacements):
            candidate_obj = dict(obj)
            candidate_obj[key] = replacement
            candidate = json.dumps(candidate_obj, sort_keys=True, separators=(",", ":")).encode()
            if candidate != current and preserves(binary, candidate, target):
                current, obj, value = candidate, candidate_obj, replacement
    return current

def minimize_corpus(binary: Path = DEFAULT_BINARY, max_cases: int = 100) -> dict[str, Any]:
    if not binary.is_file():
        raise FileNotFoundError(binary)
    source_files = sorted(SOURCE_CORPUS.glob("*.json"))[:max_cases]
    if not source_files:
        raise FileNotFoundError(SOURCE_CORPUS)
    MINIMIZED.mkdir(parents=True, exist_ok=True)
    entries, regression_cases = [], []
    before_total = after_total = 0
    started = time.perf_counter()
    allowed = {
        "initialize": {"operation", "shared_secret", "role"},
        "send": {"operation", "state"},
        "receive": {"operation", "state", "message"},
    }
    for source in source_files:
        original = source.read_bytes()
        features, _ = run_one(binary, original)
        target = frozenset(features)
        minimized = minimize_bytes(binary, original, target)
        min_features, response = run_one(binary, minimized)
        if frozenset(min_features) != target:
            raise RuntimeError(f"coverage signature changed for {source.name}")
        digest = hashlib.sha256(minimized).hexdigest()
        output = MINIMIZED / f"{digest}.json"
        output.write_bytes(minimized)
        before, after = len(original), len(minimized)
        before_total += before
        after_total += after
        item = {
            "source_sha256": hashlib.sha256(original).hexdigest(),
            "minimized_sha256": digest,
            "file": output.name,
            "original_bytes": before,
            "minimized_bytes": after,
            "reduction_percent": round(100 * (1 - after / before), 2) if before else 0,
            "probe_ids": sorted(target),
            "native_response": response,
        }
        entries.append(item)
        try:
            request = json.loads(minimized)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(request, dict) and request.get("operation") in allowed and set(request) == allowed[request["operation"]]:
            regression_cases.append({
                "id": digest[:16],
                "request": request,
                "probe_ids": sorted(target),
                "expected_native_response": response,
            })
    total_elapsed = time.perf_counter() - started
    manifest = {
        "version": "0.23.0",
        "phase": "1.14",
        "source_corpus": str(SOURCE_CORPUS),
        "case_count": len(entries),
        "cross_mode_regression_count": len(regression_cases),
        "original_bytes_total": before_total,
        "minimized_bytes_total": after_total,
        "aggregate_reduction_percent": round(100 * (1 - after_total / before_total), 2) if before_total else 0,
        "elapsed_seconds": round(total_elapsed, 3),
        "cases": regression_cases,
        "minimization": entries,
        "regression_modes": ["one-shot", "persistent", "pool"],
        "limitations": [
            "Original fuzz corpus remains unchanged.",
            "Only supported operations are replayed across the public engine interface.",
            "Malformed JSON and unsupported operation cases remain native parser fixtures.",
            "Probe preservation is not upstream SPQR internal branch coverage.",
        ],
    }
    REGRESSION_ROOT.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "version": "0.23.0",
        "source_cases": len(entries),
        "cross_mode_regressions": len(regression_cases),
        "original_bytes": before_total,
        "minimized_bytes": after_total,
        "reduction_percent": manifest["aggregate_reduction_percent"],
        "elapsed_seconds": round(total_elapsed, 3),
        "manifest": str(MANIFEST),
    }

def main():
    parser = argparse.ArgumentParser(description="QORVEX corpus minimization and regression manifest")
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--max-cases", type=int, default=100)
    args = parser.parse_args()
    print(json.dumps(minimize_corpus(args.binary, args.max_cases), indent=2))

if __name__ == "__main__":
    main()
