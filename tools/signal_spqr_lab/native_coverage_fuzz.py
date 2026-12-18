from __future__ import annotations

import argparse
import base64
import hashlib
import json
import random
import subprocess
import time
from collections import Counter
from pathlib import Path
from typing import Any

from qorvex.signal_spqr import SignalSpqrReference

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BINARY = ROOT / "native/signal-spqr-reference/target/coverage-guided/debug/qorvex-signal-spqr-reference.exe"
CORPUS = ROOT / "fuzz/corpus/native-rust/requests"
ARTIFACTS = ROOT / "fuzz/artifacts/native-rust"
RESULTS = ROOT / "fuzz/results"
BRANCHES = {
    0:"decode.empty",1:"decode.nonempty",2:"decode.encoded_size_rejected",
    3:"decode.base64url_accepted",4:"decode.base64url_rejected",
    5:"decode.decoded_size_rejected",6:"decode.noncanonical_rejected",
    7:"decode.canonical_accepted",10:"operation.initialize",11:"operation.send",
    12:"operation.receive",13:"operation.unsupported",14:"initialize.role_A2B",
    15:"initialize.role_B2A",16:"initialize.role_rejected",20:"initialize.spqr_success",
    21:"initialize.spqr_error",22:"send.spqr_success",23:"send.spqr_error",
    24:"receive.spqr_success",25:"receive.message_decode_error",
    26:"receive.epoch_out_of_range",27:"receive.other_error",30:"request.json_accepted",
    31:"request.json_rejected",40:"line_reader.eof",41:"line_reader.newline",
    42:"line_reader.eof_without_newline",43:"line_reader.oversized",
    44:"run.input_size_rejected",45:"run.empty_line",
}

def b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

def b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

def compact(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()

def mutate_bytes(data: bytes, rng: random.Random, maximum: int = 4096) -> bytes:
    raw = bytearray(data or b"\x00")
    op = rng.randrange(7)
    if op == 0:
        for _ in range(rng.randint(1, min(4, len(raw)))):
            i = rng.randrange(len(raw)); raw[i] ^= 1 << rng.randrange(8)
    elif op == 1:
        raw[rng.randrange(len(raw))] = rng.randrange(256)
    elif op == 2 and len(raw) > 1:
        i = rng.randrange(len(raw)); del raw[i:i+rng.randint(1, min(16, len(raw)-i))]
    elif op == 3:
        i = rng.randrange(len(raw)+1); raw[i:i] = rng.randbytes(rng.randint(1, 8))
    elif op == 4:
        raw = raw[:rng.randrange(1, len(raw)+1)]
    elif op == 5:
        i = rng.randrange(len(raw)); chunk = raw[i:i+rng.randint(1, min(8, len(raw)-i))]
        j = rng.randrange(len(raw)+1); raw[j:j] = chunk
    else:
        raw.extend(rng.randbytes(rng.randint(1, 8)))
    return bytes(raw[:maximum]).replace(b"\r", b" ").replace(b"\n", b" ")

def mutate_request(raw: bytes, rng: random.Random) -> bytes:
    try:
        request = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return mutate_bytes(raw, rng)
    if isinstance(request, dict) and request.get("operation") == "receive" and isinstance(request.get("message"), str) and rng.random() < 0.8:
        try:
            message = b64d(request["message"])
        except (ValueError, TypeError):
            return mutate_bytes(raw, rng)
        request["message"] = b64e(mutate_bytes(message, rng) or b"\x00")
        return compact(request)
    return mutate_bytes(raw, rng)

def seed_requests() -> list[bytes]:
    secret = hashlib.sha256(b"QORVEX phase 1.13 native seed").digest()
    with SignalSpqrReference(persistent=True) as sender, SignalSpqrReference(persistent=True) as receiver:
        send_state = sender.initialize(secret, "A2B")
        receive_state = receiver.initialize(secret, "B2A")
        message, send_key, _ = sender.send(send_state)
        receive_key, _ = receiver.receive(receive_state, message)
        if send_key != receive_key:
            raise RuntimeError("native seed exchange failed")
    receive = {"operation":"receive", "state":receive_state, "message":b64e(message)}
    return [
        compact(receive),
        compact({"operation":"receive","state":receive_state,"message":b64e(b"\x01\xff")}),
        compact({"operation":"receive","state":receive_state,"message":b64e(b"\x01")}),
        compact({"operation":"receive","state":receive_state,"message":b64e(bytes(range(32)))}),
        compact({"operation":"receive","state":receive_state,"message":"***"}),
        compact({"operation":"receive","state":receive_state,"message":""}),
        compact({"operation":"receive","state":"!","message":b64e(message)}),
        compact({"operation":"initialize","shared_secret":b64e(secret),"role":"A2B"}),
        compact({"operation":"initialize","shared_secret":b64e(secret),"role":"B2A"}),
        compact({"operation":"initialize","shared_secret":b64e(secret),"role":"BAD"}),
        compact({"operation":"initialize","shared_secret":b64e(b"short"),"role":"A2B"}),
        compact({"operation":"send","state":send_state}),
        compact({"operation":"send"}),
        compact({"operation":"bad-operation"}),
        b'{"operation":',
        compact({"operation":"receive","state":receive_state,"message":b64e(message),"unknown":1}),
    ]

def run_one(binary: Path, candidate: bytes) -> tuple[set[int], dict[str, Any]]:
    proc = subprocess.run([str(binary), "--coverage-one-shot"], input=candidate+b"\n",
                          capture_output=True, timeout=5, check=False)
    if proc.returncode:
        raise RuntimeError(f"native process exited {proc.returncode}: {proc.stderr.decode(errors='replace')[-400:]}")
    result = json.loads(proc.stdout.decode("utf-8"))
    if not isinstance(result, dict) or not isinstance(result.get("coverage"), list) or not isinstance(result.get("response"), dict):
        raise TypeError("native coverage response schema is invalid")
    return {int(x) for x in result["coverage"]}, result["response"]

def outcome(response: dict[str, Any]) -> str:
    error = response.get("error")
    if error is None: return "accepted"
    error = str(error)
    if "message decode failed" in error: return "spqr-decode-rejected"
    if "epoch not in valid range" in error: return "spqr-epoch-rejected"
    if "base64url" in error: return "base64-rejected"
    if "not valid JSON" in error or "EOF while parsing" in error: return "json-rejected"
    if "role must be" in error: return "role-rejected"
    return "rejected"

def save(directory: Path, data: bytes, suffix: str = ".json") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (hashlib.sha256(data).hexdigest() + suffix)
    if not path.exists(): path.write_bytes(data)
    return path

def run_campaign(binary: Path = DEFAULT_BINARY, iterations: int = 256, seed: int = 0x1130) -> dict[str, Any]:
    if not binary.is_file(): raise FileNotFoundError(binary)
    if not 1 <= iterations <= 10000: raise ValueError("iterations must be 1..10000")
    rng, corpus_paths = random.Random(seed), []
    for item in seed_requests(): corpus_paths.append(save(CORPUS, item))
    features, outcomes, new_inputs, crashes = set(), Counter(), 0, 0
    started = time.perf_counter()
    for path in list(dict.fromkeys(corpus_paths)):
        candidate = path.read_bytes()
        try:
            hits, response = run_one(binary, candidate)
            features.update(hits); outcomes[outcome(response)] += 1
        except Exception as exc:  # noqa: BLE001 - save unexpected fuzz failures as reproducible artifacts
            crashes += 1
            save(ARTIFACTS, candidate)
            (ARTIFACTS / (hashlib.sha256(candidate).hexdigest()+".txt")).write_text(f"{type(exc).__name__}: {exc}", encoding="utf-8")
    for _ in range(iterations):
        entries = [p for p in CORPUS.iterdir() if p.is_file() and p.suffix == ".json"]
        candidate = mutate_request(rng.choice(entries).read_bytes(), rng)
        try:
            hits, response = run_one(binary, candidate)
            outcomes[outcome(response)] += 1
            novel = hits - features
            if novel:
                features.update(novel); save(CORPUS, candidate); new_inputs += 1
        except Exception as exc:  # noqa: BLE001 - save unexpected fuzz failures as reproducible artifacts
            crashes += 1
            save(ARTIFACTS, candidate)
            (ARTIFACTS / (hashlib.sha256(candidate).hexdigest()+".txt")).write_text(f"{type(exc).__name__}: {exc}", encoding="utf-8")
    elapsed = time.perf_counter()-started
    summary = {
        "version":"0.22.0", "phase":"1.13",
        "campaign":"native Rust branch-probe-guided SPQR parser fuzzing",
        "seed":seed, "iterations":iterations, "seed_inputs":len(corpus_paths),
        "elapsed_seconds":round(elapsed,3),
        "executions_per_second":round(iterations/elapsed,2) if elapsed else None,
        "unique_native_branch_probes":len(features),
        "coverage_features":[{"id":i,"branch":BRANCHES.get(i,"unknown")} for i in sorted(features)],
        "new_corpus_inputs":new_inputs, "unexpected_failures":crashes,
        "corpus_entries":len(list(CORPUS.glob("*.json"))),
        "outcomes":dict(sorted(outcomes.items())), "seed_exchange_validated":True,
        "coverage_scope":"Explicit Rust probes in JSON/base64 validation, operation dispatch, role validation, bounded line reader and SPQR receive success/error categories. Corpus retention is guided by previously unseen probe IDs.",
        "limitations":[
            "This Windows MinGW toolchain cannot compile LLVM instrumentation because profiler_builtins is unavailable.",
            "The upstream SPQR crate is called directly, but its internal control-flow branches are not independently instrumented; receive paths are distinguished by explicit outcome probes.",
            "This is not a cryptographic security audit."
        ]
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS/"native-coverage-1.13.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    return summary

def main():
    p=argparse.ArgumentParser(description="QORVEX native Rust branch-probe-guided fuzzing")
    p.add_argument("--binary",type=Path,default=DEFAULT_BINARY)
    p.add_argument("--iterations",type=int,default=256)
    p.add_argument("--seed",type=int,default=0x1130)
    a=p.parse_args()
    print(json.dumps(run_campaign(a.binary,a.iterations,a.seed),indent=2))

if __name__ == "__main__": main()
