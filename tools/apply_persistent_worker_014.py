from __future__ import annotations
import re
from pathlib import Path
root = Path(r"D:\QORVEX")
py = root / "qorvex" / "signal_spqr.py"
src = py.read_text(encoding="utf-8-sig")
src = src.replace("import os\nimport subprocess\n", "import os\nimport queue\nimport subprocess\nimport threading\n")
start = src.index("class SignalSpqrReference:")
new_class = r'''
class SignalSpqrReference:
    """Calls the pinned Signal SPQR crate through a reusable native worker.

    Each instance owns one native process. Calls are serialized per instance;
    no ratchet state is retained by Rust between requests. Every request still
    supplies the opaque state, and every response returns its updated state.
    """

    profile = PROFILE
    upstream_version = UPSTREAM_VERSION
    upstream_commit = UPSTREAM_COMMIT
    _MAX_RESPONSE = 32 * 1024 * 1024

    def __init__(
        self,
        binary_path: str | Path | None = None,
        timeout: float = 30.0,
        *,
        persistent: bool = True,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if type(persistent) is not bool:
            raise TypeError("persistent must be a bool")
        resolved = Path(binary_path).expanduser() if binary_path else _default_binary()
        if resolved is None:
            raise FileNotFoundError(
                "Signal SPQR reference binary was not found. Build "
                "native/signal-spqr-reference or set QORVEX_SIGNAL_SPQR_BINARY."
            )
        if not resolved.is_file():
            raise FileNotFoundError(f"Signal SPQR binary does not exist: {resolved}")
        self.binary_path = resolved.resolve()
        self.timeout = timeout
        self.persistent = persistent
        self._lock = threading.RLock()
        self._worker: subprocess.Popen[bytes] | None = None
        self._responses: queue.Queue[bytes | BaseException | None] | None = None
        self._reader: threading.Thread | None = None

    @property
    def process_id(self) -> int | None:
        """PID of the live persistent worker, or None when it is not running."""
        worker = self._worker
        if worker is None or worker.poll() is not None:
            return None
        return worker.pid

    def _start_worker(self) -> subprocess.Popen[bytes]:
        if self._worker is not None and self._worker.poll() is None:
            return self._worker
        self._stop_worker()
        try:
            worker = subprocess.Popen(
                [str(self.binary_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
            )
        except OSError as exc:
            raise SignalSpqrReferenceError(
                "could not start the persistent reference SPQR worker"
            ) from exc
        if worker.stdin is None or worker.stdout is None:
            worker.kill()
            raise SignalSpqrReferenceError("native SPQR worker pipes were not created")
        responses: queue.Queue[bytes | BaseException | None] = queue.Queue(maxsize=1)
        self._worker = worker
        self._responses = responses
        self._reader = threading.Thread(
            target=self._read_worker_output,
            args=(worker.stdout, responses),
            name="qorvex-spqr-stdout",
            daemon=True,
        )
        self._reader.start()
        return worker

    @classmethod
    def _read_worker_output(
        cls,
        stream: Any,
        responses: queue.Queue[bytes | BaseException | None],
    ) -> None:
        try:
            while True:
                line = stream.readline(cls._MAX_RESPONSE + 1)
                if not line:
                    responses.put(None)
                    return
                if len(line) > cls._MAX_RESPONSE:
                    responses.put(
                        SignalSpqrReferenceError(
                            "persistent SPQR worker response exceeded the size limit"
                        )
                    )
                    return
                responses.put(line)
        except BaseException as exc:
            responses.put(exc)

    def _stop_worker(self) -> None:
        worker = self._worker
        self._worker = None
        self._responses = None
        self._reader = None
        if worker is None:
            return
        if worker.poll() is None:
            worker.terminate()
            try:
                worker.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait(timeout=1.0)
        for pipe in (worker.stdin, worker.stdout):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    def close(self) -> None:
        """Stop this instance's native worker; safe to call more than once."""
        with self._lock:
            self._stop_worker()

    def __enter__(self) -> "SignalSpqrReference":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    @staticmethod
    def _decode_response(raw: bytes) -> dict[str, Any]:
        try:
            response = json.loads(raw.decode("utf-8").strip())
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SignalSpqrReferenceError(
                "reference SPQR returned invalid JSON"
            ) from exc
        if not isinstance(response, dict):
            raise SignalSpqrReferenceError("reference SPQR response must be an object")
        return response

    def _call_once(self, encoded: bytes) -> dict[str, Any]:
        try:
            completed = subprocess.run(
                [str(self.binary_path)],
                input=encoded + b"\n",
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SignalSpqrReferenceError("reference SPQR operation timed out") from exc
        except OSError as exc:
            raise SignalSpqrReferenceError(
                "could not start the reference SPQR process"
            ) from exc
        response = self._decode_response(completed.stdout)
        if completed.returncode != 0 and "error" not in response:
            raise SignalSpqrReferenceError(
                completed.stderr.decode("utf-8", errors="replace")[-1000:]
                or "unknown native SPQR failure"
            )
        return response

    def _call_persistent(self, encoded: bytes) -> dict[str, Any]:
        with self._lock:
            worker = self._start_worker()
            responses = self._responses
            if worker.stdin is None or responses is None:
                self._stop_worker()
                raise SignalSpqrReferenceError("persistent SPQR worker is unavailable")
            try:
                worker.stdin.write(encoded + b"\n")
                worker.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                self._stop_worker()
                raise SignalSpqrReferenceError(
                    "persistent SPQR worker exited while sending a request"
                ) from exc
            try:
                raw = responses.get(timeout=self.timeout)
            except queue.Empty as exc:
                self._stop_worker()
                raise SignalSpqrReferenceError(
                    "persistent SPQR worker operation timed out"
                ) from exc
            if raw is None:
                self._stop_worker()
                raise SignalSpqrReferenceError(
                    "persistent SPQR worker exited without a response"
                )
            if isinstance(raw, BaseException):
                self._stop_worker()
                raise SignalSpqrReferenceError(
                    f"persistent SPQR worker output failed: {raw}"
                ) from raw
            return self._decode_response(raw)

    def _call(self, request: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(
            request, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        response = (
            self._call_persistent(encoded)
            if self.persistent
            else self._call_once(encoded)
        )
        if "error" in response:
            raise SignalSpqrReferenceError(str(response["error"]))
        if response.get("profile") != PROFILE:
            raise SignalSpqrReferenceError("reference SPQR profile identifier mismatch")
        if response.get("upstream_version") != UPSTREAM_VERSION:
            raise SignalSpqrReferenceError("reference SPQR upstream version mismatch")
        if response.get("upstream_commit") != UPSTREAM_COMMIT:
            raise SignalSpqrReferenceError("reference SPQR upstream commit mismatch")
        _decode(response.get("state"), "serialized state")
        return response

    @staticmethod
    def _key(response: dict[str, Any]) -> bytes | None:
        encoded = response.get("key")
        if encoded is None:
            return None
        key = _decode(encoded, "message key")
        if len(key) != 32:
            raise SignalSpqrReferenceError(
                "reference SPQR message key must be exactly 32 bytes"
            )
        return key

    def initialize(self, shared_secret: bytes, role: str) -> str:
        if not isinstance(shared_secret, bytes) or len(shared_secret) != 32:
            raise ValueError("SPQR initial shared secret must be exactly 32 bytes")
        if role not in {"A2B", "B2A"}:
            raise ValueError("role must be 'A2B' or 'B2A'")
        response = self._call(
            {
                "operation": "initialize",
                "shared_secret": _encode(shared_secret),
                "role": role,
            }
        )
        return response["state"]

    def send(self, state: str) -> tuple[bytes, bytes | None, str]:
        if not isinstance(state, str):
            raise TypeError("SPQR state must be a base64url string")
        _decode(state, "serialized state")
        response = self._call({"operation": "send", "state": state})
        message = _decode(response.get("message"), "wire message")
        key = self._key(response)
        return message, key, response["state"]

    def receive(self, state: str, message: bytes) -> tuple[bytes | None, str]:
        if not isinstance(state, str):
            raise TypeError("SPQR state must be a base64url string")
        _decode(state, "serialized state")
        if not isinstance(message, bytes) or not message:
            raise TypeError("SPQR wire message must be non-empty bytes")
        response = self._call(
            {
                "operation": "receive",
                "state": state,
                "message": _encode(message),
            }
        )
        return self._key(response), response["state"]
'''
src = src[:start] + new_class + "\n"
py.write_text(src, encoding="utf-8")

rs = root / "native" / "signal-spqr-reference" / "src" / "main.rs"
r = rs.read_text(encoding="utf-8-sig")
r = r.replace("use std::io::{self, Read};", "use std::io::{self, BufRead, Write};")
pattern = r"fn run\(\) -> Result<\(\)> \{.*?\n\}\n\nfn main"
replacement = r'''fn run() -> Result<()> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let mut line = Vec::new();

    loop {
        line.clear();
        let bytes_read = input
            .read_until(b'\n', &mut line)
            .context("could not read request from stdin")?;
        if bytes_read == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }

        let result = (|| -> Result<Response> {
            ensure!(line.len() <= MAX_INPUT, "request exceeds size limit");
            let request: Request =
                serde_json::from_slice(&line).context("request is not valid JSON")?;
            process(request)
        })();

        match result {
            Ok(response) => {
                serde_json::to_writer(&mut output, &response)
                    .context("could not write response")?;
            }
            Err(error) => {
                serde_json::to_writer(&mut output, &json!({ "error": format!("{error:#}") }))
                    .context("could not write error response")?;
            }
        }
        output.write_all(b"\n").context("could not terminate response line")?;
        output.flush().context("could not flush response")?;
    }
    Ok(())
}

fn main'''
r2, count = re.subn(pattern, replacement, r, count=1, flags=re.S)
if count != 1:
    raise SystemExit("Could not locate native run() for line-protocol patch")
rs.write_text(r2, encoding="utf-8")

test = root / "tests" / "test_signal_spqr_persistent_worker.py"
test.write_text(r'''from __future__ import annotations

import pytest

from qorvex.signal_spqr import SignalSpqrReference, SignalSpqrReferenceError


def test_persistent_worker_reuses_process_for_sequential_ratchet_calls() -> None:
    with SignalSpqrReference() as engine:
        secret = bytes([0x51]) * 32
        state = engine.initialize(secret, "A2B")
        first_pid = engine.process_id
        assert first_pid is not None

        message, key, next_state = engine.send(state)
        assert message
        assert key is not None and len(key) == 32
        assert next_state
        assert engine.process_id == first_pid

        with pytest.raises(SignalSpqrReferenceError, match="unsupported operation"):
            engine._call({"operation": "not-a-real-operation"})
        second_state = engine.initialize(secret, "B2A")
        assert second_state
        assert engine.process_id == first_pid


def test_persistent_worker_can_be_closed_and_restarted() -> None:
    engine = SignalSpqrReference()
    try:
        first_state = engine.initialize(bytes([0x62]) * 32, "A2B")
        first_pid = engine.process_id
        assert first_state and first_pid is not None

        engine.close()
        assert engine.process_id is None

        second_state = engine.initialize(bytes([0x63]) * 32, "B2A")
        assert second_state
        assert engine.process_id is not None
    finally:
        engine.close()


def test_one_shot_mode_remains_available_for_compatibility() -> None:
    with SignalSpqrReference(persistent=False) as engine:
        state = engine.initialize(bytes([0x74]) * 32, "A2B")
        assert state
        assert engine.process_id is None
''', encoding="utf-8")

changelog = root / "CHANGELOG.md"
old = changelog.read_text(encoding="utf-8-sig")
if "## 0.14.0" not in old:
    changelog.write_text(
        "## 0.14.0 - 2026-12-17\n\n"
        "- Added a persistent line-oriented Rust worker for the isolated Signal SPQR adapter, avoiding one process launch per ratchet operation.\n"
        "- Serialized concurrent requests per adapter instance, bounded response-line reads, added timeouts, explicit close/context-manager support, and worker restart after closure or unexpected exit.\n"
        "- Retained an opt-in one-shot mode for compatibility and added native-worker lifecycle regression tests.\n"
        "- Kept the worker stateless with respect to sessions: serialized SPQR state remains supplied and returned on every operation.\n\n" + old,
        encoding="utf-8",
    )

for rel in ("pyproject.toml", "qorvex/__init__.py"):
    p = root / rel
    t = p.read_text(encoding="utf-8-sig")
    t = t.replace("0.13.0", "0.14.0")
    p.write_text(t, encoding="utf-8")

for rel, note in (
    ("README.md", "\n### Persistent native SPQR worker (0.14.0)\n\nThe isolated Signal SPQR reference adapter now keeps one native worker alive per SignalSpqrReference instance. Requests are serialized per instance and still carry the complete opaque SPQR state; the Rust worker does not own or persist ratchet state. Use close() or a context manager for deterministic cleanup. One-shot mode remains available with SignalSpqrReference(persistent=False). This is a process-launch optimization, not a protocol or cryptographic change.\n"),
    ("SIGNAL_SPQR_REFERENCE.md", "\n## Persistent worker (QORVEX 0.14.0)\n\nThe Python adapter reuses a line-oriented native process per SignalSpqrReference instance. Each JSON line is one independent request and each response is one JSON line. The adapter serializes calls to that worker, enforces timeouts and response-size limits, and exposes close(), context-manager support, and process_id. The native process retains no session or ratchet state: each request includes the complete serialized state and each response returns the next state. For one-process-per-operation compatibility, pass persistent=False.\n"),
    ("SECURITY.md", "\n### Persistent SPQR worker boundary\n\nThe persistent native worker is a performance optimization only. It receives complete serialized state for each operation and does not maintain session state between requests. The Python wrapper serializes concurrent access to each worker, limits response-line size, and kills a worker that times out or exits unexpectedly. The worker runs with the same OS privileges as the parent process; this is not a sandbox. Close adapter instances deterministically, and do not treat process reuse as a new cryptographic security boundary.\n"),
):
    p = root / rel
    t = p.read_text(encoding="utf-8-sig")
    if note.strip() not in t:
        p.write_text(t + note, encoding="utf-8")

print("Patch applied: persistent native worker, lifecycle tests, docs, version 0.14.0")
