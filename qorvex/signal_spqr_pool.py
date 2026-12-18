from __future__ import annotations

import atexit
import os
import threading
import time
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from .signal_spqr import PROFILE, UPSTREAM_COMMIT, UPSTREAM_VERSION, SignalSpqrReference


def _process_resources(pid: int | None) -> dict[str, float | int | None]:
    result: dict[str, float | int | None] = {
        "cpu_seconds": None,
        "rss_bytes": None,
    }
    if pid is None:
        return result

    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class FileTime(ctypes.Structure):
            _fields_ = [
                ("low", wintypes.DWORD),
                ("high", wintypes.DWORD),
            ]

        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        open_process = kernel32.OpenProcess
        open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        open_process.restype = wintypes.HANDLE
        handle = open_process(0x0400 | 0x0010, False, pid)
        if not handle:
            return result
        try:
            creation = FileTime()
            exit_time = FileTime()
            kernel_time = FileTime()
            user_time = FileTime()
            get_times = kernel32.GetProcessTimes
            get_times.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(FileTime),
                ctypes.POINTER(FileTime),
                ctypes.POINTER(FileTime),
                ctypes.POINTER(FileTime),
            ]
            get_times.restype = wintypes.BOOL
            if get_times(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exit_time),
                ctypes.byref(kernel_time),
                ctypes.byref(user_time),
            ):
                kernel_ticks = (kernel_time.high << 32) | kernel_time.low
                user_ticks = (user_time.high << 32) | user_time.low
                result["cpu_seconds"] = (kernel_ticks + user_ticks) / 10_000_000

            counters = ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            get_memory = psapi.GetProcessMemoryInfo
            get_memory.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(ProcessMemoryCounters),
                wintypes.DWORD,
            ]
            get_memory.restype = wintypes.BOOL
            if get_memory(handle, ctypes.byref(counters), counters.cb):
                result["rss_bytes"] = int(counters.WorkingSetSize)
        finally:
            kernel32.CloseHandle(handle)
        return result

    try:
        import psutil
    except ImportError:
        return result
    try:
        process = psutil.Process(pid)
        result["cpu_seconds"] = sum(process.cpu_times()[:2])
        result["rss_bytes"] = int(process.memory_info().rss)
    except psutil.Error:
        pass
    return result


class SignalSpqrPoolError(RuntimeError):
    """The native SPQR worker pool cannot accept or complete an operation."""


class SignalSpqrPoolOverloaded(SignalSpqrPoolError):
    """All workers are busy and the bounded waiting queue is full."""


class SignalSpqrPool:
    """Bounded pool of stateless persistent native SPQR workers.

    The serialized ratchet state is passed to and returned from every call.
    A worker does not own a session, so any worker can process any state.
    """

    profile = PROFILE
    upstream_version = UPSTREAM_VERSION
    upstream_commit = UPSTREAM_COMMIT

    def __init__(
        self,
        max_workers: int = 2,
        *,
        binary_path: str | Path | None = None,
        timeout: float = 30.0,
        max_pending: int = 64,
        adaptive_queue: bool = True,
        target_latency_ms: float = 25.0,
    ) -> None:
        if type(max_workers) is not int or not 1 <= max_workers <= 8:
            raise ValueError("max_workers must be an integer between 1 and 8")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if type(max_pending) is not int or not 0 <= max_pending <= 1024:
            raise ValueError("max_pending must be between 0 and 1024")
        if type(adaptive_queue) is not bool:
            raise TypeError("adaptive_queue must be a bool")
        if target_latency_ms <= 0:
            raise ValueError("target_latency_ms must be positive")
        self.max_workers = max_workers
        self.timeout = timeout
        self.max_pending = max_pending
        self.adaptive_queue = adaptive_queue
        self.target_latency_ms = target_latency_ms
        self._queue_limit = max_pending
        self._fast_streak = 0
        self._latency_ewma_ms: float | None = None
        self._resource_samples: list[tuple[float, float] | None] = [
            None
            for _ in range(max_workers)
        ]
        self._condition = threading.Condition(threading.RLock())
        self._engines = [
            SignalSpqrReference(binary_path=binary_path, timeout=timeout)
            for _ in range(max_workers)
        ]
        self._in_flight = [0] * max_workers
        self._calls = [0] * max_workers
        self._errors = [0] * max_workers
        self._waiting = 0
        self._cursor = 0
        self._closing = False
        self._closed = False
        atexit.register(self.close)

    def _acquire(self) -> int:
        deadline = time.monotonic() + self.timeout
        with self._condition:
            if self._closing or self._closed:
                raise SignalSpqrPoolError("SPQR worker pool is closed")

            def idle_workers() -> list[int]:
                return [
                    index for index, active in enumerate(self._in_flight)
                    if active == 0
                ]

            candidates = idle_workers()
            if not candidates:
                if self._waiting >= self._queue_limit:
                    raise SignalSpqrPoolOverloaded(
                        "SPQR worker pool waiting queue is full"
                    )
                self._waiting += 1
                try:
                    while not candidates:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise SignalSpqrPoolError(
                                "timed out waiting for an available SPQR worker"
                            )
                        self._condition.wait(remaining)
                        if self._closing or self._closed:
                            raise SignalSpqrPoolError("SPQR worker pool is closing")
                        candidates = idle_workers()
                finally:
                    self._waiting -= 1

            chosen = min(
                candidates,
                key=lambda index: (index - self._cursor) % self.max_workers,
            )
            self._cursor = (chosen + 1) % self.max_workers
            self._in_flight[chosen] += 1
            return chosen

    def _release(self, index: int, failed: bool, elapsed: float) -> None:
        with self._condition:
            self._in_flight[index] -= 1
            if failed:
                self._errors[index] += 1
            else:
                self._calls[index] += 1

            latency_ms = elapsed * 1000
            if self._latency_ewma_ms is None:
                self._latency_ewma_ms = latency_ms
            else:
                self._latency_ewma_ms = (
                    0.2 * latency_ms + 0.8 * self._latency_ewma_ms
                )

            if self.adaptive_queue and self.max_pending:
                congested = (
                    failed
                    or latency_ms > self.target_latency_ms
                    or self._latency_ewma_ms > self.target_latency_ms
                )
                if congested:
                    self._queue_limit = max(0, self._queue_limit // 2)
                    self._fast_streak = 0
                else:
                    self._fast_streak += 1
                    if self._fast_streak >= 16:
                        self._queue_limit = min(
                            self.max_pending, self._queue_limit + 1
                        )
                        self._fast_streak = 0
            self._condition.notify_all()

    def _execute(self, operation: str, *args: Any) -> Any:
        index = self._acquire()
        started = time.monotonic()
        try:
            result = getattr(self._engines[index], operation)(*args)
        except Exception:
            self._release(index, True, time.monotonic() - started)
            raise
        self._release(index, False, time.monotonic() - started)
        return result

    def initialize(self, shared_secret: bytes, role: str) -> str:
        return self._execute("initialize", shared_secret, role)

    def send(self, state: str) -> tuple[bytes, bytes | None, str]:
        return self._execute("send", state)

    def receive(self, state: str, message: bytes) -> tuple[bytes | None, str]:
        return self._execute("receive", state, message)

    @property
    def worker_pids(self) -> tuple[int | None, ...]:
        return tuple(engine.process_id for engine in self._engines)

    @property
    def stats(self) -> dict[str, Any]:
        with self._condition:
            now = time.monotonic()
            workers = []
            for index, engine in enumerate(self._engines):
                pid = engine.process_id
                resources = _process_resources(pid)
                cpu_seconds = resources["cpu_seconds"]
                cpu_percent = None
                previous = self._resource_samples[index]
                if cpu_seconds is not None and previous is not None:
                    elapsed = now - previous[0]
                    if elapsed > 0:
                        cpu_percent = round(
                            max(0.0, float(cpu_seconds) - previous[1])
                            / elapsed
                            * 100,
                            2,
                        )
                if cpu_seconds is not None:
                    self._resource_samples[index] = (now, float(cpu_seconds))
                restart = engine.restart_stats
                workers.append(
                    {
                        "index": index,
                        "pid": pid,
                        "alive": pid is not None,
                        "active": self._in_flight[index],
                        "completed": self._calls[index],
                        "errors": self._errors[index],
                        "cpu_percent": cpu_percent,
                        "cpu_seconds": resources["cpu_seconds"],
                        "rss_bytes": resources["rss_bytes"],
                        "restart_count": restart["total_restarts"],
                        "consecutive_failures": restart["consecutive_failures"],
                        "backoff_remaining_ms": restart["backoff_remaining_ms"],
                    }
                )
            return {
                "max_workers": self.max_workers,
                "active": sum(self._in_flight),
                "waiting": self._waiting,
                "max_pending": self.max_pending,
                "queue_limit": self._queue_limit,
                "adaptive_queue": self.adaptive_queue,
                "latency_ewma_ms": self._latency_ewma_ms,
                "closed": self._closed or self._closing,
                "workers": workers,
            }

    def close(self, *, wait: bool = True, timeout: float | None = None) -> None:
        with self._condition:
            if self._closed:
                return
            self._closing = True
            self._condition.notify_all()
            if wait:
                drained = self._condition.wait_for(
                    lambda: not any(self._in_flight),
                    timeout=self.timeout if timeout is None else timeout,
                )
                if not drained:
                    raise TimeoutError(
                        "timed out draining SPQR worker pool; workers remain alive"
                    )
            self._closed = True
            self._condition.notify_all()
        for engine in self._engines:
            engine.close()
        atexit.unregister(self.close)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
