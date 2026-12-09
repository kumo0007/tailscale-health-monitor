"""IP / auth-failure rate limits and Argon2 concurrency gate."""

from __future__ import annotations

import asyncio
import concurrent.futures
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque


# Dedicated pool so slot release can bind to concurrent.futures completion
# (asyncio Future cancellation must not look like worker completion).
# Real concurrency is enforced by _SlotGate, not this max_workers ceiling.
_ARGON2_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=32,
    thread_name_prefix="thm-argon2",
)


@dataclass
class RateLimitConfig:
    ip_per_minute: int = 30
    auth_fail_per_ip_per_5min: int = 10
    auth_fail_per_device_per_5min: int = 5
    max_concurrent_argon2: int = 4


@dataclass
class _SlotGate:
    """Capacity gate using asyncio.Lock (no Semaphore private APIs).

    Slots track in-flight executor work, not awaiting-coroutine lifetime.
    """

    limit: int
    _in_use: int = 0
    _lock: asyncio.Lock | None = None
    _loop_id: int | None = None

    def _ensure(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        loop_id = id(loop)
        if self._lock is None or self._loop_id != loop_id:
            self._lock = asyncio.Lock()
            self._in_use = 0
            self._loop_id = loop_id
        return self._lock

    @property
    def in_use(self) -> int:
        return self._in_use

    async def try_acquire(self) -> bool:
        lock = self._ensure()
        async with lock:
            if self._in_use >= self.limit:
                return False
            self._in_use += 1
            return True

    async def acquire(self) -> None:
        while True:
            lock = self._ensure()
            async with lock:
                if self._in_use < self.limit:
                    self._in_use += 1
                    return
            await asyncio.sleep(0)

    async def release(self) -> None:
        """Release exactly one held slot (floored at zero)."""
        lock = self._ensure()
        async with lock:
            if self._in_use > 0:
                self._in_use -= 1


@dataclass
class RateLimiter:
    config: RateLimitConfig
    _ip_hits: dict[str, Deque[float]] = field(default_factory=lambda: defaultdict(deque))
    _ip_fails: dict[str, Deque[float]] = field(default_factory=lambda: defaultdict(deque))
    _device_fails: dict[str, Deque[float]] = field(
        default_factory=lambda: defaultdict(deque)
    )
    argon2_started: int = 0
    argon2_rejected: int = 0
    _gate: _SlotGate | None = field(default=None, init=False, repr=False)
    # Keep release tasks alive until they finish.
    _release_tasks: set[asyncio.Task[Any]] = field(
        default_factory=set, init=False, repr=False
    )

    def _slot_gate(self) -> _SlotGate:
        limit = max(1, self.config.max_concurrent_argon2)
        if self._gate is None or self._gate.limit != limit:
            self._gate = _SlotGate(limit=limit)
        return self._gate

    def _prune(self, q: Deque[float], now: float, window: float) -> None:
        while q and now - q[0] > window:
            q.popleft()

    def allow_ip(self, ip: str, *, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        q = self._ip_hits[ip]
        self._prune(q, ts, 60.0)
        if len(q) >= self.config.ip_per_minute:
            return False
        q.append(ts)
        return True

    def auth_limited(
        self, ip: str, device_id: str | None, *, now: float | None = None
    ) -> bool:
        ts = time.time() if now is None else now
        ip_q = self._ip_fails[ip]
        self._prune(ip_q, ts, 300.0)
        if len(ip_q) >= self.config.auth_fail_per_ip_per_5min:
            return True
        if device_id:
            d_q = self._device_fails[device_id]
            self._prune(d_q, ts, 300.0)
            if len(d_q) >= self.config.auth_fail_per_device_per_5min:
                return True
        return False

    def record_auth_failure(
        self, ip: str, device_id: str | None = None, *, now: float | None = None
    ) -> None:
        ts = time.time() if now is None else now
        self._ip_fails[ip].append(ts)
        if device_id:
            self._device_fails[device_id].append(ts)

    def _schedule_release(self, gate: _SlotGate, loop: asyncio.AbstractEventLoop) -> None:
        """Schedule a single slot release on the event loop (from any thread)."""

        def _create() -> None:
            task = loop.create_task(gate.release(), name="thm-argon2-slot-release")
            self._release_tasks.add(task)
            task.add_done_callback(self._release_tasks.discard)

        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            _create()
        else:
            try:
                loop.call_soon_threadsafe(_create)
            except RuntimeError:
                # Event loop closed; capacity accounting cannot proceed.
                pass

    def _submit_executor(
        self, gate: _SlotGate, fn: Callable[..., Any], *args: Any, **kwargs: Any
    ) -> asyncio.Future[Any]:
        """Submit work; release the slot exactly once when the CF future completes.

        Cancelling the returned asyncio Future may attempt to cancel the worker,
        but a running thread is not terminated. Slot release is bound to the
        concurrent.futures.Future done callback, so capacity stays occupied until
        the worker actually finishes.
        """
        loop = asyncio.get_running_loop()
        cfut: concurrent.futures.Future[Any] = _ARGON2_EXECUTOR.submit(
            lambda: fn(*args, **kwargs)
        )
        released = False

        def _on_cf_done(_f: concurrent.futures.Future[Any]) -> None:
            nonlocal released
            if released:
                return
            released = True
            self._schedule_release(gate, loop)

        cfut.add_done_callback(_on_cf_done)
        return asyncio.wrap_future(cfut, loop=loop)

    async def run_argon2(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run fn in an executor; wait until a concurrency slot is available.

        The slot remains occupied until the executor work finishes, even if the
        awaiting coroutine is cancelled. Cancellation does not kill the worker.
        """
        gate = self._slot_gate()
        await gate.acquire()
        self.argon2_started += 1
        exec_fut = self._submit_executor(gate, fn, *args, **kwargs)
        return await exec_fut

    async def try_run_argon2(
        self, fn: Callable[..., Any], *args: Any, **kwargs: Any
    ) -> tuple[bool, Any]:
        """Non-blocking slot acquire; returns (False, None) if at capacity."""
        gate = self._slot_gate()
        if not await gate.try_acquire():
            self.argon2_rejected += 1
            return False, None
        self.argon2_started += 1
        exec_fut = self._submit_executor(gate, fn, *args, **kwargs)
        result = await exec_fut
        return True, result
