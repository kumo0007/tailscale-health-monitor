"""Argon2 concurrency: slots follow executor lifetime, not awaiter cancellation."""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from server.rate_limit import RateLimitConfig, RateLimiter, _SlotGate


async def _wait_until(predicate, *, timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition not met before timeout")


@pytest.mark.asyncio
async def test_cancel_while_running_does_not_free_capacity() -> None:
    limiter = RateLimiter(RateLimitConfig(max_concurrent_argon2=1))
    started = threading.Event()
    release_worker = threading.Event()

    def blocked() -> str:
        started.set()
        release_worker.wait(timeout=5.0)
        return "done"

    task = asyncio.create_task(limiter.run_argon2(blocked))
    await _wait_until(started.is_set)
    assert limiter._slot_gate().in_use == 1

    # Cancel the awaiter while the worker thread is still running.
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    # Capacity must remain occupied — cancel does not finish the executor job.
    assert limiter._slot_gate().in_use == 1
    acquired, _ = await limiter.try_run_argon2(lambda: "nope")
    assert acquired is False
    assert limiter.argon2_rejected >= 1

    # After the worker actually finishes, capacity frees.
    release_worker.set()
    await _wait_until(lambda: limiter._slot_gate().in_use == 0)

    ok, value = await limiter.try_run_argon2(lambda: "recovered")
    assert ok is True
    assert value == "recovered"
    assert limiter._slot_gate().in_use == 0


@pytest.mark.asyncio
async def test_try_run_cancel_keeps_slot_until_worker_finishes() -> None:
    limiter = RateLimiter(RateLimitConfig(max_concurrent_argon2=1))
    started = threading.Event()
    release_worker = threading.Event()

    def blocked() -> str:
        started.set()
        release_worker.wait(timeout=5.0)
        return "done"

    task = asyncio.create_task(limiter.try_run_argon2(blocked))
    await _wait_until(started.is_set)

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert limiter._slot_gate().in_use == 1
    acquired, _ = await limiter.try_run_argon2(lambda: "nope")
    assert acquired is False

    release_worker.set()
    await _wait_until(lambda: limiter._slot_gate().in_use == 0)

    ok, value = await limiter.try_run_argon2(lambda: "after")
    assert ok is True and value == "after"


@pytest.mark.asyncio
async def test_repeated_cancel_cannot_double_release() -> None:
    limiter = RateLimiter(RateLimitConfig(max_concurrent_argon2=1))
    started = threading.Event()
    release_worker = threading.Event()

    def blocked() -> str:
        started.set()
        release_worker.wait(timeout=5.0)
        return "done"

    task = asyncio.create_task(limiter.run_argon2(blocked))
    await _wait_until(started.is_set)

    for _ in range(5):
        task.cancel()
        await asyncio.sleep(0)

    with pytest.raises(asyncio.CancelledError):
        await task

    assert limiter._slot_gate().in_use == 1
    release_worker.set()
    await _wait_until(lambda: limiter._slot_gate().in_use == 0)
    # Exactly one release: back to zero, not underflowed into allowing extras.
    assert limiter._slot_gate().in_use == 0
    assert await limiter._slot_gate().try_acquire() is True
    await limiter._slot_gate().release()
    assert limiter._slot_gate().in_use == 0


@pytest.mark.asyncio
async def test_concurrent_cancel_does_not_exceed_worker_limit() -> None:
    limiter = RateLimiter(RateLimitConfig(max_concurrent_argon2=2))
    started_count = 0
    lock = threading.Lock()
    hold = threading.Event()
    max_observed = 0

    def worker() -> str:
        nonlocal started_count, max_observed
        with lock:
            started_count += 1
            max_observed = max(max_observed, started_count)
        hold.wait(timeout=5.0)
        with lock:
            started_count -= 1
        return "ok"

    t1 = asyncio.create_task(limiter.run_argon2(worker))
    t2 = asyncio.create_task(limiter.run_argon2(worker))
    await _wait_until(lambda: max_observed >= 2)
    assert limiter._slot_gate().in_use == 2

    # Third must be rejected while both workers still run.
    acquired, _ = await limiter.try_run_argon2(lambda: "x")
    assert acquired is False

    t1.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t1

    # Cancelled awaiter must not free a slot for a fourth worker.
    assert limiter._slot_gate().in_use == 2
    acquired2, _ = await limiter.try_run_argon2(lambda: "y")
    assert acquired2 is False
    assert max_observed == 2

    hold.set()
    assert await t2 == "ok"
    await _wait_until(lambda: limiter._slot_gate().in_use == 0)

    ok, value = await limiter.try_run_argon2(lambda: "free")
    assert ok is True and value == "free"
    assert max_observed == 2


@pytest.mark.asyncio
async def test_exception_releases_capacity_exactly_once() -> None:
    limiter = RateLimiter(RateLimitConfig(max_concurrent_argon2=1))

    def boom() -> str:
        time.sleep(0.02)
        raise RuntimeError("hash failed")

    with pytest.raises(RuntimeError):
        await limiter.run_argon2(boom)
    await _wait_until(lambda: limiter._slot_gate().in_use == 0)

    ok, value = await limiter.try_run_argon2(lambda: "ok")
    assert ok is True and value == "ok"
    await _wait_until(lambda: limiter._slot_gate().in_use == 0)


@pytest.mark.asyncio
async def test_slot_gate_release_is_single_decrement() -> None:
    gate = _SlotGate(limit=2)
    assert await gate.try_acquire() is True
    assert await gate.try_acquire() is True
    assert await gate.try_acquire() is False
    await gate.release()
    assert gate.in_use == 1
    await gate.release()
    assert gate.in_use == 0
    await gate.release()  # floor at zero
    assert gate.in_use == 0
