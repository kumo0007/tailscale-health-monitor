"""Retry/backoff limits and cancellation."""

from __future__ import annotations

import pytest

from agent.retry import RetryExhausted, RetryPolicy, send_with_retry
from agent.transport import TransportError, TransportResult


def test_backoff_schedule_bounded() -> None:
    policy = RetryPolicy(max_attempts=5, initial_backoff_seconds=1.0, max_backoff_seconds=4.0)
    assert policy.backoff_for_attempt(0) == 1.0
    assert policy.backoff_for_attempt(1) == 2.0
    assert policy.backoff_for_attempt(2) == 4.0
    assert policy.backoff_for_attempt(3) == 4.0


def test_retries_only_retryable_and_respects_max_attempts() -> None:
    calls = {"n": 0}
    sleeps: list[float] = []

    def send():
        calls["n"] += 1
        raise TransportError("temp", retryable=True)

    policy = RetryPolicy(max_attempts=3, initial_backoff_seconds=0.5, max_backoff_seconds=2.0)
    with pytest.raises(RetryExhausted):
        send_with_retry(send, policy, sleep=sleeps.append)
    assert calls["n"] == 3
    assert sleeps == [0.5, 1.0]


def test_non_retryable_does_not_retry() -> None:
    calls = {"n": 0}

    def send():
        calls["n"] += 1
        raise TransportError("tls", retryable=False)

    with pytest.raises(TransportError, match="tls"):
        send_with_retry(
            send,
            RetryPolicy(max_attempts=5, initial_backoff_seconds=1, max_backoff_seconds=2),
            sleep=lambda _s: None,
        )
    assert calls["n"] == 1


def test_success_after_retry() -> None:
    calls = {"n": 0}

    def send():
        calls["n"] += 1
        if calls["n"] < 2:
            raise TransportError("temp", retryable=True)
        return TransportResult(status=204, body=b"")

    result = send_with_retry(
        send,
        RetryPolicy(max_attempts=4, initial_backoff_seconds=0.01, max_backoff_seconds=0.01),
        sleep=lambda _s: None,
    )
    assert result.status == 204
    assert calls["n"] == 2


def test_cancellation_during_retry() -> None:
    calls = {"n": 0}
    active = {"ok": True}

    def send():
        calls["n"] += 1
        raise TransportError("temp", retryable=True)

    def should_continue():
        if calls["n"] >= 1:
            active["ok"] = False
        return active["ok"]

    with pytest.raises(TransportError, match="cancelled"):
        send_with_retry(
            send,
            RetryPolicy(max_attempts=5, initial_backoff_seconds=0.01, max_backoff_seconds=0.01),
            should_continue=should_continue,
            sleep=lambda _s: None,
        )
