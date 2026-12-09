"""Bounded retry / exponential backoff for transient transport failures."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable, TypeVar

from agent.transport import TransportError, TransportResult

T = TypeVar("T")


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 5
    initial_backoff_seconds: float = 1.0
    max_backoff_seconds: float = 30.0

    def backoff_for_attempt(self, attempt_index: int) -> float:
        """attempt_index is 0-based for the first failure before retry 1."""
        delay = self.initial_backoff_seconds * (2**attempt_index)
        return min(delay, self.max_backoff_seconds)


class RetryExhausted(TransportError):
    def __init__(self, message: str, *, last_error: TransportError | None = None) -> None:
        super().__init__(message, retryable=False, status=getattr(last_error, "status", None))
        self.last_error = last_error


def send_with_retry(
    send: Callable[[], TransportResult],
    policy: RetryPolicy,
    *,
    should_continue: Callable[[], bool] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> TransportResult:
    """Invoke send up to max_attempts; only retry when error.retryable is True."""
    last_error: TransportError | None = None
    for attempt in range(policy.max_attempts):
        if should_continue is not None and not should_continue():
            raise TransportError("cancelled before send", retryable=False)
        try:
            return send()
        except TransportError as exc:
            last_error = exc
            if not exc.retryable:
                raise
            if attempt >= policy.max_attempts - 1:
                break
            if should_continue is not None and not should_continue():
                raise TransportError("cancelled during backoff", retryable=False) from exc
            sleep(policy.backoff_for_attempt(attempt))
    raise RetryExhausted(
        f"exhausted {policy.max_attempts} attempts",
        last_error=last_error,
    )
