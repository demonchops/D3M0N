"""Retry-with-backoff wrapper around a model client's .messages.create,
so a long run survives a transient API hiccup (a 529 overload, a 429
rate-limit, a 5xx, a dropped connection) instead of dying and losing
everything on step 47 of 60.

Wraps any client that duck-types anthropic.Anthropic's
.messages.create(...) surface. Both backends (the real Anthropic SDK and
OpenAICompatibleClient) go through graph._client(), which wraps its
result in RetryingClient, so every model call in the project — the main
loop, specialist sub-loops, and the critic/defense/PoC passes — gets
retry for free with no call-site changes.

What's retried: transient errors only.
- An error carrying an HTTP `status_code` is retried iff that code is
  transient (408/409/429 and 5xx incl. 529 overloaded). Anything else
  with a status (400/401/403/404/422) is a permanent client error and is
  NOT retried — retrying a bad request just burns time and tokens.
- A connection/timeout error (no status code) raised by the Anthropic
  SDK is retried, identified via isinstance without a hard dependency on
  exact class names across SDK versions.
- A local-backend RuntimeError (e.g. "could not reach the local model")
  is NOT retried — a local model being down is usually persistent, not a
  blip, and is better surfaced at once than silently retried for 30s.

Backoff is exponential with full jitter, capped at _MAX_BACKOFF_S and
bounded by max_retries (both configurable via config.py /
D3M0N_MAX_RETRIES / D3M0N_RETRY_BASE_DELAY). After the budget is spent
the last exception is re-raised unchanged, so a genuinely persistent
failure surfaces exactly as it would have without retry — just later.
`except Exception` (never BaseException) so KeyboardInterrupt/SystemExit
are never swallowed or retried.
"""

from __future__ import annotations

import random
import time

_RETRYABLE_STATUS = frozenset({408, 409, 429, 500, 502, 503, 504, 529})
_MAX_BACKOFF_S = 30.0


def is_retryable(exc: Exception) -> bool:
    status = getattr(exc, "status_code", None)
    if isinstance(status, int):
        return status in _RETRYABLE_STATUS
    # No status code: a pre-response connection/timeout error. Identify the
    # Anthropic SDK's connection errors without hard-importing exact class
    # names (which have moved across SDK versions). getattr(...,()) makes
    # isinstance a safe no-op if the attribute is absent.
    try:
        import anthropic

        if isinstance(exc, getattr(anthropic, "APIConnectionError", ())):
            return True
    except Exception:  # noqa: BLE001 - anthropic import/shape must never itself break classification
        pass
    return False


def backoff_delay(attempt: int, base_delay: float) -> float:
    """Full-jitter exponential backoff: a random wait in [0, ceil], where
    ceil = min(cap, base * 2**attempt). Full jitter (vs. fixed) spreads
    retries out so many concurrent runs don't all retry in lockstep."""
    ceil = min(_MAX_BACKOFF_S, base_delay * (2**attempt))
    return random.uniform(0, ceil)


class _RetryingMessages:
    def __init__(self, inner, max_retries: int, base_delay: float, sleep):
        self._inner = inner
        self._max_retries = max_retries
        self._base_delay = base_delay
        self._sleep = sleep

    def create(self, **kwargs):
        attempt = 0
        while True:
            try:
                return self._inner.create(**kwargs)
            except Exception as exc:  # noqa: BLE001 - re-raised below unless transient+budget-left
                if attempt >= self._max_retries or not is_retryable(exc):
                    raise
                self._sleep(backoff_delay(attempt, self._base_delay))
                attempt += 1


class RetryingClient:
    """Thin proxy: exposes `.messages.create` with retry, delegates every
    other attribute (e.g. a local client's `.base_url`) to the wrapped
    client so the wrapper is transparent to anything else."""

    def __init__(self, inner, max_retries: int, base_delay: float, sleep=time.sleep):
        self.inner = inner
        self.messages = _RetryingMessages(inner.messages, max_retries, base_delay, sleep)

    def __getattr__(self, name):
        # Only reached for attributes not set in __init__ (inner/messages
        # resolve normally), so this delegates the rest to the real client.
        return getattr(self.inner, name)
