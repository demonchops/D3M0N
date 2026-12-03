"""retry.py: which errors are transient (retried) vs. permanent (not),
the backoff bound, and that RetryingClient retries .messages.create the
right number of times then re-raises — all with sleep stubbed so tests
are instant."""

import pytest

from d3m0n.agent.retry import RetryingClient, backoff_delay, is_retryable


class _StatusError(Exception):
    def __init__(self, status_code):
        super().__init__(f"HTTP {status_code}")
        self.status_code = status_code


# --- is_retryable: status-code classification ---


def test_retryable_statuses():
    for code in (408, 409, 429, 500, 502, 503, 504, 529):
        assert is_retryable(_StatusError(code)) is True, code


def test_permanent_client_errors_not_retried():
    for code in (400, 401, 403, 404, 422):
        assert is_retryable(_StatusError(code)) is False, code


def test_error_without_status_and_unknown_type_not_retried():
    # A plain RuntimeError (e.g. the local backend's "could not reach the
    # local model") has no status_code and isn't an Anthropic connection
    # error -- not retried.
    assert is_retryable(RuntimeError("could not reach the local model")) is False


def test_anthropic_connection_error_retried(monkeypatch):
    # Simulate the Anthropic SDK's APIConnectionError without depending on
    # the real SDK: inject a fake anthropic module with the class, and an
    # instance of it.
    import sys
    import types

    fake = types.ModuleType("anthropic")

    class APIConnectionError(Exception):
        pass

    fake.APIConnectionError = APIConnectionError
    monkeypatch.setitem(sys.modules, "anthropic", fake)

    assert is_retryable(APIConnectionError("connection reset")) is True


# --- backoff_delay: bounded and jittered ---


def test_backoff_delay_within_jitter_ceiling():
    # full jitter => in [0, min(cap, base*2**attempt)]
    for attempt in range(0, 8):
        d = backoff_delay(attempt, base_delay=1.0)
        ceil = min(30.0, 1.0 * (2**attempt))
        assert 0.0 <= d <= ceil


def test_backoff_delay_capped():
    # A huge attempt must not exceed the 30s cap.
    assert backoff_delay(50, base_delay=1.0) <= 30.0


# --- RetryingClient.messages.create ---


class _FlakyMessages:
    """Fails `fail_times` with the given exception, then succeeds."""

    def __init__(self, exc, fail_times):
        self._exc = exc
        self._fail_times = fail_times
        self.calls = 0

    def create(self, **kwargs):
        self.calls += 1
        if self.calls <= self._fail_times:
            raise self._exc
        return "ok"


class _FlakyInner:
    def __init__(self, exc, fail_times):
        self.messages = _FlakyMessages(exc, fail_times)


def _no_sleep(_seconds):
    pass


def test_retries_transient_then_succeeds():
    inner = _FlakyInner(_StatusError(529), fail_times=2)
    client = RetryingClient(inner, max_retries=4, base_delay=0.01, sleep=_no_sleep)
    assert client.messages.create(model="x") == "ok"
    assert inner.messages.calls == 3  # 2 failures + 1 success


def test_gives_up_after_max_retries_and_reraises():
    inner = _FlakyInner(_StatusError(503), fail_times=99)
    client = RetryingClient(inner, max_retries=3, base_delay=0.01, sleep=_no_sleep)
    with pytest.raises(_StatusError):
        client.messages.create(model="x")
    # initial attempt + 3 retries = 4 calls total
    assert inner.messages.calls == 4


def test_permanent_error_not_retried():
    inner = _FlakyInner(_StatusError(400), fail_times=99)
    client = RetryingClient(inner, max_retries=4, base_delay=0.01, sleep=_no_sleep)
    with pytest.raises(_StatusError):
        client.messages.create(model="x")
    assert inner.messages.calls == 1  # no retry on a 400


def test_max_retries_zero_means_single_attempt():
    inner = _FlakyInner(_StatusError(529), fail_times=99)
    client = RetryingClient(inner, max_retries=0, base_delay=0.01, sleep=_no_sleep)
    with pytest.raises(_StatusError):
        client.messages.create(model="x")
    assert inner.messages.calls == 1


def test_sleep_called_with_increasing_bounds():
    slept = []
    inner = _FlakyInner(_StatusError(429), fail_times=3)
    client = RetryingClient(inner, max_retries=5, base_delay=1.0, sleep=slept.append)
    client.messages.create(model="x")
    # 3 failures => 3 sleeps, each within its attempt's jitter ceiling.
    assert len(slept) == 3
    for attempt, d in enumerate(slept):
        assert 0.0 <= d <= min(30.0, 1.0 * (2**attempt))


def test_keyboardinterrupt_not_swallowed():
    # BaseException (not Exception) must propagate immediately, never be
    # retried or caught.
    class _InterruptingMessages:
        calls = 0

        def create(self, **kwargs):
            _InterruptingMessages.calls += 1
            raise KeyboardInterrupt()

    class _Inner:
        messages = _InterruptingMessages()

    client = RetryingClient(_Inner(), max_retries=4, base_delay=0.01, sleep=_no_sleep)
    with pytest.raises(KeyboardInterrupt):
        client.messages.create(model="x")
    assert _InterruptingMessages.calls == 1  # raised on first attempt, not retried


def test_getattr_delegates_to_inner():
    class _Inner:
        messages = _FlakyMessages(_StatusError(200), fail_times=0)
        base_url = "http://localhost:11434/v1"

    client = RetryingClient(_Inner(), max_retries=1, base_delay=0.01, sleep=_no_sleep)
    assert client.base_url == "http://localhost:11434/v1"
