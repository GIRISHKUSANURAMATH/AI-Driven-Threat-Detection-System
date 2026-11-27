from __future__ import annotations

import pytest

from threat_api.core import rate_limit
from threat_api.core.rate_limit import SlidingWindowLimiter


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_allows_up_to_the_limit_then_refuses() -> None:
    clock = FakeClock()
    limiter = SlidingWindowLimiter(3, 60, clock=clock)
    assert [limiter.hit("ip") for _ in range(3)] == [None, None, None]
    retry = limiter.hit("ip")
    assert retry is not None and retry == pytest.approx(60)
    assert limiter.retry_after_header(retry) == "60"


def test_window_slides() -> None:
    clock = FakeClock()
    limiter = SlidingWindowLimiter(2, 60, clock=clock)
    limiter.hit("ip")
    clock.now += 30
    limiter.hit("ip")
    assert limiter.hit("ip") == pytest.approx(30)
    clock.now += 30  # the first hit has left the window
    assert limiter.hit("ip") is None
    assert limiter.hit("ip") is not None


def test_refused_attempts_do_not_extend_the_wait() -> None:
    clock = FakeClock()
    limiter = SlidingWindowLimiter(1, 10, clock=clock)
    limiter.hit("ip")
    for _ in range(5):
        limiter.hit("ip")
    clock.now += 10
    assert limiter.hit("ip") is None


def test_keys_are_independent_and_reset_clears() -> None:
    limiter = SlidingWindowLimiter(1, 60, clock=FakeClock())
    assert limiter.hit("a") is None
    assert limiter.hit("b") is None
    assert limiter.hit("a") is not None
    limiter.reset()
    assert limiter.hit("a") is None


def test_retry_after_is_at_least_one_second() -> None:
    assert SlidingWindowLimiter(1, 60).retry_after_header(0.01) == "1"


def test_tracked_keys_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rate_limit, "MAX_TRACKED_KEYS", 3)
    clock = FakeClock()
    limiter = SlidingWindowLimiter(5, 60, clock=clock)
    for key in "abc":
        limiter.hit(key)
    assert limiter.hit("d") is not None  # full: new keys are refused (fails closed)
    clock.now += 61  # old entries expire and are pruned
    assert limiter.hit("d") is None


@pytest.mark.parametrize(("limit", "window"), [(0, 60), (1, 0)])
def test_invalid_configuration(limit: int, window: float) -> None:
    with pytest.raises(ValueError):
        SlidingWindowLimiter(limit, window)
