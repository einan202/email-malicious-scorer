from pathlib import Path

import pytest
from rate_limit import RateLimit


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def limit(path: Path, clock: Clock, per_day: int = 100) -> RateLimit:
    return RateLimit(
        path, per_minute=4, per_day=per_day, clock=lambda: clock.now, sleep=clock.sleep
    )


def test_the_fifth_call_in_a_minute_waits(tmp_path: Path) -> None:
    clock = Clock()
    calls = limit(tmp_path / "calls.json", clock)

    for _ in range(5):
        calls.wait_for_turn()

    assert len(clock.slept) == 1
    assert clock.slept[0] >= 60


def test_calls_from_an_earlier_run_still_count(tmp_path: Path) -> None:
    clock = Clock()
    for _ in range(4):
        limit(tmp_path / "calls.json", clock).wait_for_turn()

    limit(tmp_path / "calls.json", clock).wait_for_turn()

    assert clock.slept


def test_the_daily_quota_stops_instead_of_waiting(tmp_path: Path) -> None:
    clock = Clock()
    calls = limit(tmp_path / "calls.json", clock, per_day=2)
    calls.wait_for_turn()
    calls.wait_for_turn()

    with pytest.raises(RuntimeError, match="daily"):
        calls.wait_for_turn()

    assert clock.slept == []
