"""Keeps live tests inside a provider's quota, also across test runs."""

import json
import time
from collections.abc import Callable
from pathlib import Path

MINUTE = 60
DAY = 24 * 60 * 60


class RateLimit:
    def __init__(
        self,
        path: Path,
        *,
        per_minute: int,
        per_day: int,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._path = path
        self._per_minute = per_minute
        self._per_day = per_day
        self._clock = clock
        self._sleep = sleep

    def _recent(self) -> list[float]:
        try:
            calls = json.loads(self._path.read_text())
        except FileNotFoundError:
            return []
        return [at for at in calls if self._clock() - at < DAY]

    def wait_for_turn(self) -> None:
        """Block until one more call is allowed, then record it."""
        calls = self._recent()
        if len(calls) >= self._per_day:
            raise RuntimeError("The daily quota for live tests is used up.")
        last_minute = [at for at in calls if self._clock() - at < MINUTE]
        if len(last_minute) >= self._per_minute:
            self._sleep(MINUTE - (self._clock() - last_minute[-self._per_minute]) + 1)
        self._path.write_text(json.dumps([*calls, self._clock()]))
