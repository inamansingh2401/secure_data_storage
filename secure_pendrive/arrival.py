"""Correlate app volume notifications with authenticated service signals."""

from __future__ import annotations

import time


class ArrivalCorrelation:
    def __init__(self, window_seconds: float = 15.0):
        self.window_seconds = window_seconds
        self.service_at: float | None = None
        self.volumes: dict[str, float] = {}
        self.attempted: set[str] = set()

    def service_event(self, action: str, now: float | None = None) -> tuple[str, ...]:
        now = time.monotonic() if now is None else now
        if action == "removal":
            self.service_at = None
            self.volumes.clear()
            self.attempted.clear()
            return ()
        if action != "arrival":
            return ()
        self.service_at = now
        return self._ready(now)

    def volume_event(self, action: str, drives: frozenset[str], now: float | None = None) -> tuple[str, ...]:
        now = time.monotonic() if now is None else now
        if action == "removal":
            for drive in drives:
                self.volumes.pop(drive, None)
                self.attempted.discard(drive)
            return ()
        if action != "arrival":
            return ()
        for drive in drives:
            self.volumes[drive] = now
        return self._ready(now)

    def _ready(self, now: float) -> tuple[str, ...]:
        if self.service_at is None or now - self.service_at > self.window_seconds:
            return ()
        ready = tuple(sorted(drive for drive, stamp in self.volumes.items()
                             if drive not in self.attempted and
                             abs(stamp - self.service_at) <= self.window_seconds))
        self.attempted.update(ready)
        return ready
