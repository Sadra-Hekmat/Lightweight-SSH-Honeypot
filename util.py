"""Small dependency-free helpers (bounded, self-expiring state)."""

import time
from collections import deque


class TTLCounter:
    """Counts events per key; a key's count resets after `ttl` seconds idle.

    Memory is bounded: expired keys are swept periodically and the table is
    capped at `max_keys` (oldest evicted).
    """

    def __init__(self, ttl: float = 3600, max_keys: int = 50_000, clock=time.monotonic):
        self.ttl, self.max_keys, self._clock = ttl, max_keys, clock
        self._d: dict[str, tuple[int, float]] = {}
        self._ops = 0

    def incr(self, key: str) -> int:
        now = self._clock()
        count, seen = self._d.get(key, (0, now))
        if now - seen > self.ttl:
            count = 0
        count += 1
        self._d[key] = (count, now)
        self._ops += 1
        if self._ops % 500 == 0 or len(self._d) > self.max_keys:
            self._sweep(now)
        return count

    def get(self, key: str) -> int:
        count, seen = self._d.get(key, (0, 0))
        return count if self._clock() - seen <= self.ttl else 0

    def _sweep(self, now: float):
        self._d = {k: v for k, v in self._d.items() if now - v[1] <= self.ttl}
        if len(self._d) > self.max_keys:
            keep = sorted(self._d.items(), key=lambda kv: kv[1][1])[-self.max_keys // 2:]
            self._d = dict(keep)


class SlidingWindowAlert:
    """Fires once when a key reaches `threshold` events inside `window`
    seconds, then stays quiet for one further window (cooldown)."""

    def __init__(self, threshold: int, window: float, clock=time.monotonic):
        self.threshold, self.window, self._clock = threshold, window, clock
        self._events: dict[str, deque] = {}
        self._muted_until: dict[str, float] = {}

    def hit(self, key: str) -> int | None:
        """Record an event. Returns the count if an alert should fire."""
        now = self._clock()
        q = self._events.setdefault(key, deque())
        q.append(now)
        while q and now - q[0] >= self.window:
            q.popleft()
        if len(q) >= self.threshold and self._muted_until.get(key, 0) <= now:
            self._muted_until[key] = now + self.window
            self._prune(now)
            return len(q)
        return None

    def _prune(self, now: float):
        for k in [k for k, q in self._events.items() if not q or now - q[-1] >= self.window]:
            self._events.pop(k, None)
        for k in [k for k, t in self._muted_until.items() if t <= now]:
            self._muted_until.pop(k, None)
