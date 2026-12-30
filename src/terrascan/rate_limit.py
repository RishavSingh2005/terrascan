"""Rate-limiting backends: bounded in-memory sliding window and atomic Redis Lua limiter.

Local development uses ``SlidingWindowLimiter`` by default. Multi-worker
production deployments should set ``TERRASCAN_REDIS_URL`` (and install ``redis``)
or enforce limits at an API gateway/WAF.
"""
from __future__ import annotations

from collections import defaultdict, deque
from threading import Lock
from time import monotonic, time
from typing import Protocol
from uuid import uuid4

from .config import (
    RATE_LIMIT_REQUESTS,
    RATE_LIMIT_WINDOW_SECONDS,
    REDIS_FAIL_CLOSED,
    REDIS_URL,
)


class RateLimiter(Protocol):
    window: int

    def allowed(self, key: str) -> bool: ...


class SlidingWindowLimiter:
    """Thread-safe, memory-bounded process-local sliding-window rate limiter."""

    def __init__(self, limit: int = 120, window_seconds: int = 60, max_keys: int = 10000):
        self.limit = limit
        self.window = window_seconds
        self.max_keys = max_keys
        self.events: dict[str, deque[float]] = defaultdict(deque)
        self.lock = Lock()
        self._last_prune = monotonic()

    def _prune(self, now: float, *, reserve_slot: bool = False) -> None:
        cutoff = now - self.window
        expired_keys = []
        for key, queue in self.events.items():
            while queue and queue[0] <= cutoff:
                queue.popleft()
            if not queue:
                expired_keys.append(key)
        for key in expired_keys:
            del self.events[key]
        cap = max(self.max_keys - (1 if reserve_slot else 0), 0)
        while len(self.events) > cap:
            oldest_key = min(self.events, key=lambda k: self.events[k][-1] if self.events[k] else 0.0)
            del self.events[oldest_key]
        self._last_prune = now

    def allowed(self, key: str) -> bool:
        now = monotonic()
        with self.lock:
            is_new = key not in self.events
            if (
                now - self._last_prune >= self.window
                or len(self.events) > self.max_keys
                or (is_new and len(self.events) >= self.max_keys)
            ):
                self._prune(now, reserve_slot=is_new)
            queue = self.events[key]
            cutoff = now - self.window
            while queue and queue[0] <= cutoff:
                queue.popleft()
            if len(queue) >= self.limit:
                return False
            queue.append(now)
            return True


_REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
    return 0
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 1000)
return 1
"""


class RedisSlidingWindowLimiter:
    """Atomic Redis Lua sliding-window limiter for multi-worker deployments."""

    def __init__(
        self,
        redis_client,
        *,
        limit: int = 120,
        window_seconds: int = 60,
        key_prefix: str = "terrascan:rl:",
        fail_closed: bool = True,
    ):
        self.client = redis_client
        self.limit = limit
        self.window = window_seconds
        self.key_prefix = key_prefix
        self.fail_closed = fail_closed
        self._script = self.client.register_script(_REDIS_SLIDING_WINDOW_LUA)

    def allowed(self, key: str) -> bool:
        now_ms = int(time() * 1000)
        window_ms = int(self.window * 1000)
        member = f"{now_ms}:{uuid4().hex}"
        try:
            result = self._script(
                keys=[f"{self.key_prefix}{key}"],
                args=[now_ms, window_ms, self.limit, member],
            )
            return int(result) == 1
        except Exception:
            # Explicit outage policy: fail closed by default to protect API capacity.
            return not self.fail_closed


def build_rate_limiter() -> RateLimiter:
    """Build Redis limiter when TERRASCAN_REDIS_URL is configured; else local fallback."""
    if REDIS_URL:
        try:
            import redis  # optional dependency for distributed deployments
        except ImportError as exc:
            raise RuntimeError(
                "TERRASCAN_REDIS_URL is set, but the 'redis' package is not installed"
            ) from exc
        client = redis.Redis.from_url(REDIS_URL, socket_connect_timeout=2, socket_timeout=2)
        return RedisSlidingWindowLimiter(
            client,
            limit=RATE_LIMIT_REQUESTS,
            window_seconds=RATE_LIMIT_WINDOW_SECONDS,
            fail_closed=REDIS_FAIL_CLOSED,
        )
    return SlidingWindowLimiter(limit=RATE_LIMIT_REQUESTS, window_seconds=RATE_LIMIT_WINDOW_SECONDS)
