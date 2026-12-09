"""Sliding-window API rate limiter with optional Redis backend and in-memory fallback."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings
from app.core.exceptions import RateLimitExceededError


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60, redis_url: str = "") -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._redis = None
        if redis_url:
            try:
                import redis

                self._redis = redis.Redis.from_url(redis_url, decode_responses=True)
                self._redis.ping()
            except Exception:
                self._redis = None

    def check_and_consume(self, key: str) -> tuple[bool, int]:
        now = time.time()
        if self._redis is not None:
            redis_key = f"fg:ratelimit:{key}"
            pipe = self._redis.pipeline()
            pipe.zremrangebyscore(redis_key, 0, now - self.window_seconds)
            pipe.zadd(redis_key, {f"{now}": now})
            pipe.zcard(redis_key)
            pipe.expire(redis_key, self.window_seconds)
            _, _, count, _ = pipe.execute()
            remaining = max(0, self.max_requests - int(count))
            return int(count) <= self.max_requests, remaining

        with self._lock:
            bucket = self._buckets[key]
            cutoff = now - self.window_seconds
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False, 0
            bucket.append(now)
            return True, self.max_requests - len(bucket)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """FastAPI middleware enforcing per-client IP rate limits."""

    def __init__(self, app, limiter: SlidingWindowRateLimiter | None = None) -> None:
        super().__init__(app)
        settings = get_settings()
        self.limiter = limiter or SlidingWindowRateLimiter(
            max_requests=settings.rate_limit_requests,
            window_seconds=settings.rate_limit_window_seconds,
            redis_url=settings.redis_url,
        )

    async def dispatch(self, request: Request, call_next):
        if request.url.path.startswith("/api/v1/system/health"):
            return await call_next(request)
        client_ip = request.client.host if request.client else "unknown"
        allowed, remaining = self.limiter.check_and_consume(client_ip)
        if not allowed:
            raise RateLimitExceededError(retry_after_seconds=self.limiter.window_seconds)
        response = await call_next(request)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
