"""Failure-based sign-in throttle.

Only failed attempts count, so legitimate users and automated tests that sign in
correctly are never slowed down. State is per process: with several replicas the
effective limit is ``limit x replicas``, so also rate-limit ``POST /platform/v1/session``
at the ingress. A success clears the (client, email) counter.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request

from govagent_platform.config import get_settings


class FailureLimiter:
    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._events.clear()

    def _prune(self, key: str, now: float, window: int) -> deque[float]:
        events = self._events[key]
        while events and events[0] <= now - window:
            events.popleft()
        return events

    def retry_after(self, keys: list[str], limit: int, window: int) -> int:
        """Seconds until the caller may try again; 0 when allowed."""

        now = time.monotonic()
        wait = 0
        with self._lock:
            for key in keys:
                events = self._prune(key, now, window)
                if len(events) >= limit:
                    wait = max(wait, int(events[0] + window - now) + 1)
        return wait

    def record_failure(self, keys: list[str], window: int) -> None:
        now = time.monotonic()
        with self._lock:
            for key in keys:
                self._prune(key, now, window).append(now)

    def clear(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)


limiter = FailureLimiter()


def client_address(request: Request) -> str:
    settings = get_settings()
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for", "")
        hops = [hop.strip() for hop in forwarded.split(",") if hop.strip()]
        if hops:
            return hops[-1]
    return request.client.host if request.client else "unknown"


def throttle_keys(request: Request, identifier: str) -> list[str]:
    address = client_address(request)
    digest = hashlib.sha256(identifier.strip().lower().encode()).hexdigest()[:16]
    return [f"ip:{address}", f"ip-id:{address}:{digest}"]


def enforce(request: Request, identifier: str) -> list[str]:
    """Raise 429 when this client has failed too often. Returns the keys to record on failure."""

    settings = get_settings()
    keys = throttle_keys(request, identifier)
    wait = limiter.retry_after(keys, settings.login_rate_limit, settings.login_rate_window_seconds)
    if wait:
        from govagent_platform.observability import RATE_LIMITED

        RATE_LIMITED.inc()
        raise HTTPException(
            status_code=429,
            detail="Too many failed sign-in attempts. Try again later.",
            headers={"Retry-After": str(wait)},
        )
    return keys


def record_failure(keys: list[str]) -> None:
    from govagent_platform.observability import LOGIN_FAILURES

    LOGIN_FAILURES.inc()
    limiter.record_failure(keys, get_settings().login_rate_window_seconds)
