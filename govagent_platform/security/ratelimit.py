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

MAX_TRACKED_KEYS = 50_000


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

    def _sweep(self, now: float, window: int) -> None:
        # Bound memory when many addresses fail once (rotating botnets, Tor).
        if len(self._events) <= MAX_TRACKED_KEYS:
            return
        stale = [key for key, events in self._events.items() if not events or events[-1] <= now - window]
        for key in stale:
            self._events.pop(key, None)

    def retry_after(self, keys: list[str], limit: int, window: int) -> int:
        """Seconds until the caller may try again; 0 when allowed."""

        return self.retry_after_limits([(key, limit) for key in keys], window)

    def retry_after_limits(self, checks: list[tuple[str, int]], window: int) -> int:
        """Like ``retry_after`` with a limit per key. Read-only: unknown keys are not stored."""

        now = time.monotonic()
        wait = 0
        with self._lock:
            for key, limit in checks:
                if key not in self._events:
                    continue
                events = self._prune(key, now, window)
                if not events:
                    self._events.pop(key, None)
                    continue
                if len(events) >= limit:
                    wait = max(wait, int(events[0] + window - now) + 1)
        return wait

    def record_failure(self, keys: list[str], window: int) -> None:
        now = time.monotonic()
        with self._lock:
            for key in keys:
                self._prune(key, now, window).append(now)
            self._sweep(now, window)

    def clear(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)


limiter = FailureLimiter()


def client_address(request: Request) -> str:
    from govagent_platform.security.client_ip import client_address as resolve

    return resolve(request)


def throttle_keys(request: Request, identifier: str) -> list[str]:
    address = client_address(request)
    digest = hashlib.sha256(identifier.strip().lower().encode()).hexdigest()[:16]
    keys = [f"ip:{address}", f"ip-id:{address}:{digest}"]
    if get_settings().login_account_rate_limit:
        keys.append(f"id:{digest}")
    return keys


def enforce(request: Request, identifier: str) -> list[str]:
    """Raise 429 when this client has failed too often. Returns the keys to record on failure."""

    settings = get_settings()
    keys = throttle_keys(request, identifier)
    checks = [
        (key, settings.login_account_rate_limit if key.startswith("id:") else settings.login_rate_limit)
        for key in keys
    ]
    wait = limiter.retry_after_limits(checks, settings.login_rate_window_seconds)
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
