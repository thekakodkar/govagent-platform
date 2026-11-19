"""ASGI middleware: request id, size limit, CSRF origin check, security headers, access log, metrics.

Written as plain ASGI (not ``BaseHTTPMiddleware``) so streaming responses and
exceptions behave and request-scoped context variables reach the endpoints.
"""

from __future__ import annotations

import contextlib
import hmac
import logging
import threading
import time
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from opentelemetry import trace
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from govagent_platform.config import Settings
from govagent_platform.observability import (
    HTTP_LATENCY,
    HTTP_REQUESTS,
    new_request_id,
    request_id_var,
    tenant_id_var,
)
from govagent_platform.security.client_ip import is_blocked, resolve_client_address
from govagent_platform.telemetry import tracer

logger = logging.getLogger("govagent_platform.http")

ORIGIN_HEADER = b"x-govagent-origin"
ORIGIN_LOCK_EXEMPT = frozenset({"/healthz", "/readyz"})
ORIGIN_BYPASS_LOG_WINDOW = 10 * 60
_FORBIDDEN_BODY = b"Forbidden"
_origin_lock = threading.Lock()
_ORIGIN_BYPASS_COUNT = 0
_ORIGIN_BYPASS_LAST: dict[str, float] = {}

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# 'unsafe-inline' for scripts and styles is needed by the Next.js static export
# (inline hydration data). Everything else is locked to this origin.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)
# The interactive API docs load their assets from a CDN, so they get a separate policy.
DOCS_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://fastapi.tiangolo.com; "
    "connect-src 'self'; frame-ancestors 'none'"
)


def _headers(scope: Scope) -> dict[str, str]:
    return {key.decode("latin-1").lower(): value.decode("latin-1") for key, value in scope["headers"]}


def _origin_allowed(headers: dict[str, str], scope: Scope, settings: Settings) -> bool:
    """Same-origin check for state-changing requests that carry a browser Origin."""

    origin = headers.get("origin")
    if origin is None:
        # Browsers always send Origin on cross-origin writes. No Origin means a
        # non-browser client, unless the browser itself says it is cross-site.
        return headers.get("sec-fetch-site", "same-origin") not in {"cross-site", "same-site"}
    if origin == "null":
        return False
    origin = origin.rstrip("/")
    if origin in settings.allowed_origins:
        return True
    host = headers.get("host", "")
    scheme = scope.get("scheme", "http")
    if settings.trust_proxy_headers and headers.get("x-forwarded-proto"):
        scheme = headers["x-forwarded-proto"].split(",")[-1].strip()
    if settings.trust_proxy_headers and headers.get("x-forwarded-host"):
        host = headers["x-forwarded-host"].split(",")[-1].strip()
    parsed = urlsplit(origin)
    return parsed.scheme == scheme and parsed.netloc == host


def origin_lock_status() -> dict[str, bool | int]:
    """Operator-facing status. The secret itself is never included."""

    from govagent_platform.config import get_settings

    try:
        enabled = bool(get_settings().origin_secret)
    except Exception:  # noqa: BLE001 - status must stay available even mid-startup
        enabled = False
    return {"enabled": enabled, "blocked_since_boot": _ORIGIN_BYPASS_COUNT}


def reset_origin_lock_stats() -> None:
    """Test helper."""

    global _ORIGIN_BYPASS_COUNT
    with _origin_lock:
        _ORIGIN_BYPASS_COUNT = 0
        _ORIGIN_BYPASS_LAST.clear()


def _secret_matches(provided: str, secret: str) -> bool:
    if not provided or not secret:
        return False
    try:
        return hmac.compare_digest(provided, secret)
    except (TypeError, ValueError):
        return False


def _peer_for_bypass(scope: Scope, forwarded: str, hops: int, trust: bool) -> str:
    client = scope.get("client")
    peer = client[0] if client else "unknown"
    # Bypass logs must not trust CF-Connecting-IP: a direct caller can forge it.
    return resolve_client_address(
        peer=peer or "unknown",
        forwarded_for=forwarded,
        cf_connecting_ip="",
        origin_ok=False,
        trust_proxy_headers=trust,
        trusted_proxy_hops=hops,
    )


def _record_origin_bypass(scope: Scope, headers: dict[str, str], settings: Settings) -> None:
    """Count every rejection. Log at most once per client address every ten minutes."""

    global _ORIGIN_BYPASS_COUNT
    ip = _peer_for_bypass(
        scope,
        headers.get("x-forwarded-for", ""),
        settings.trusted_proxy_hops,
        settings.trust_proxy_headers,
    )
    path = (scope.get("path") or "")[:200]
    user_agent = (headers.get("user-agent") or "")[:255]
    now = time.time()
    should_log = False
    with _origin_lock:
        _ORIGIN_BYPASS_COUNT += 1
        last = _ORIGIN_BYPASS_LAST.get(ip, 0.0)
        if now - last >= ORIGIN_BYPASS_LOG_WINDOW:
            _ORIGIN_BYPASS_LAST[ip] = now
            if len(_ORIGIN_BYPASS_LAST) > 5000:
                cutoff = now - ORIGIN_BYPASS_LOG_WINDOW
                stale = [key for key, seen in _ORIGIN_BYPASS_LAST.items() if seen < cutoff][:2500]
                for key in stale:
                    _ORIGIN_BYPASS_LAST.pop(key, None)
            should_log = True
    if should_log:
        logger.warning(
            "origin bypass blocked",
            extra={"event": "ORIGIN_BYPASS_BLOCKED", "client_ip": ip, "path": path, "user_agent": user_agent},
        )


class PlatformMiddleware:
    def __init__(self, app: ASGIApp, settings: Settings):
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        provided_origin = ""
        kept_headers: list[tuple[bytes, bytes]] = []
        for key, value in scope.get("headers") or []:
            if key == ORIGIN_HEADER:
                provided_origin = value.decode("latin-1").strip()
            else:
                kept_headers.append((key, value))
        scope = dict(scope)
        scope["headers"] = kept_headers
        state = dict(scope.get("state") or {})
        scope["state"] = state

        headers = _headers(scope)
        request_id = new_request_id(headers.get("x-request-id"))
        request_id_var.set(request_id)
        tenant_id_var.set(None)
        method = scope["method"]
        path = scope["path"]
        started = time.perf_counter()
        status_holder = {"status": 500}
        origin_ok = False
        if self.settings.origin_secret and path not in ORIGIN_LOCK_EXEMPT and _secret_matches(
            provided_origin, self.settings.origin_secret
        ):
            origin_ok = True
            state["platform_origin_ok"] = True
        peer = scope["client"][0] if scope.get("client") else "unknown"
        client_ip = resolve_client_address(
            peer=peer or "unknown",
            forwarded_for=headers.get("x-forwarded-for", ""),
            cf_connecting_ip=headers.get("cf-connecting-ip", ""),
            origin_ok=origin_ok,
            trust_proxy_headers=self.settings.trust_proxy_headers,
            trusted_proxy_hops=self.settings.trusted_proxy_hops,
        )

        async def respond(
            status: int,
            body: bytes,
            extra: list[tuple[bytes, bytes]] | None = None,
            content_type: bytes = b"application/json",
        ) -> None:
            status_holder["status"] = status
            await send_wrapper(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [(b"content-type", content_type), *(extra or [])],
                }
            )
            await send({"type": "http.response.body", "body": body})

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                response_headers = list(message.get("headers", []))
                names = {name.lower() for name, _ in response_headers}
                extra = self._security_headers(path, names)
                extra.append((b"x-request-id", request_id.encode()))
                message = {**message, "headers": response_headers + extra}
            await send(message)

        span_context = tracer().start_as_current_span(f"HTTP {method}", kind=trace.SpanKind.SERVER)
        with span_context as span:
            span.set_attribute("http.request.method", method)
            span.set_attribute("http.request_id", request_id)
            try:
                if self.settings.origin_secret and path not in ORIGIN_LOCK_EXEMPT and not origin_ok:
                    _record_origin_bypass(scope, headers, self.settings)
                    await respond(403, _FORBIDDEN_BODY, content_type=b"text/plain; charset=utf-8")
                    return
                if is_blocked(client_ip, self.settings.blocked_networks):
                    logger.warning(
                        "blocked cidr",
                        extra={"event": "CLIENT_IP_BLOCKED", "client_ip": client_ip, "path": path[:200]},
                    )
                    await respond(403, _FORBIDDEN_BODY, content_type=b"text/plain; charset=utf-8")
                    return
                if method in UNSAFE_METHODS:
                    if not _origin_allowed(headers, scope, self.settings):
                        await respond(403, b'{"detail":"Cross-origin request refused"}')
                        return
                    length = headers.get("content-length")
                    if length is not None and length.isdigit() and int(length) > self.settings.max_body_bytes:
                        await respond(413, b'{"detail":"Request body too large"}')
                        return
                    receive = self._limited(receive, self.settings.max_body_bytes)
                await self.app(scope, receive, send_wrapper)
            except _BodyTooLarge:
                if status_holder["status"] == 500:
                    await respond(413, b'{"detail":"Request body too large"}')
            except Exception:
                logger.exception("unhandled error", extra={"method": method, "path": path})
                if status_holder["status"] == 500:
                    with contextlib.suppress(Exception):  # the response may already have started
                        await respond(500, b'{"detail":"Internal server error"}')
            finally:
                route = scope.get("route")
                template = getattr(route, "path", None) or ("unmatched" if status_holder["status"] == 404 else path)
                duration = time.perf_counter() - started
                span.set_attribute("http.route", template)
                span.set_attribute("http.response.status_code", status_holder["status"])
                if path not in _QUIET_PATHS:
                    HTTP_REQUESTS.labels(method, template, str(status_holder["status"])).inc()
                    HTTP_LATENCY.labels(method, template).observe(duration)
                    logger.info(
                        "request",
                        extra={
                            "method": method,
                            "path": path,
                            "route": template,
                            "status": status_holder["status"],
                            "duration_ms": round(duration * 1000, 1),
                            "client_ip": client_ip,
                        },
                    )

    def _security_headers(self, path: str, already: set[bytes]) -> list[tuple[bytes, bytes]]:
        policy = DOCS_CONTENT_SECURITY_POLICY if path in _DOC_PATHS else CONTENT_SECURITY_POLICY
        headers = {
            b"content-security-policy": policy.encode(),
            b"x-content-type-options": b"nosniff",
            b"x-frame-options": b"DENY",
            b"referrer-policy": b"no-referrer",
            b"permissions-policy": b"camera=(), microphone=(), geolocation=(), payment=()",
            b"cross-origin-opener-policy": b"same-origin",
            b"cross-origin-resource-policy": b"same-origin",
        }
        if self.settings.is_production:
            headers[b"strict-transport-security"] = b"max-age=31536000; includeSubDomains"
        if path.startswith(("/platform/v1", "/tenant/v1", "/billing/v1", "/license/v1", "/readyz", "/healthz", "/version")):
            headers[b"cache-control"] = b"no-store"
        return [(name, value) for name, value in headers.items() if name not in already]

    @staticmethod
    def _limited(receive: Receive, limit: int) -> Callable[[], Awaitable[Message]]:
        seen = 0

        async def wrapped() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    raise _BodyTooLarge
            return message

        return wrapped


class _BodyTooLarge(Exception):
    pass


_DOC_PATHS = {"/docs", "/redoc", "/docs/oauth2-redirect"}
_QUIET_PATHS = {"/healthz", "/readyz"}
