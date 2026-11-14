"""Structured logs, request ids, Prometheus metrics and OTLP tracing setup."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import uuid
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

from prometheus_client import CollectorRegistry, Counter, Histogram

from govagent_platform.config import Settings

request_id_var: ContextVar[str | None] = ContextVar("platform_request_id", default=None)
tenant_id_var: ContextVar[str | None] = ContextVar("platform_tenant_id", default=None)

_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{8,64}$")

# Attributes that logging.LogRecord always has. Anything else passed with
# ``extra=`` is emitted as a JSON field.
_RESERVED = set(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {"message", "asctime", "taskName"}


def new_request_id(inbound: str | None = None) -> str:
    if inbound and _REQUEST_ID.match(inbound):
        return inbound
    return uuid.uuid4().hex


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        request_id = request_id_var.get()
        if request_id:
            payload["request_id"] = request_id
        tenant_id = tenant_id_var.get()
        if tenant_id:
            payload["tenant_id"] = tenant_id
        for key, value in record.__dict__.items():
            if key not in _RESERVED and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(settings: Settings) -> None:
    """Idempotent. Installs one stdout handler on the root logger so every library logs the same way."""

    handler = logging.StreamHandler(sys.stdout)
    if settings.log_format == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
        )
    handler._govagent_platform = True  # type: ignore[attr-defined]
    root = logging.getLogger()
    root.handlers[:] = [h for h in root.handlers if not getattr(h, "_govagent_platform", False)]
    root.addHandler(handler)
    root.setLevel(getattr(logging, settings.log_level, logging.INFO))
    for noisy in ("sentence_transformers", "httpx", "httpcore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    # Uvicorn's own access log is replaced by the request log in the middleware.
    logging.getLogger("uvicorn.access").disabled = True


# --------------------------------------------------------------------- metrics

REGISTRY = CollectorRegistry(auto_describe=True)
HTTP_REQUESTS = Counter(
    "platform_http_requests_total",
    "HTTP requests by method, route template and status code.",
    ["method", "route", "status"],
    registry=REGISTRY,
)
HTTP_LATENCY = Histogram(
    "platform_http_request_duration_seconds",
    "HTTP request latency by method and route template.",
    ["method", "route"],
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60),
    registry=REGISTRY,
)
EVALUATIONS = Counter(
    "platform_evaluations_total",
    "Agent evaluations by final status.",
    ["status"],
    registry=REGISTRY,
)
LOGIN_FAILURES = Counter(
    "platform_login_failures_total",
    "Rejected sign-in attempts.",
    registry=REGISTRY,
)
RATE_LIMITED = Counter(
    "platform_rate_limited_total",
    "Requests refused by the sign-in rate limiter.",
    registry=REGISTRY,
)


# --------------------------------------------------------------------- tracing


def configure_tracing(service_version: str) -> bool:
    """Install an OTLP/HTTP exporter when the standard OTel variables ask for one.

    ``OTEL_EXPORTER_OTLP_ENDPOINT`` (or ``OTEL_EXPORTER_OTLP_TRACES_ENDPOINT``)
    turns it on. ``OTEL_SERVICE_NAME`` defaults to ``govagent-platform``.
    Without either variable nothing is installed and spans are no-ops, as before.
    """

    if not (
        os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT") or os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
    ):
        return False
    if os.environ.get("OTEL_SDK_DISABLED", "").lower() == "true":
        return False
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    resource = Resource.create(
        {
            "service.name": os.environ.get("OTEL_SERVICE_NAME", "govagent-platform"),
            "service.version": service_version,
        }
    )
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    return True
