"""Client address used for rate limits, access logs and optional CIDR blocks.

Callers cannot spoof the address by sending their own ``X-Forwarded-For`` or
``CF-Connecting-IP`` unless the request also passed the origin lock (or, for
``X-Forwarded-For`` only, ``PLATFORM_TRUST_PROXY_HEADERS`` is on). Proxies
append the address they saw, so untrusted entries sit on the left; we take the
hop our own proxies added, counting ``PLATFORM_TRUSTED_PROXY_HOPS`` from the
right (default 1).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from fastapi import Request

from govagent_platform.config import Settings, get_settings

_MAX_ADDRESS_LEN = 64


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = (value or "").strip()
    if not text or len(text) > _MAX_ADDRESS_LEN:
        return None
    if text.startswith("[") and text.endswith("]") and ":" in text:
        text = text[1:-1]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def parse_blocked_cidrs(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse a comma-separated CIDR list. Raises ValueError on the first invalid entry."""

    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for part in raw.split(","):
        text = part.strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError as exc:
            raise ValueError(text) from exc
    return tuple(networks)


def is_blocked(address: str, networks: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    parsed = parse_ip(address)
    if parsed is None:
        return False
    return any(parsed in network for network in networks)


def resolve_client_address(
    *,
    peer: str,
    forwarded_for: str,
    cf_connecting_ip: str = "",
    origin_ok: bool = False,
    trust_proxy_headers: bool = False,
    trusted_proxy_hops: int = 1,
) -> str:
    """Return a short client address string. Never raises."""

    if origin_ok:
        cf = parse_ip(cf_connecting_ip)
        if cf is not None:
            return str(cf)[:_MAX_ADDRESS_LEN]

    hops = [hop.strip() for hop in forwarded_for.split(",") if hop.strip()]
    if trust_proxy_headers and trusted_proxy_hops > 0 and hops:
        chosen = hops[-trusted_proxy_hops] if len(hops) >= trusted_proxy_hops else hops[0]
        parsed = parse_ip(chosen)
        if parsed is not None:
            return str(parsed)[:_MAX_ADDRESS_LEN]
        return chosen[:_MAX_ADDRESS_LEN]

    return (peer or "unknown")[:_MAX_ADDRESS_LEN]


def client_address(request: Request, settings: Settings | None = None) -> str:
    cfg = settings or get_settings()
    peer = request.client.host if request.client else "unknown"
    origin_ok = bool(getattr(request.state, "platform_origin_ok", False))
    return resolve_client_address(
        peer=peer,
        forwarded_for=request.headers.get("x-forwarded-for", ""),
        cf_connecting_ip=request.headers.get("cf-connecting-ip", ""),
        origin_ok=origin_ok,
        trust_proxy_headers=cfg.trust_proxy_headers,
        trusted_proxy_hops=cfg.trusted_proxy_hops,
    )
