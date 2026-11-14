"""Compact JWS with Ed25519 (``alg: EdDSA``). Just enough for license tokens.

Only ``EdDSA`` is accepted on verification, so an attacker cannot downgrade to ``none``
or to an HMAC keyed with the public key.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class TokenError(ValueError):
    """The token is malformed, signed by an unknown key, or tampered with."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError as exc:
        raise TokenError("token is not valid base64url") from exc


def generate_keypair() -> tuple[str, str]:
    """Return (private_pem, public_pem). The private key belongs in the cloud registry only."""

    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("ascii")
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    return private, public


def load_private_key(pem: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TokenError("signing key must be Ed25519")
    return key


def load_public_key(pem: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, Ed25519PublicKey):
        raise TokenError("public key must be Ed25519")
    return key


def sign(claims: dict[str, Any], private_pem: str, *, kid: str = "1") -> str:
    header = {"alg": "EdDSA", "typ": "JWT", "kid": kid}
    signing_input = (
        _b64(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
        + "."
        + _b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    )
    signature = load_private_key(private_pem).sign(signing_input.encode("ascii"))
    return signing_input + "." + _b64(signature)


def verify(token: str, public_pems: list[str]) -> dict[str, Any]:
    """Return the claims when any trusted key verifies the signature."""

    parts = (token or "").strip().split(".")
    if len(parts) != 3:
        raise TokenError("token must have three parts")
    try:
        header = json.loads(_unb64(parts[0]))
        claims = json.loads(_unb64(parts[1]))
    except (ValueError, UnicodeDecodeError) as exc:
        raise TokenError("token is not valid JSON") from exc
    if not isinstance(header, dict) or header.get("alg") != "EdDSA":
        raise TokenError("unsupported algorithm")
    if not isinstance(claims, dict):
        raise TokenError("claims must be an object")
    signature = _unb64(parts[2])
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    for pem in public_pems:
        try:
            load_public_key(pem).verify(signature, signing_input)
            return claims
        except (InvalidSignature, TokenError, ValueError):
            continue
    raise TokenError("signature is not valid for any trusted key")
