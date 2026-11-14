"""License tokens and the offline decision. No database needed beyond the shared fixtures."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest

from govagent_platform.config import get_settings
from govagent_platform.licensing import jws
from govagent_platform.licensing.license import (
    CheckinState,
    evaluate_license,
    issue_token,
    parse_claims,
    verify_token,
)

NOW = datetime(2026, 11, 14, 12, 0, tzinfo=UTC)


def _claims(**overrides):
    base = {
        "sub": "11111111-1111-4111-8111-111111111111",
        "org": "Acme",
        "tier": "enterprise",
        "seats": 25,
        "kind": "self_hosted",
        "iat": int((NOW - timedelta(days=1)).timestamp()),
        "exp": int((NOW + timedelta(days=30)).timestamp()),
    }
    base.update(overrides)
    return parse_claims(base)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_sign_and_verify_round_trip():
    private, public = jws.generate_keypair()
    token = jws.sign({"tier": "business"}, private)
    assert jws.verify(token, [public]) == {"tier": "business"}


def test_tampered_payload_is_rejected():
    private, public = jws.generate_keypair()
    head, _, sig = jws.sign({"tier": "starter"}, private).split(".")
    forged = ".".join([head, _b64(json.dumps({"tier": "enterprise"}).encode()), sig])
    with pytest.raises(jws.TokenError):
        jws.verify(forged, [public])


def test_signature_from_another_key_is_rejected():
    private, _ = jws.generate_keypair()
    _, other_public = jws.generate_keypair()
    with pytest.raises(jws.TokenError):
        jws.verify(jws.sign({"tier": "business"}, private), [other_public])


@pytest.mark.parametrize("alg", ["none", "HS256", "RS256"])
def test_algorithm_downgrade_is_rejected(alg):
    _, public = jws.generate_keypair()
    header = _b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = _b64(json.dumps({"tier": "enterprise"}).encode())
    for token in (f"{header}.{body}.", f"{header}.{body}.{_b64(b'x' * 32)}"):
        with pytest.raises(jws.TokenError):
            jws.verify(token, [public])


@pytest.mark.parametrize("token", ["", "a.b", "a.b.c.d", "!!.!!.!!"])
def test_malformed_tokens_are_rejected(token):
    _, public = jws.generate_keypair()
    with pytest.raises(jws.TokenError):
        jws.verify(token, [public])


def test_issue_and_verify_through_settings(licensing_env):
    settings = get_settings()
    token = issue_token(
        settings,
        license_id="11111111-1111-4111-8111-111111111111",
        org="Acme",
        tier="enterprise",
        seats=10,
        expires_at=NOW + timedelta(days=10),
        kind="self_hosted",
    )
    claims = verify_token(token, settings)
    assert (claims.tier, claims.seats, claims.org) == ("enterprise", 10, "Acme")


def test_unknown_tier_in_a_signed_token_lands_on_starter():
    assert _claims(tier="platinum").tier == "starter"


def _decide(claims, state, now=NOW):
    return evaluate_license(claims, state, now, grace_days=14, checkin_hours=24)


def test_valid_license_with_recent_checkin():
    result = _decide(_claims(), CheckinState(NOW - timedelta(hours=3), False))
    assert (result.status, result.tier, result.seats) == ("licensed", "enterprise", 25)


def test_missing_license_is_starter_not_lockout():
    result = _decide(None, CheckinState(None, False))
    assert (result.status, result.tier) == ("unlicensed", "starter")


def test_overdue_checkin_is_grace_then_stale():
    claims = _claims()
    assert _decide(claims, CheckinState(NOW - timedelta(days=3), False)).status == "grace"
    stale = _decide(claims, CheckinState(NOW - timedelta(days=16), False))
    assert (stale.status, stale.tier) == ("stale", "starter")


def test_expiry_has_a_grace_period():
    claims = _claims(exp=int((NOW - timedelta(days=2)).timestamp()))
    assert _decide(claims, CheckinState(NOW, False)).status == "grace"
    late = _claims(exp=int((NOW - timedelta(days=20)).timestamp()))
    assert _decide(late, CheckinState(NOW, False)).tier == "starter"


def test_revocation_wins_immediately():
    result = _decide(_claims(), CheckinState(NOW, True))
    assert (result.status, result.tier) == ("revoked", "starter")
