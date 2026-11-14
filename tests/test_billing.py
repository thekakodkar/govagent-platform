"""Stripe in test mode, with Stripe itself replaced by a fake transport. No network is used."""

from __future__ import annotations

import json
import time
from urllib.parse import parse_qsl

import httpx
import pytest
from sqlalchemy import text

from govagent_platform.config import SettingsError, get_settings
from govagent_platform.db import begin_platform, begin_tenant
from govagent_platform.services import billing
from govagent_platform.services.billing import SignatureError, encode_form, sign_payload, verify_signature
from tests import accounts
from tests.conftest import set_tier

SECRET = "whsec_unit"


# --- signature -------------------------------------------------------------------------------------


def test_valid_signature_passes():
    body = b'{"id":"evt_1"}'
    verify_signature(body, sign_payload(body, SECRET), SECRET)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda body, header: (body + b" ", header),  # tampered body
        lambda body, header: (body, header.replace("v1=", "v1=00")),  # tampered signature
        lambda body, header: (body, None),  # missing header
        lambda body, header: (body, "garbage"),  # malformed
        lambda body, header: (body, "t=abc,v1=ff"),  # non-numeric timestamp
        lambda body, header: (body, header.split(",")[0]),  # no v1
    ],
)
def test_bad_signatures_are_rejected(mutate):
    body = b'{"id":"evt_1"}'
    body, header = mutate(body, sign_payload(body, SECRET))
    with pytest.raises(SignatureError):
        verify_signature(body, header, SECRET)


def test_wrong_secret_and_unset_secret_are_rejected():
    body = b"{}"
    with pytest.raises(SignatureError):
        verify_signature(body, sign_payload(body, "whsec_other"), SECRET)
    with pytest.raises(SignatureError):
        verify_signature(body, sign_payload(body, ""), "")


def test_old_and_future_timestamps_are_rejected():
    body = b"{}"
    for offset in (-600, 600):
        header = sign_payload(body, SECRET, timestamp=int(time.time()) + offset)
        with pytest.raises(SignatureError):
            verify_signature(body, header, SECRET)


def test_any_matching_v1_signature_is_enough():
    body = b"{}"
    header = sign_payload(body, SECRET)
    verify_signature(body, f"{header},v1={'0' * 64}", SECRET)  # Stripe sends several during secret rolls


def test_form_encoding_follows_stripes_bracket_style():
    pairs = encode_form(
        {"mode": "subscription", "line_items": [{"price": "p", "quantity": 1}], "automatic_tax": {"enabled": True}}
    )
    assert ("line_items[0][price]", "p") in pairs
    assert ("automatic_tax[enabled]", "true") in pairs


# --- configuration guards --------------------------------------------------------------------------


def test_a_live_stripe_key_is_refused(monkeypatch):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_nope")
    with pytest.raises(SettingsError):
        get_settings()


def test_restricted_test_keys_are_accepted(monkeypatch):
    from govagent_platform.config import clear_settings_cache

    monkeypatch.setenv("STRIPE_SECRET_KEY", "rk_test_ok")
    clear_settings_cache()
    assert get_settings().stripe_secret_key == "rk_test_ok"
    clear_settings_cache()


def test_the_secret_never_appears_in_repr():
    settings = get_settings()
    assert "whsec" not in repr(settings) and "sk_test" not in repr(settings)


# --- checkout and portal ---------------------------------------------------------------------------


class FakeStripe:
    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.status = 200

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.status >= 400:
            return httpx.Response(self.status, json={"error": {"message": "sk_test_unit leaked?"}})
        if request.url.path.endswith("/checkout/sessions"):
            return httpx.Response(200, json={"id": "cs_1", "url": "https://checkout.stripe.test/c/cs_1"})
        return httpx.Response(200, json={"id": "bps_1", "url": "https://billing.stripe.test/p/bps_1"})

    def form(self, index: int = -1) -> dict[str, str]:
        return dict(parse_qsl(self.requests[index].content.decode()))


@pytest.fixture
def stripe(monkeypatch):
    fake = FakeStripe()
    monkeypatch.setattr(billing, "http_client", lambda: httpx.Client(transport=httpx.MockTransport(fake.handler)))
    return fake


def _admin(client):
    accounts.login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD)


def test_checkout_creates_a_hosted_session_with_tax_and_tenant_binding(licensing_env, client, session, world, stripe):
    set_tier(session, world.alpha, "starter")
    _admin(client)
    response = client.post("/tenant/v1/billing/checkout", json={"tier": "business", "interval": "year"})
    assert response.status_code == 200, response.text
    assert response.json() == {"url": "https://checkout.stripe.test/c/cs_1"}
    request = stripe.requests[-1]
    assert request.url.path == "/v1/checkout/sessions"
    assert request.headers["authorization"].startswith("Basic ")
    form = stripe.form()
    assert form["mode"] == "subscription"
    assert form["line_items[0][price]"] == "price_biz_y"
    assert form["automatic_tax[enabled]"] == "true"
    assert form["tax_id_collection[enabled]"] == "true"
    assert form["client_reference_id"] == str(world.alpha.id)
    assert form["metadata[tenant_id]"] == str(world.alpha.id)
    assert form["success_url"].startswith("https://console.example.test/")


def test_checkout_input_errors(licensing_env, client, session, world, stripe):
    set_tier(session, world.alpha, "starter")
    _admin(client)
    assert client.post("/tenant/v1/billing/checkout", json={"tier": "business", "interval": "week"}).status_code == 422
    assert client.post("/tenant/v1/billing/checkout", json={"tier": "starter", "interval": "month"}).status_code == 422
    assert stripe.requests == []


def test_checkout_without_stripe_configured_is_a_clean_503(client, world):
    _admin(client)
    response = client.post("/tenant/v1/billing/checkout", json={"tier": "business", "interval": "month"})
    assert response.status_code == 503


def test_stripe_errors_become_502_without_leaking_provider_text(licensing_env, client, session, world, stripe):
    set_tier(session, world.alpha, "starter")
    stripe.status = 402
    _admin(client)
    response = client.post("/tenant/v1/billing/checkout", json={"tier": "business", "interval": "month"})
    assert response.status_code == 502
    assert "sk_test" not in response.text


def test_active_subscribers_use_the_portal_not_a_second_checkout(licensing_env, client, session, world, stripe):
    set_tier(session, world.alpha, "business", stripe_customer_id="cus_1", stripe_subscription_id="sub_1")
    _admin(client)
    assert client.post("/tenant/v1/billing/checkout", json={"tier": "enterprise", "interval": "month"}).status_code == 409
    portal = client.post("/tenant/v1/billing/portal")
    assert portal.status_code == 200, portal.text
    assert stripe.form()["customer"] == "cus_1"
    assert stripe.requests[-1].url.path == "/v1/billing_portal/sessions"


def test_portal_needs_a_billing_account(licensing_env, client, session, world, stripe):
    set_tier(session, world.alpha, "starter")
    _admin(client)
    assert client.post("/tenant/v1/billing/portal").status_code == 409


def test_billing_summary_for_any_member(licensing_env, client, session, world):
    set_tier(session, world.alpha, "business", seats=10)
    accounts.login(client, accounts.AUDITOR_EMAIL, accounts.AUDITOR_PASSWORD)
    body = client.get("/tenant/v1/billing").json()
    assert (body["tier"], body["seats"], body["seats_used"]) == ("business", 10, 2)
    assert body["can_manage"] is False and body["checkout_available"] is True
    assert body["stripe_mode"] == "test"
    assert "sso" in body["features"] and "scim" not in body["features"]


# --- webhook -----------------------------------------------------------------------------------------


def _event(event_id: str, kind: str, obj: dict) -> bytes:
    return json.dumps({"id": event_id, "type": kind, "data": {"object": obj}}).encode()


def _post(client, payload: bytes, secret: str = SECRET, header: str | None = None):
    return client.post(
        "/billing/v1/stripe/webhook",
        content=payload,
        headers={"Stripe-Signature": header if header is not None else sign_payload(payload, secret)},
    )


def _license(session, tenant):
    begin_platform(session)
    return session.execute(
        text("SELECT tier, status, stripe_customer_id, stripe_subscription_id FROM licenses WHERE tenant_id = :t"),
        {"t": tenant.id},
    ).one_or_none()


def _checkout_done(world, event_id="evt_checkout"):
    return _event(
        event_id,
        "checkout.session.completed",
        {
            "object": "checkout.session",
            "client_reference_id": str(world.alpha.id),
            "customer": "cus_9",
            "subscription": "sub_9",
            "metadata": {"tenant_id": str(world.alpha.id), "tier": "business"},
        },
    )


def test_unsigned_or_badly_signed_events_change_nothing(licensing_env, client, session, world):
    payload = _checkout_done(world)
    assert client.post("/billing/v1/stripe/webhook", content=payload).status_code == 400
    assert _post(client, payload, secret="whsec_wrong").status_code == 400
    assert _post(client, payload + b" ", header=sign_payload(payload, SECRET)).status_code == 400  # body altered after signing
    assert _license(session, world.alpha) is None


def test_webhook_works_without_a_session_and_ignores_cookies(licensing_env, client, session, world):
    client.cookies.clear()
    response = _post(client, _checkout_done(world))
    assert response.status_code == 200, response.text
    row = _license(session, world.alpha)
    assert (row.tier, row.status, row.stripe_customer_id, row.stripe_subscription_id) == (
        "business",
        "active",
        "cus_9",
        "sub_9",
    )


def test_replayed_event_is_applied_once(licensing_env, client, session, world):
    payload = _checkout_done(world)
    assert _post(client, payload).json()["handled"] is True
    set_tier(session, world.alpha, "starter")  # an operator change between delivery and replay
    replay = _post(client, payload)
    assert replay.status_code == 200 and replay.json()["duplicate"] is True
    assert _license(session, world.alpha).tier == "starter"
    begin_platform(session)
    count = session.execute(text("SELECT count(*) FROM billing_events WHERE event_id = 'evt_checkout'")).scalar_one()
    assert count == 1


def test_subscription_lifecycle_updates_tier(licensing_env, client, session, world):
    _post(client, _checkout_done(world))
    updated = _event(
        "evt_upd",
        "customer.subscription.updated",
        {
            "object": "subscription",
            "id": "sub_9",
            "customer": "cus_9",
            "status": "active",
            "metadata": {"tenant_id": str(world.alpha.id)},
            "current_period_end": int(time.time()) + 86400 * 30,
            "items": {"data": [{"price": {"id": "price_ent_y"}}]},
        },
    )
    assert _post(client, updated).json()["handled"] is True
    assert _license(session, world.alpha).tier == "enterprise"

    failed = _event("evt_fail", "invoice.payment_failed", {"object": "invoice", "customer": "cus_9", "subscription": "sub_9"})
    assert _post(client, failed).json()["handled"] is True
    row = _license(session, world.alpha)
    assert (row.tier, row.status) == ("enterprise", "past_due")  # still entitled while Stripe retries

    deleted = _event(
        "evt_del",
        "customer.subscription.deleted",
        {"object": "subscription", "id": "sub_9", "customer": "cus_9", "metadata": {}},
    )
    assert _post(client, deleted).json()["handled"] is True
    row = _license(session, world.alpha)
    assert (row.tier, row.status) == ("starter", "canceled")


def test_unknown_price_or_tenant_is_acknowledged_but_ignored(licensing_env, client, session, world):
    unknown_price = _event(
        "evt_p",
        "customer.subscription.updated",
        {
            "object": "subscription",
            "id": "sub_x",
            "customer": "cus_x",
            "status": "active",
            "metadata": {"tenant_id": str(world.alpha.id)},
            "items": {"data": [{"price": {"id": "price_unknown"}}]},
        },
    )
    assert _post(client, unknown_price).json()["handled"] is False
    nobody = _event("evt_n", "customer.subscription.deleted", {"object": "subscription", "id": "sub_none", "metadata": {}})
    assert _post(client, nobody).status_code == 200
    assert _license(session, world.alpha) is None
    other = _event("evt_o", "charge.refunded", {"object": "charge"})
    assert _post(client, other).json()["handled"] is False


def test_a_forged_tenant_in_metadata_cannot_come_from_outside_stripe(licensing_env, client, session, world):
    """Only a valid signature can name a tenant. Without it the same body does nothing."""

    payload = _checkout_done(world, "evt_forged")
    assert _post(client, payload, header=sign_payload(payload, "whsec_attacker")).status_code == 400
    assert _license(session, world.alpha) is None


def test_webhook_events_are_audited_as_system(licensing_env, client, session, world):
    _post(client, _checkout_done(world))
    begin_tenant(session, world.alpha.id)
    rows = session.execute(
        text("SELECT actor_scope, actor_id, action FROM audit_events WHERE action = 'billing.checkout.session.completed'")
    ).all()
    assert rows and rows[0].actor_scope == "system" and rows[0].actor_id is None


def test_effective_tier_follows_the_webhook_end_to_end(licensing_env, client, session, world):
    set_tier(session, world.alpha, "starter")
    _admin(client)
    assert client.get("/tenant/v1/compliance/export").status_code == 402
    client.cookies.clear()
    _post(client, _checkout_done(world))
    _admin(client)
    assert client.get("/tenant/v1/compliance/export").status_code == 200
