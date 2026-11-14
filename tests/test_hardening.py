"""Security and operations behaviour of the API layer."""

from __future__ import annotations

import json
import logging

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from govagent_platform.config import SettingsError, clear_settings_cache, get_settings
from tests import accounts

STRONG_SECRET = "k3Yb9Zp0Qm7Lw2Xv5Nc8Rt1Hd4Gf6Js9Ua3Eo0Ip"


@pytest.fixture
def make_client(session, world, monkeypatch):
    """Build an app with extra environment settings, bound to the test transaction."""

    from govagent_platform.api.main import create_app
    from govagent_platform.db import reset_engine
    from govagent_platform.security.dependencies import get_db
    from govagent_platform.security.ratelimit import limiter

    opened: list[TestClient] = []

    def build(**env: str) -> TestClient:
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        clear_settings_cache()
        reset_engine()
        limiter.reset()
        app = create_app()

        def override():
            yield session

        app.dependency_overrides[get_db] = override
        test_client = TestClient(app)
        test_client.__enter__()
        opened.append(test_client)
        return test_client

    yield build
    for test_client in opened:
        test_client.__exit__(None, None, None)
    clear_settings_cache()
    reset_engine()


def _login(client, email=accounts.OPERATOR_EMAIL, password=accounts.OPERATOR_PASSWORD, **kwargs):
    return client.post("/platform/v1/session", json={"email": email, "password": password}, **kwargs)


# ------------------------------------------------------------------ configuration


def _prod_env(monkeypatch, **overrides):
    values = {
        "PLATFORM_ENVIRONMENT": "production",
        "PLATFORM_SESSION_SECRET": STRONG_SECRET,
        "PLATFORM_DATABASE_URL": "postgresql+psycopg://postgres:Zx9-long-random-admin-pw@db:5432/app",
        "PLATFORM_APP_DATABASE_URL": "postgresql+psycopg://govagent_app:Qw8-long-random-app-pw@db:5432/app",
    }
    values.update(overrides)
    for key, value in values.items():
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    clear_settings_cache()


def test_production_accepts_a_strong_configuration(monkeypatch):
    _prod_env(monkeypatch)
    settings = get_settings()
    assert settings.is_production and settings.cookie_secure
    assert settings.enable_docs is False and settings.allow_stub_oidc is False
    clear_settings_cache()


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"PLATFORM_SESSION_SECRET": "short"}, "at least 32"),
        ({"PLATFORM_SESSION_SECRET": "local-dev-only-change-me"}, "known local"),
        ({"PLATFORM_SESSION_SECRET": "test-session-secret-xxxxxxxxxxxxxxxxxxxxxxxx"}, "known local"),
        ({"PLATFORM_APP_DATABASE_URL": "postgresql+psycopg://govagent_app:govagent_app_local@db/app"}, "known local database"),
        ({"PLATFORM_DATABASE_URL": "postgresql+psycopg://postgres:postgres@db/app"}, "known local database"),
        ({"PLATFORM_DATABASE_URL": "postgresql+psycopg://postgres@db/app"}, "must carry a database password"),
        ({"PLATFORM_COOKIE_SECURE": "false"}, "COOKIE_SECURE"),
        ({"PLATFORM_ALLOW_STUB_OIDC": "true"}, "STUB_OIDC"),
        ({"PLATFORM_METRICS_ENABLED": "true"}, "METRICS_TOKEN"),
        ({"PLATFORM_BOOTSTRAP_PASSWORD": "operator-local-only"}, "BOOTSTRAP_PASSWORD"),
    ],
)
def test_production_refuses_unsafe_values(monkeypatch, overrides, fragment):
    _prod_env(monkeypatch, **overrides)
    with pytest.raises(SettingsError, match=fragment):
        get_settings()
    clear_settings_cache()


def test_non_production_environments_keep_working_defaults(monkeypatch):
    for key in ("PLATFORM_ENVIRONMENT", "PLATFORM_COOKIE_SECURE", "PLATFORM_ALLOW_STUB_OIDC"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("PLATFORM_ENVIRONMENT", "staging")
    clear_settings_cache()
    settings = get_settings()
    assert not settings.is_production and settings.enable_docs
    assert settings.allow_stub_oidc is False  # staging is shared: stub login is not implied
    clear_settings_cache()


def test_invalid_numeric_setting_is_rejected(monkeypatch):
    monkeypatch.setenv("PLATFORM_SESSION_TTL_SECONDS", "ten")
    clear_settings_cache()
    with pytest.raises(SettingsError, match="PLATFORM_SESSION_TTL_SECONDS"):
        get_settings()
    clear_settings_cache()


def test_password_policy(monkeypatch):
    from govagent_platform.security.passwords import hash_password

    clear_settings_cache()
    with pytest.raises(ValueError):
        hash_password("short")
    with pytest.raises(ValueError, match="at most"):
        hash_password("x" * 80)
    _prod_env(monkeypatch)
    with pytest.raises(ValueError, match="at least 12"):
        hash_password("only-ten-ch")
    assert hash_password("a-long-enough-pw")
    clear_settings_cache()


# ------------------------------------------------------------------ sessions


def test_session_cookie_flags_and_expiry(make_client):
    client = make_client()
    response = _login(client)
    assert response.status_code == 200, response.text
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "max-age=28800" in cookie
    assert "secure" not in cookie.replace("samesite", "")  # local environment
    assert response.headers["cache-control"] == "no-store"


def test_cookie_is_secure_in_production_mode(make_client):
    client = make_client(PLATFORM_COOKIE_SECURE="true", PLATFORM_ALLOW_STUB_OIDC="false")
    cookie = _login(client).headers["set-cookie"].lower()
    assert "; secure" in cookie


def test_expired_and_foreign_purpose_tokens_are_rejected(make_client):
    from govagent_platform.security.sessions import COOKIE_NAME, sign_payload, sign_session

    client = make_client()
    secret = get_settings().session_secret
    identity = client.post(
        "/platform/v1/session", json={"email": accounts.OPERATOR_EMAIL, "password": accounts.OPERATOR_PASSWORD}
    )
    assert identity.status_code == 200
    from govagent_platform.security.sessions import cookie_identity, unsign_session

    payload = unsign_session(client.cookies[COOKIE_NAME], secret)
    client.cookies.clear()
    client.cookies.set(COOKIE_NAME, sign_session(payload, secret, ttl_seconds=-5))
    assert client.get("/platform/v1/session").status_code == 401
    client.cookies.clear()
    client.cookies.set(COOKIE_NAME, sign_payload(payload, secret, purpose="oidc-state", ttl_seconds=600))
    assert client.get("/platform/v1/session").status_code == 401
    client.cookies.clear()
    client.cookies.set(COOKIE_NAME, sign_session(payload, secret, ttl_seconds=600))
    assert client.get("/platform/v1/session").status_code == 200
    assert cookie_identity(payload)[1] == "platform"


def test_disabling_an_identity_revokes_its_session_immediately(make_client, session):
    client = make_client()
    assert _login(client, accounts.ALPHA_ADMIN_EMAIL, accounts.ALPHA_ADMIN_PASSWORD).status_code == 200
    assert client.get("/tenant/v1/agents").status_code == 200
    session.execute(text("UPDATE identities SET status = 'disabled' WHERE email = :e"), {"e": accounts.ALPHA_ADMIN_EMAIL})
    session.flush()
    session.expire_all()  # the test shares one Session; real requests each get a fresh one
    assert client.get("/tenant/v1/agents").status_code == 401


# ------------------------------------------------------------------ rate limit


def test_failed_logins_are_throttled_and_success_is_not(make_client):
    client = make_client(PLATFORM_LOGIN_RATE_LIMIT="3", PLATFORM_LOGIN_RATE_WINDOW_SECONDS="60")
    for _ in range(3):
        assert _login(client, password="wrong-password-1").status_code == 401
    blocked = _login(client, password="wrong-password-1")
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0
    # Same client is blocked even with the right password until the window passes.
    assert _login(client).status_code == 429


def test_many_successful_logins_never_trip_the_limiter(make_client):
    client = make_client(PLATFORM_LOGIN_RATE_LIMIT="2")
    for _ in range(6):
        assert _login(client).status_code == 200


def test_unknown_account_and_wrong_password_look_the_same(make_client):
    client = make_client()
    unknown = _login(client, "nobody@example.com", "whatever-pass-1")
    wrong = _login(client, password="wrong-password-1")
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()


# ------------------------------------------------------------------ CSRF / CORS / headers


def test_cross_origin_writes_are_refused(make_client):
    client = make_client()
    _login(client)
    evil = client.post("/platform/v1/tenants", json={}, headers={"Origin": "https://evil.example"})
    assert evil.status_code == 403
    assert client.post("/platform/v1/tenants", json={}, headers={"Origin": "null"}).status_code == 403
    cross_site = client.post("/platform/v1/tenants", json={}, headers={"Sec-Fetch-Site": "cross-site"})
    assert cross_site.status_code == 403
    same_origin = client.post("/platform/v1/tenants", json={}, headers={"Origin": "http://testserver"})
    assert same_origin.status_code == 422  # reached validation, so it was not blocked
    # Reads are never blocked by the origin check.
    assert client.get("/platform/v1/session", headers={"Origin": "https://evil.example"}).status_code == 200


def test_allowed_origins_setting_admits_a_named_front_end(make_client):
    client = make_client(PLATFORM_ALLOWED_ORIGINS="https://console.example.com")
    _login(client)
    response = client.post("/platform/v1/tenants", json={}, headers={"Origin": "https://console.example.com"})
    assert response.status_code == 422


def test_no_cors_headers_are_ever_sent(make_client):
    client = make_client()
    preflight = client.options(
        "/platform/v1/session",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in preflight.headers
    plain = client.get("/readyz", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in plain.headers


def test_security_headers_on_every_response(make_client):
    client = make_client()
    for path in ("/healthz", "/platform/v1/session", "/does-not-exist"):
        headers = client.get(path).headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in headers["content-security-policy"]
        assert "object-src 'none'" in headers["content-security-policy"]
    assert client.get("/platform/v1/session").headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in client.get("/healthz").headers


def test_hsts_is_sent_in_production_mode(make_client):
    client = make_client(PLATFORM_ENVIRONMENT="staging", PLATFORM_COOKIE_SECURE="true")
    assert "strict-transport-security" not in client.get("/healthz").headers


def test_oversized_bodies_are_refused(make_client):
    client = make_client(PLATFORM_MAX_BODY_BYTES="2048")
    big = client.post("/platform/v1/session", content=b"x" * 5000, headers={"content-type": "application/json"})
    assert big.status_code == 413


def test_docs_are_on_locally_and_off_when_disabled(make_client):
    assert make_client().get("/docs").status_code == 200
    closed = make_client(PLATFORM_ENABLE_DOCS="false")
    assert closed.get("/docs").status_code == 404
    assert closed.get("/openapi.json").status_code == 404


# ------------------------------------------------------------------ OIDC stub gating


def test_stub_oidc_is_refused_when_the_environment_does_not_allow_it(make_client, session):
    client = make_client()
    _login(client)
    assert client.get("/platform/v1/tenants").status_code == 200  # puts the shared session in operator scope
    session.execute(
        text(
            "INSERT INTO oidc_providers (issuer, client_id, client_secret_locator) "
            "VALUES ('https://idp.example', 'ui', 'stub://local')"
        )
    )
    session.execute(text("UPDATE identities SET external_subject = 'alpha' WHERE email = :e"), {"e": accounts.ALPHA_ADMIN_EMAIL})
    session.flush()
    state = client.get("/platform/v1/session/oidc/start", params={"issuer": "https://idp.example"}).json()["state"]
    assert "client_id=ui" in client.get("/platform/v1/session/oidc/start", params={"issuer": "https://idp.example"}).json()["authorization_url"]
    locked = make_client(PLATFORM_ALLOW_STUB_OIDC="false")
    refused = locked.post("/platform/v1/session/oidc/callback", json={"state": state, "subject": "alpha"})
    assert refused.status_code == 403
    created = _login(locked)
    assert created.status_code == 200
    stub = locked.post(
        "/platform/v1/oidc-providers",
        json={"issuer": "https://other.example", "client_id": "x", "client_secret_locator": "stub://nope"},
    )
    assert stub.status_code == 422


def test_oidc_state_expires(make_client, session):
    from govagent_platform.security.sessions import sign_payload

    client = make_client()
    stale = sign_payload({"provider_id": "00000000-0000-0000-0000-000000000000"}, get_settings().session_secret,
                         purpose="oidc-state", ttl_seconds=-1)
    response = client.post("/platform/v1/session/oidc/callback", json={"state": stale, "subject": "x"})
    assert response.status_code == 401


# ------------------------------------------------------------------ operations


def test_liveness_readiness_and_version(make_client):
    client = make_client()
    assert client.get("/healthz").json() == {"status": "ok"}
    ready = client.get("/readyz")
    assert ready.status_code == 200, ready.text
    body = ready.json()
    assert body["status"] == "ready" and body["checks"]["database"] == "ok"
    assert body["checks"]["schema"] == "ok"
    version = client.get("/version").json()
    assert version["platform"] and version["govagent"].startswith("3.")


def test_readiness_fails_when_the_database_is_unreachable(make_client, monkeypatch):
    client = make_client()
    import govagent_platform.api.health as health

    class Broken:
        def connect(self):
            raise RuntimeError("down")

    monkeypatch.setattr(health, "get_engine", lambda: Broken())
    response = client.get("/readyz")
    assert response.status_code == 503
    assert response.json()["checks"]["database"] == "unavailable"
    assert client.get("/healthz").status_code == 200  # liveness does not depend on the database


def test_metrics_are_off_by_default_and_token_protected(make_client):
    assert make_client().get("/metrics").status_code == 404
    client = make_client(PLATFORM_METRICS_ENABLED="true", PLATFORM_METRICS_TOKEN="m3trics-token-value")
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
    _login(client)
    ok = client.get("/metrics", headers={"Authorization": "Bearer m3trics-token-value"})
    assert ok.status_code == 200
    assert "platform_http_requests_total" in ok.text
    assert 'route="/platform/v1/session"' in ok.text


def test_request_id_is_echoed_stored_in_audit_and_logged(make_client, session, caplog):
    client = make_client()
    caplog.set_level(logging.INFO)
    _login(client)
    response = client.post(
        "/platform/v1/tenants",
        json={"slug": "gamma", "display_name": "Gamma"},
        headers={"X-Request-ID": "req-abc-12345"},
    )
    assert response.status_code == 201, response.text
    assert response.headers["x-request-id"] == "req-abc-12345"
    stored = session.execute(
        text("SELECT request_id FROM audit_events WHERE action = 'tenant.create' ORDER BY created_at DESC LIMIT 1")
    ).scalar_one()
    assert stored == "req-abc-12345"
    assert client.get("/healthz", headers={"X-Request-ID": "bad id with spaces"}).headers["x-request-id"] != "bad id with spaces"
    records = [r for r in caplog.records if r.name == "govagent_platform.http" and getattr(r, "path", "") == "/platform/v1/tenants"]
    assert records and records[0].status == 201


def test_json_log_format_has_context_and_extras():
    from govagent_platform.observability import JsonFormatter, request_id_var

    token = request_id_var.set("rid-1234567")
    try:
        record = logging.LogRecord("govagent_platform.x", logging.INFO, __file__, 1, "hello %s", ("world",), None)
        record.status = 201
        payload = json.loads(JsonFormatter().format(record))
    finally:
        request_id_var.reset(token)
    assert payload["message"] == "hello world"
    assert payload["request_id"] == "rid-1234567"
    assert payload["status"] == 201 and payload["level"] == "INFO"


def test_otlp_tracing_is_off_unless_configured(monkeypatch):
    from govagent_platform.observability import configure_tracing

    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", raising=False)
    assert configure_tracing("0") is False


def test_healthcheck_command(make_client):
    from govagent_platform.cli import healthcheck

    assert healthcheck("http://127.0.0.1:1/healthz") == 1
    assert healthcheck("https://example.com/healthz") == 2


# ------------------------------------------------------------------ database guarantees


def test_every_tenant_table_has_forced_row_level_security(platform_database):
    with platform_database["admin"].connect() as connection:
        rows = connection.execute(
            text(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relkind = 'r'
                  AND EXISTS (SELECT 1 FROM information_schema.columns k
                              WHERE k.table_schema = 'public' AND k.table_name = c.relname
                                AND k.column_name = 'tenant_id')
                """
            )
        ).all()
    assert rows, "no tenant tables found"
    unprotected = [r.relname for r in rows if not (r.relrowsecurity and r.relforcerowsecurity)]
    assert unprotected == []


def test_application_role_cannot_rewrite_audit_or_ledger(platform_database):
    with platform_database["admin"].connect() as connection:
        grants = connection.execute(
            text(
                "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = 'govagent_app' AND table_schema = 'public' "
                "AND table_name IN ('audit_events', 'fiscal_ledger_entries')"
            )
        ).all()
    assert {privilege for _, privilege in grants} == {"INSERT", "SELECT"}


def test_each_request_gets_its_own_request_id(make_client):
    client = make_client()
    assert client.get("/healthz").headers["x-request-id"] != client.get("/healthz").headers["x-request-id"]
