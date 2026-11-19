"""Process settings read from the environment.

``PLATFORM_APP_DATABASE_URL`` (restricted role) and ``PLATFORM_SESSION_SECRET`` are required by the API.
``PLATFORM_DATABASE_URL`` (owner role) is read by migrations only.

Production mode (``PLATFORM_ENVIRONMENT=production``) refuses to start with a
default, short or example secret, with a database URL that carries a known
local password, or with the stub OIDC provider enabled. Every other
environment name (``local``, ``test``, ``staging`` ...) only needs the three
required variables.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field


class SettingsError(RuntimeError):
    """Raised when required platform configuration is absent or unsafe."""


PRODUCTION = "production"
LOCAL_ENVIRONMENTS = frozenset({"local", "test", "development", "dev"})
PRODUCTION_ALIASES = frozenset({"prod", "prd", "live", "release"})

# Values that ship in docker-compose.yml, the README or the tests. They are fine
# on a laptop and must never reach a shared deployment.
KNOWN_LOCAL_SECRETS = frozenset(
    {
        "local-dev-only-change-me",
        "test-session-secret",
        "replace-with-a-long-random-string",
        "change-me",
        "changeme",
        "operator-local-only",
        "govagent_app_local",
        "govagent_owner_local",
        "postgres",
    }
)

_TRUE = {"1", "true", "yes", "on"}
DEFAULT_DATA_DIR = os.path.join(tempfile.gettempdir(), "govagent-platform")


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in _TRUE


def _int(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise SettingsError(f"{name} must be an integer") from exc
    if value < minimum:
        raise SettingsError(f"{name} must be at least {minimum}")
    return value


def _blocked_networks(name: str) -> tuple:
    from govagent_platform.security.client_ip import parse_blocked_cidrs

    raw = os.environ.get(name, "").strip()
    if not raw:
        return ()
    try:
        return parse_blocked_cidrs(raw)
    except ValueError as exc:
        raise SettingsError(f"{name} contains an invalid CIDR: {exc}") from exc


@dataclass(frozen=True)
class Settings:
    database_url: str  # owner role; migrations only, may be empty for the API
    app_database_url: str
    session_secret: str
    environment: str
    session_ttl_seconds: int = 8 * 3600
    cookie_secure: bool = False
    enable_docs: bool = True
    allow_stub_oidc: bool = True
    allowed_origins: tuple[str, ...] = field(default_factory=tuple)
    trust_proxy_headers: bool = False
    trusted_proxy_hops: int = 1
    origin_secret: str = field(default="", repr=False)
    blocked_networks: tuple = field(default_factory=tuple)
    login_rate_limit: int = 10
    login_rate_window_seconds: int = 300
    login_account_rate_limit: int = 0  # 0 = off; failures per account across all addresses
    max_body_bytes: int = 1_048_576
    db_pool_size: int = 10
    db_max_overflow: int = 10
    db_pool_timeout_seconds: int = 30
    db_pool_recycle_seconds: int = 1800
    db_statement_timeout_ms: int = 30_000
    log_level: str = "INFO"
    log_format: str = "json"
    metrics_enabled: bool = False
    metrics_token: str = ""
    data_dir: str = DEFAULT_DATA_DIR
    # Licensing. "cloud" is the registry that issues licenses; "self_hosted" verifies one offline.
    deployment: str = "cloud"
    license_key: str = ""
    license_server_url: str = ""
    license_public_keys: str = ""
    license_signing_key: str = ""
    license_grace_days: int = 14
    license_checkin_hours: int = 24
    # Stripe, test mode only. Secrets are read from the environment and never logged.
    stripe_secret_key: str = field(default="", repr=False)
    stripe_webhook_secret: str = field(default="", repr=False)
    stripe_prices: tuple[tuple[str, str], ...] = field(default_factory=tuple)  # (price_id, "tier:interval")
    public_base_url: str = ""

    @property
    def is_production(self) -> bool:
        return self.environment == PRODUCTION


_cached: Settings | None = None


def clear_settings_cache() -> None:
    global _cached
    _cached = None


def _password_of(url: str) -> str:
    try:
        from sqlalchemy.engine import make_url

        return make_url(url).password or ""
    except Exception:  # noqa: BLE001 - an unparsable URL is reported by the engine later
        return ""


def _stripe_prices() -> tuple[tuple[str, str], ...]:
    """STRIPE_PRICE_<TIER>_<MONTH|YEAR> -> (price_id, "tier:interval")."""

    found: list[tuple[str, str]] = []
    for tier in ("STARTER", "BUSINESS", "ENTERPRISE"):
        for interval in ("MONTH", "YEAR"):
            price = os.environ.get(f"STRIPE_PRICE_{tier}_{interval}", "").strip()
            if price:
                found.append((price, f"{tier.lower()}:{interval.lower()}"))
    return tuple(found)


def validate_production(settings: Settings, *, bootstrap_password: str = "") -> None:
    """Raise SettingsError listing every unsafe production value."""

    problems: list[str] = []
    secret = settings.session_secret
    if len(secret) < 32:
        problems.append("PLATFORM_SESSION_SECRET must be at least 32 characters")
    if secret in KNOWN_LOCAL_SECRETS or secret.lower().startswith(("local-", "test-", "change")):
        problems.append("PLATFORM_SESSION_SECRET is a known local or example value")
    for name, url in (
        ("PLATFORM_DATABASE_URL", settings.database_url),
        ("PLATFORM_APP_DATABASE_URL", settings.app_database_url),
    ):
        if not url:
            continue
        password = _password_of(url)
        if not password:
            problems.append(f"{name} must carry a database password")
        elif password in KNOWN_LOCAL_SECRETS:
            problems.append(f"{name} uses a known local database password")
    if bootstrap_password and bootstrap_password in KNOWN_LOCAL_SECRETS:
        problems.append("PLATFORM_BOOTSTRAP_PASSWORD is a known local value")
    if not settings.cookie_secure:
        problems.append("PLATFORM_COOKIE_SECURE must not be disabled in production")
    if settings.allow_stub_oidc:
        problems.append("PLATFORM_ALLOW_STUB_OIDC must be false in production")
    if settings.stripe_secret_key and not settings.stripe_secret_key.startswith(("sk_test_", "rk_test_")):
        problems.append("STRIPE_SECRET_KEY must be a Stripe test-mode key (sk_test_ or rk_test_)")
    if settings.stripe_secret_key and not settings.public_base_url.startswith("https://"):
        problems.append("PLATFORM_PUBLIC_BASE_URL must be an https URL when Stripe is configured")
    if settings.license_server_url and not settings.license_server_url.startswith("https://"):
        problems.append("PLATFORM_LICENSE_SERVER_URL must be an https URL")
    if settings.metrics_enabled and not settings.metrics_token:
        problems.append("PLATFORM_METRICS_TOKEN is required when metrics are enabled")
    if settings.origin_secret:
        secret = settings.origin_secret
        if len(secret) < 32:
            problems.append("PLATFORM_ORIGIN_SECRET must be at least 32 characters")
        if secret in KNOWN_LOCAL_SECRETS or secret.lower().startswith(("local-", "test-", "change")):
            problems.append("PLATFORM_ORIGIN_SECRET is a known local or example value")
    if problems:
        raise SettingsError("Unsafe production configuration: " + "; ".join(problems))


def get_settings(*, require_secret: bool = True) -> Settings:
    """Load settings from the environment.

    ``require_secret`` is true for the API. The operator bootstrap CLI only
    needs the database URLs.
    """

    global _cached
    if _cached is not None and (not require_secret or _cached.session_secret):
        return _cached

    database_url = os.environ.get("PLATFORM_DATABASE_URL", "").strip()
    app_database_url = os.environ.get("PLATFORM_APP_DATABASE_URL", "").strip()
    session_secret = os.environ.get("PLATFORM_SESSION_SECRET", "").strip()
    environment = (os.environ.get("PLATFORM_ENVIRONMENT", "local").strip() or "local").lower()
    if environment in PRODUCTION_ALIASES:
        # "prod" or "live" would silently skip every production check and leave docs and
        # non-secure cookies on, so refuse the spelling instead of guessing.
        raise SettingsError(f"PLATFORM_ENVIRONMENT={environment!r} is not recognised; use 'production'")

    # PLATFORM_DATABASE_URL is the owner/superuser URL that only migrations use. The API runs
    # with the restricted application role alone, so it is optional here.
    missing = []
    if not app_database_url:
        missing.append("PLATFORM_APP_DATABASE_URL")
    if require_secret and not session_secret:
        missing.append("PLATFORM_SESSION_SECRET")
    if missing:
        raise SettingsError("Missing required platform settings: " + ", ".join(missing))

    production = environment == PRODUCTION
    origins = tuple(
        origin.strip().rstrip("/")
        for origin in os.environ.get("PLATFORM_ALLOWED_ORIGINS", "").split(",")
        if origin.strip()
    )
    log_format = os.environ.get("PLATFORM_LOG_FORMAT", "json").strip().lower() or "json"
    if log_format not in {"json", "text"}:
        raise SettingsError("PLATFORM_LOG_FORMAT must be json or text")

    deployment = (os.environ.get("PLATFORM_DEPLOYMENT", "cloud").strip() or "cloud").lower()
    if deployment not in {"cloud", "self_hosted"}:
        raise SettingsError("PLATFORM_DEPLOYMENT must be cloud or self_hosted")
    stripe_secret_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    if stripe_secret_key and not stripe_secret_key.startswith(("sk_test_", "rk_test_")):
        # Test mode only, in every environment. The message never echoes the key.
        raise SettingsError("STRIPE_SECRET_KEY must be a Stripe test-mode key (sk_test_ or rk_test_)")
    settings = Settings(
        database_url=database_url,
        app_database_url=app_database_url,
        session_secret=session_secret,
        environment=environment,
        session_ttl_seconds=_int("PLATFORM_SESSION_TTL_SECONDS", 8 * 3600, minimum=60),
        cookie_secure=_flag("PLATFORM_COOKIE_SECURE", production),
        enable_docs=_flag("PLATFORM_ENABLE_DOCS", not production),
        allow_stub_oidc=_flag("PLATFORM_ALLOW_STUB_OIDC", environment in LOCAL_ENVIRONMENTS),
        allowed_origins=origins,
        trust_proxy_headers=_flag("PLATFORM_TRUST_PROXY_HEADERS", False),
        trusted_proxy_hops=_int("PLATFORM_TRUSTED_PROXY_HOPS", 1, minimum=0),
        origin_secret=os.environ.get("PLATFORM_ORIGIN_SECRET", "").strip(),
        blocked_networks=_blocked_networks("PLATFORM_BLOCKED_CIDRS"),
        login_rate_limit=_int("PLATFORM_LOGIN_RATE_LIMIT", 10, minimum=1),
        login_rate_window_seconds=_int("PLATFORM_LOGIN_RATE_WINDOW_SECONDS", 300, minimum=1),
        login_account_rate_limit=_int("PLATFORM_LOGIN_ACCOUNT_RATE_LIMIT", 0, minimum=0),
        max_body_bytes=_int("PLATFORM_MAX_BODY_BYTES", 1_048_576, minimum=1024),
        db_pool_size=_int("PLATFORM_DB_POOL_SIZE", 10, minimum=1),
        db_max_overflow=_int("PLATFORM_DB_MAX_OVERFLOW", 10),
        db_pool_timeout_seconds=_int("PLATFORM_DB_POOL_TIMEOUT_SECONDS", 30, minimum=1),
        db_pool_recycle_seconds=_int("PLATFORM_DB_POOL_RECYCLE_SECONDS", 1800, minimum=30),
        db_statement_timeout_ms=_int("PLATFORM_DB_STATEMENT_TIMEOUT_MS", 30_000),
        log_level=os.environ.get("PLATFORM_LOG_LEVEL", "INFO").strip().upper() or "INFO",
        log_format=log_format,
        metrics_enabled=_flag("PLATFORM_METRICS_ENABLED", False),
        metrics_token=os.environ.get("PLATFORM_METRICS_TOKEN", "").strip(),
        data_dir=os.environ.get("PLATFORM_DATA_DIR", "").strip() or DEFAULT_DATA_DIR,
        deployment=deployment,
        license_key=os.environ.get("PLATFORM_LICENSE_KEY", "").strip(),
        license_server_url=os.environ.get("PLATFORM_LICENSE_SERVER_URL", "").strip().rstrip("/"),
        license_public_keys=os.environ.get("PLATFORM_LICENSE_PUBLIC_KEYS", ""),
        license_signing_key=os.environ.get("PLATFORM_LICENSE_SIGNING_KEY", "").replace("\\n", "\n"),
        license_grace_days=_int("PLATFORM_LICENSE_GRACE_DAYS", 14),
        license_checkin_hours=_int("PLATFORM_LICENSE_CHECKIN_HOURS", 24, minimum=1),
        stripe_secret_key=stripe_secret_key,
        stripe_webhook_secret=os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip(),
        stripe_prices=_stripe_prices(),
        public_base_url=os.environ.get("PLATFORM_PUBLIC_BASE_URL", "").strip().rstrip("/"),
    )
    if production and require_secret:
        validate_production(
            settings,
            bootstrap_password=os.environ.get("PLATFORM_BOOTSTRAP_PASSWORD", "").strip(),
        )
    if require_secret:
        _cached = settings
    return settings
