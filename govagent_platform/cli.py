"""One-shot operator bootstrap.

Password is read from the terminal. It is not accepted as an argument.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from govagent_platform.config import KNOWN_LOCAL_SECRETS, LOCAL_ENVIRONMENTS, SettingsError, get_settings
from govagent_platform.db import begin_platform
from govagent_platform.domain.models import Identity, PlatformRoleBinding, Role
from govagent_platform.security.passwords import hash_password


class BootstrapError(RuntimeError):
    pass


def _bootstrap(session: Session, email: str, password: str, *, commit: bool) -> Identity:
    begin_platform(session)
    existing = session.scalar(
        select(PlatformRoleBinding.identity_id)
        .join(Role, Role.id == PlatformRoleBinding.role_id)
        .where(Role.scope == "platform", Role.code == "operator")
        .limit(1)
    )
    if existing is not None:
        raise BootstrapError("An operator binding already exists")
    role = session.scalar(
        select(Role).where(Role.scope == "platform", Role.code == "operator", Role.tenant_id.is_(None))
    )
    if role is None:
        raise BootstrapError("Operator role is not seeded; run migrations first")
    normalized = email.strip().lower()
    if "@" not in normalized:
        raise BootstrapError("Email is invalid")
    identity = Identity(
        email=normalized,
        display_name=normalized,
        password_hash=hash_password(password),
        status="active",
    )
    session.add(identity)
    session.flush()
    session.add(PlatformRoleBinding(identity_id=identity.id, role_id=role.id))
    session.flush()
    if commit:
        session.commit()
    return identity


def bootstrap_operator(email: str, password: str, session: Session | None = None) -> Identity:
    if session is not None:
        return _bootstrap(session, email, password, commit=False)
    try:
        settings = get_settings(require_secret=False)
    except SettingsError as exc:
        raise BootstrapError(str(exc)) from exc
    if not settings.app_database_url:
        raise BootstrapError("PLATFORM_APP_DATABASE_URL is required")

    engine = create_engine(settings.app_database_url, future=True)
    owned = Session(engine, future=True)
    try:
        return _bootstrap(owned, email, password, commit=True)
    except Exception:
        owned.rollback()
        raise
    finally:
        owned.close()
        engine.dispose()


def bootstrap_from_env() -> int:
    """Create the first operator from the environment. Idempotent when one exists.

    The password is never accepted on argv. Both variables must be set together.
    """

    email = os.environ.get("PLATFORM_BOOTSTRAP_EMAIL", "").strip()
    password = os.environ.get("PLATFORM_BOOTSTRAP_PASSWORD", "").strip()
    if not email and not password:
        return 0
    if not email or not password:
        print(
            "Set both PLATFORM_BOOTSTRAP_EMAIL and PLATFORM_BOOTSTRAP_PASSWORD.",
            file=sys.stderr,
        )
        return 1
    # A known local password is accepted only when the environment is explicitly a local one.
    # An unset or misspelled PLATFORM_ENVIRONMENT (for example "prod") must not create an
    # operator whose password is published in the README and docker-compose.yml.
    declared = os.environ.get("PLATFORM_ENVIRONMENT", "").strip().lower()
    if password in KNOWN_LOCAL_SECRETS and declared not in LOCAL_ENVIRONMENTS:
        print(
            "PLATFORM_BOOTSTRAP_PASSWORD is a known local value; refusing unless PLATFORM_ENVIRONMENT is "
            "local, test, development or dev.",
            file=sys.stderr,
        )
        return 1
    try:
        bootstrap_operator(email, password)
    except BootstrapError as exc:
        if "already exists" in str(exc):
            print("Operator already exists.")
            return 0
        print(str(exc), file=sys.stderr)
        return 1
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Operator created: {email.strip().lower()}")
    return 0


def healthcheck(url: str) -> int:
    from urllib.error import URLError
    from urllib.request import urlopen

    if not url.startswith(("http://127.0.0.1", "http://localhost")):
        print("healthcheck only probes the local process", file=sys.stderr)
        return 2
    try:
        with urlopen(url, timeout=3) as response:  # noqa: S310 - scheme and host are restricted above
            return 0 if response.status == 200 else 1
    except (URLError, OSError):
        return 1


def license_keygen(private_out: str) -> int:
    """Create an Ed25519 license key pair. The private key goes to a 0600 file, never to the terminal."""

    from pathlib import Path

    from govagent_platform.licensing import jws

    target = Path(private_out)
    if target.exists():
        print(f"{target} already exists; refusing to overwrite a signing key.", file=sys.stderr)
        return 1
    private, public = jws.generate_keypair()
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(private)
    print(f"Private key written to {target} (mode 600). Keep it in the cloud registry only.")
    print("Public key (commit it to govagent_platform/licensing/public_keys.json or set PLATFORM_LICENSE_PUBLIC_KEYS):")
    print(public)
    return 0


def license_checkin() -> int:
    """One check-in with the registry now. Useful to test connectivity from a self-hosted install."""

    from govagent_platform.db import get_session_factory
    from govagent_platform.services.licensing import run_checkin

    settings = get_settings(require_secret=False)
    if settings.deployment != "self_hosted":
        print("Not a self-hosted install (PLATFORM_DEPLOYMENT).", file=sys.stderr)
        return 2
    with get_session_factory()() as session:
        begin_platform(session)
        outcome = run_checkin(session)
        session.commit()
    print(f"check-in: {outcome}")
    return 0 if outcome in {"ok", "skipped"} else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="govagent_platform.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    boot = sub.add_parser("bootstrap-operator")
    boot.add_argument("--email", required=True)
    sub.add_parser("bootstrap-from-env")
    check = sub.add_parser("healthcheck", help="Exit 0 when the local API answers /healthz (Docker HEALTHCHECK).")
    check.add_argument("--url", default="http://127.0.0.1:8070/healthz")
    keygen = sub.add_parser("license-keygen", help="Create the Ed25519 key pair that signs licenses.")
    keygen.add_argument("--private-out", required=True, help="File to create (mode 600) for the private key.")
    sub.add_parser("license-checkin", help="Self-hosted: run one license check-in now.")
    args = parser.parse_args(argv)
    if args.command == "license-keygen":
        return license_keygen(args.private_out)
    if args.command == "license-checkin":
        return license_checkin()
    if args.command == "bootstrap-from-env":
        return bootstrap_from_env()
    if args.command == "healthcheck":
        return healthcheck(args.url)
    if args.command != "bootstrap-operator":
        return 2
    if not sys.stdin.isatty():
        print("Password must be entered on a terminal, not via arguments.", file=sys.stderr)
        return 2
    password = getpass.getpass("Password: ")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        print("Passwords do not match.", file=sys.stderr)
        return 2
    try:
        bootstrap_operator(args.email, password)
    except (BootstrapError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Operator created: {args.email.strip().lower()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
