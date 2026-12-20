"""Microsoft Entra ID authentication, enabled only when APP_ENV=production."""

import os
from collections.abc import Mapping

from fastmcp.server.auth.providers.azure import AzureProvider

PRODUCTION = "production"
REQUIRED_VARS = (
    "AZURE_TENANT_ID",
    "AZURE_CLIENT_ID",
    "AZURE_CLIENT_SECRET",
    "AZURE_REQUIRED_SCOPES",
    "SERVER_BASE_URL",
)


class AuthConfigError(RuntimeError):
    """Production auth is misconfigured; the server must not start unauthenticated."""


def is_production(env: Mapping[str, str] | None = None) -> bool:
    """True when APP_ENV is "production" (case-insensitive)."""
    env = os.environ if env is None else env
    return env.get("APP_ENV", "").strip().lower() == PRODUCTION


def build_auth_provider(env: Mapping[str, str] | None = None) -> AzureProvider | None:
    """Return an Entra ID provider in production, None otherwise.

    Fails closed: in production any missing setting or a non-HTTPS base URL raises
    AuthConfigError instead of serving unauthenticated.
    """
    env = os.environ if env is None else env
    if not is_production(env):
        return None

    missing = [name for name in REQUIRED_VARS if not env.get(name, "").strip()]
    if missing:
        raise AuthConfigError(f"APP_ENV=production requires: {', '.join(missing)}")

    base_url = env["SERVER_BASE_URL"].strip().rstrip("/")
    if not base_url.startswith("https://"):
        raise AuthConfigError("SERVER_BASE_URL must use https:// in production")

    scopes = [s.strip() for s in env["AZURE_REQUIRED_SCOPES"].split(",") if s.strip()]
    if not scopes:
        raise AuthConfigError("AZURE_REQUIRED_SCOPES must list at least one scope")

    return AzureProvider(
        client_id=env["AZURE_CLIENT_ID"].strip(),
        client_secret=env["AZURE_CLIENT_SECRET"].strip(),
        tenant_id=env["AZURE_TENANT_ID"].strip(),
        base_url=base_url,
        required_scopes=scopes,
        jwt_signing_key=env.get("JWT_SIGNING_KEY") or None,
    )
