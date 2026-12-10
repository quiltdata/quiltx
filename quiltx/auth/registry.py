"""Catalog sign-in: discover the registry, then mint or check a qk_ API key.

The registry is the one ``<catalog>/config.json`` names in ``registryUrl``;
discovery is anonymous, and a failed discovery is an error, never a fallback
to the catalog's own host. ``quiltx._core`` (the ``quilt-auth`` crate) builds
every request and reads every answer; ``quiltx.auth.transport`` sends them
without following redirects. ``insecure`` allows plain http to a literal
loopback address only.

Signing in yields an access token that is used once, to mint the key, and
never kept. No quilt3 imports.
"""

from __future__ import annotations

from typing import Any

from quiltx.auth import _native
from quiltx.auth.errors import CatalogAuthError

__all__ = [
    "CatalogAuthError",
    "bootstrap_api_key",
    "bootstrap_api_key_from_code",
    "browser_login_url",
    "create_api_key",
    "open_browser",
    "resolve_registry_url",
    "sign_in",
    "validate_api_key",
]


def resolve_registry_url(catalog_url: str, *, insecure: bool = False) -> str:
    """The registry URL that *catalog_url*'s ``config.json`` names."""
    return _native.discover_registry(catalog_url, insecure=insecure)


def sign_in(
    registry_url: str, username: str, password: str, *, insecure: bool = False
) -> str:
    """An access token for *username*, from ``<registry>/api/login``."""
    return _native.sign_in(registry_url, username, password, insecure=insecure)


def create_api_key(
    registry_url: str,
    access_token: str,
    *,
    name: str,
    expires_in_days: int,
    insecure: bool = False,
) -> dict[str, Any]:
    """Mint a key with GraphQL ``apiKeyCreate``: ``{secret, name, expires_at}``."""
    return _native.mint_api_key(
        registry_url,
        access_token,
        str(name),
        int(expires_in_days),
        insecure=insecure,
    )


def validate_api_key(catalog_url: str, api_key: str, *, insecure: bool = False) -> None:
    """Raise unless *catalog_url*'s registry accepts *api_key*."""
    registry_url = resolve_registry_url(catalog_url, insecure=insecure)
    _native.validate(_native.KeyContext(registry_url, api_key, insecure=insecure))


def bootstrap_api_key(
    catalog_url: str,
    *,
    username: str,
    password: str,
    name: str,
    expires_in_days: int,
    insecure: bool = False,
) -> dict[str, Any]:
    """Sign in with a password, then mint a key."""
    registry_url = resolve_registry_url(catalog_url, insecure=insecure)
    access_token = sign_in(registry_url, username, password, insecure=insecure)
    return create_api_key(
        registry_url,
        access_token,
        name=name,
        expires_in_days=expires_in_days,
        insecure=insecure,
    )


def bootstrap_api_key_from_code(
    catalog_url: str,
    *,
    code: str,
    name: str,
    expires_in_days: int,
    insecure: bool = False,
) -> dict[str, Any]:
    """Mint a key from the code ``<registry>/login`` shows after a browser login."""
    registry_url = resolve_registry_url(catalog_url, insecure=insecure)
    access_token = _native.redeem_code(registry_url, code, insecure=insecure)
    return create_api_key(
        registry_url,
        access_token,
        name=name,
        expires_in_days=expires_in_days,
        insecure=insecure,
    )


def open_browser(url: str) -> bool:
    """Open *url* in the user's default browser. Returns True on success."""
    import webbrowser

    try:
        return webbrowser.open(url, new=1, autoraise=True)
    except Exception:
        return False


def browser_login_url(catalog_url: str, *, insecure: bool = False) -> str:
    """The registry's web login page, which shows a code after sign-in."""
    return resolve_registry_url(catalog_url, insecure=insecure).rstrip("/") + "/login"
