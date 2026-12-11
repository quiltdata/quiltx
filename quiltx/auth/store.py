"""QuiltX's API-key store.

The store itself is quilt-auth's (through ``quiltx._core``): one key per
catalog identity, in the OS keyring under the service ``quiltx``, with
``credentials_index.json`` listing those, or in the owner-only fallback file
``credentials.json``. Both live where QuiltX has always kept them,
``platformdirs.user_data_path("quiltx")``, or in ``QUILT_AUTH_DIR`` when that
is set to an absolute path. A relative override is rejected. An entry is
``{"api_key", "name", "expires_at"}``, the expiry being the registry's ISO-8601
``expiresAt``.

This module supplies the keyring backend (the ``keyring`` package) and
nothing else. A key is written only by an explicit save.
"""

from __future__ import annotations

import datetime as _dt
import functools
import sys
from pathlib import Path
from typing import TypedDict, cast

from quiltx.auth import _native
from quiltx.auth.errors import CredentialStoreError, InvalidInput


class CredentialEntry(TypedDict):
    api_key: str
    name: str | None
    expires_at: str | None


class _Keyring:
    """The ``keyring`` package, in the shape quilt-auth calls."""

    def get(self, service: str, account: str) -> str | None:
        import keyring

        return keyring.get_password(service, account)

    def set(self, service: str, account: str, secret: str) -> None:
        import keyring

        keyring.set_password(service, account, secret)

    def delete(self, service: str, account: str) -> None:
        import keyring
        from keyring.errors import PasswordDeleteError

        try:
            keyring.delete_password(service, account)
        except PasswordDeleteError:
            if keyring.get_password(service, account) is not None:
                raise


@functools.lru_cache(maxsize=None)
def keyring_backend() -> _Keyring | None:
    """The keyring backend, or None on a machine without a usable one.

    Cached because ``keyring.get_keyring()`` may start D-Bus or the OS
    keychain on first call.
    """
    try:
        import keyring

        backend = keyring.get_keyring()
    except Exception:
        return None
    # fail.Keyring and null.Keyring are both named just "Keyring"; tell them
    # apart by module so a headless machine uses the file.
    if type(backend).__module__ in {"keyring.backends.fail", "keyring.backends.null"}:
        return None
    return _Keyring()


def store_dir() -> Path:
    """The store's directory: ``QUILT_AUTH_DIR``, else QuiltX's data directory."""
    return _native.store_dir()


_FILE_FALLBACK_WARNED = False


def _warn_file_fallback() -> None:
    global _FILE_FALLBACK_WARNED
    if not _FILE_FALLBACK_WARNED:
        print(
            "WARNING: No system keyring backend found. API keys will be stored "
            f"in plain JSON at {store_dir() / 'credentials.json'} (mode 0600). "
            "Install a keyring backend (e.g. 'secretservice' on Linux) to "
            "suppress this warning.",
            file=sys.stderr,
        )
        _FILE_FALLBACK_WARNED = True


def get(dns: str) -> CredentialEntry | None:
    """The key stored for the catalog *dns*, or None."""
    return cast(CredentialEntry | None, _native.store_get(dns, keyring_backend()))


def store(
    dns: str,
    api_key: str,
    *,
    name: str | None = None,
    expires_at: str | None = None,
) -> None:
    """Save *api_key* for *dns*, replacing any key it had. Validate it first."""
    if not api_key.startswith("qk_") or any(c.isspace() for c in api_key):
        raise InvalidInput("An API key starts with 'qk_' and has no whitespace.")
    keyring = keyring_backend()
    if keyring is None:
        _warn_file_fallback()
    _native.store_save(dns, api_key, name, expires_at, keyring)


def delete(dns: str) -> None:
    """Remove the key stored for *dns*, if any."""
    _native.store_remove(dns, keyring_backend())


def catalog_list() -> list[tuple[str, CredentialEntry | None]]:
    """Every catalog with a stored key, as ``(dns, entry)``.

    An entry that cannot be read (say, a keyring entry on a machine with no
    keyring) is listed with ``None`` so the rest still show.
    """
    entries: list[tuple[str, CredentialEntry | None]] = []
    for dns in _native.store_catalogs():
        try:
            entries.append((dns, get(dns)))
        except CredentialStoreError:
            entries.append((dns, None))
    return entries


def has_credentials(dns: str) -> bool:
    """Return True if a key is stored for *dns*.

    A key listed but out of reach (a keyring entry on a machine that has lost
    its keyring) still counts: it is stored, and reading it is the error.
    """
    try:
        return get(dns) is not None
    except CredentialStoreError:
        return dns in _native.store_catalogs()


def expiry_epoch(expires_at: object) -> int | None:
    """Epoch seconds for an ISO-8601 ``expiresAt``, or None."""
    if not isinstance(expires_at, str) or not expires_at:
        return None
    cleaned = expires_at[:-1] + "+00:00" if expires_at.endswith("Z") else expires_at
    try:
        when = _dt.datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=_dt.timezone.utc)
    return int(when.timestamp())


# PEP 562 module __getattr__: expose the spec-named ``set`` / ``list`` as
# module attributes without rebinding the builtins inside this file.
_PUBLIC_ALIASES = {"set": store, "list": catalog_list}


def __getattr__(name: str):
    try:
        return _PUBLIC_ALIASES[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
