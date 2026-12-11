"""Which API key an operation on a catalog uses.

An explicit key, ``--api-key`` (CLI) or ``api_key=`` (API), is used alone,
and its failure is the operation's. Without one, auto mode tries in order:

  1. ``QUILT_API_KEY`` when ``QUILT_REGISTRY_URL`` binds it to this catalog's
     registry;
  2. the key stored for the catalog;
  3. CLI only: the interactive login, which mints and stores a key.

A source that is absent is passed over. One that fails before the
operation's first credential (the caller's ``acquire``) is skipped with a
warning that never shows the key. If none works, the first failure is
raised. Once a source has produced the first credential it is fixed: a later
failure, such as a refused refresh, ends the operation.

``source`` is one of "flag", "env", "keyring", "auth-flow".

``QUILT_API_KEY`` applies only when the catalog's discovered registry has the
origin of ``QUILT_REGISTRY_URL``. An unbound key is ignored with one warning
that never shows it. A catalog given on the command line is never a binding.

``skip_keyring=True`` skips the store: the retry envelope in
``@catalog_command`` sets it after an auth failure to force the login.
"""

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING, Callable, Literal, NamedTuple

from quiltx.auth import _native
from quiltx.auth import store as credentials
from quiltx.auth.errors import CatalogAuthError, InvalidRegistryEndpoint

if TYPE_CHECKING:
    from quiltx.stack import Catalog

CredentialSource = Literal["flag", "env", "keyring", "auth-flow"]

API_KEY_ENV = "QUILT_API_KEY"
REGISTRY_URL_ENV = "QUILT_REGISTRY_URL"


# Acquires the operation's first credential with a key; raises if it cannot.
Acquire = Callable[[str], object]


class ResolvedCredentials(NamedTuple):
    api_key: str
    source: CredentialSource


class CredentialError(Exception):
    """Raised when credentials cannot be resolved."""


_UNBOUND_WARNED = False


def _warn_unbound(why: str) -> None:
    _warn_once(f"WARNING: ignoring {API_KEY_ENV}: {why}")


def _warn_once(message: str) -> None:
    global _UNBOUND_WARNED
    if not _UNBOUND_WARNED:
        print(message, file=sys.stderr)
        _UNBOUND_WARNED = True


def env_api_key(catalog: "Catalog") -> str | None:
    """``QUILT_API_KEY`` when ``QUILT_REGISTRY_URL`` binds it to *catalog*."""
    key = os.environ.get(API_KEY_ENV)
    if not key:
        if os.environ.get("QUILTX_API_KEY"):
            _warn_once(
                "WARNING: ignoring QUILTX_API_KEY: set "
                f"{API_KEY_ENV} with {REGISTRY_URL_ENV} instead."
            )
        return None
    binding = os.environ.get(REGISTRY_URL_ENV, "").strip()
    if not binding:
        _warn_unbound(f"{REGISTRY_URL_ENV} is not set to the registry it is for.")
        return None
    try:
        bound = _native.registry_origin(binding, insecure=catalog.insecure)
    except InvalidRegistryEndpoint as exc:
        raise CredentialError(f"{REGISTRY_URL_ENV} is not usable: {exc}") from exc
    try:
        registry_url = catalog.registry_url
    except CatalogAuthError as exc:
        raise CredentialError(
            f"Cannot check {API_KEY_ENV} against {catalog.catalog_name}: {exc}"
        ) from exc
    actual = _native.registry_origin(registry_url, insecure=catalog.insecure)
    if bound != actual:
        _warn_unbound(
            f"{REGISTRY_URL_ENV} binds it to {bound}, and the registry of "
            f"{catalog.catalog_name} is {actual}."
        )
        return None
    return key


def _no_prompt_active(args: object | None) -> bool:
    """Return True if interactive prompting should be suppressed."""
    if os.environ.get("QUILTX_NO_PROMPT"):
        return True
    if args is not None and getattr(args, "no_prompt", False):
        return True
    return False


def _stdin_is_tty() -> bool:
    """False where stdin is None or closed, as in an embedded interpreter."""
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def _select(
    catalog: "Catalog", explicit: str | None, source: CredentialSource
) -> ResolvedCredentials | None:
    """*explicit* if given, else the stored key, else None."""
    # An explicit key never reads the store, so it must not start the keyring.
    keyring = None if explicit else credentials.keyring_backend()
    selected = _native.select_key(catalog.catalog_name, explicit, False, keyring)
    if selected is None:
        return None
    kind, entry = selected
    return ResolvedCredentials(
        entry["api_key"], source if kind == "explicit" else "keyring"
    )


def _login(catalog: "Catalog") -> ResolvedCredentials:
    """The CLI's interactive login, which mints and stores a key."""
    from quiltx.tools.catalog import login as login_tool

    dns = catalog.catalog_name

    try:
        minted = login_tool.mint_api_key(
            catalog.catalog_url,
            dns,
            no_prompt=False,
            insecure=catalog.insecure,
        )
    except login_tool.LoginError as exc:
        raise CredentialError(str(exc)) from exc

    login_tool.print_stored_message(minted, dns)
    return ResolvedCredentials(minted.secret, "auth-flow")


_SOURCE_NAMES = {
    "env": API_KEY_ENV,
    "keyring": "the stored API key",
    "auth-flow": "the interactive login",
}


def _resolve(
    catalog: "Catalog",
    explicit: str | None,
    *,
    skip_keyring: bool,
    acquire: Acquire | None,
    login: bool,
    no_key: str,
) -> ResolvedCredentials:
    """An explicit key alone, else the first auto source that works.

    A source fails if finding its key or ``acquire`` (the operation's first
    credential) raises; it is skipped with a warning and the next tried. If
    every source is absent or fails, the first failure is raised and every
    other one warned.
    """
    if explicit:
        found = _select(catalog, explicit, "flag")
        assert found is not None
        if acquire is not None:
            acquire(found.api_key)
        return found

    sources: list[tuple[CredentialSource, Callable[[], ResolvedCredentials | None]]]
    sources = []
    env_key = env_api_key(catalog)
    if env_key:
        sources.append(("env", lambda: _select(catalog, env_key, "env")))
    if not skip_keyring:
        sources.append(("keyring", lambda: _select(catalog, None, "keyring")))
    if login:
        sources.append(("auth-flow", lambda: _login(catalog)))

    first_error: Exception | None = None
    for i, (source, find) in enumerate(sources):
        try:
            found = find()
            if found is None:
                if source == "keyring" and login:
                    print(
                        f"No stored API key for {catalog.catalog_name}.",
                        file=sys.stderr,
                    )
                continue
            if acquire is not None:
                acquire(found.api_key)
            return found
        except (CatalogAuthError, CredentialError) as exc:
            first_error = first_error or exc
            # A failure not raised is shown, so a minted key's revoke advice
            # is never lost.
            if exc is not first_error or i + 1 < len(sources):
                print(
                    f"WARNING: skipping {_SOURCE_NAMES[source]} for "
                    f"{catalog.catalog_name}: {exc}",
                    file=sys.stderr,
                )
    if first_error is not None:
        raise first_error
    raise CredentialError(no_key)


def resolve_cli(
    catalog: "Catalog",
    args: object | None = None,
    *,
    skip_keyring: bool = False,
    acquire: Acquire | None = None,
) -> ResolvedCredentials:
    """Resolve the API key for a CLI invocation.

    ``args`` is the parsed argparse.Namespace (may be None). The interactive
    login is a source only on a terminal without ``--no-prompt``.
    """
    dns = catalog.catalog_name
    explicit = getattr(args, "api_key", None)
    return _resolve(
        catalog,
        explicit,
        skip_keyring=skip_keyring,
        acquire=acquire,
        login=not _no_prompt_active(args) and _stdin_is_tty(),
        no_key=(
            f"No API key available for {dns}. Provide --api-key, set "
            f"{API_KEY_ENV} with {REGISTRY_URL_ENV}, or run "
            f"`quiltx catalog api-key --catalog {dns}` interactively."
        ),
    )


def resolve_api(
    catalog: "Catalog",
    *,
    api_key: str | None = None,
    skip_keyring: bool = False,
    acquire: Acquire | None = None,
) -> ResolvedCredentials:
    """Resolve the API key for an API (non-CLI) invocation. Never prompts."""
    return _resolve(
        catalog,
        api_key,
        skip_keyring=skip_keyring,
        acquire=acquire,
        login=False,
        no_key=(
            f"No API key available for {catalog.catalog_name}. Pass api_key=... "
            f"to Catalog.from_dns, set {API_KEY_ENV} with {REGISTRY_URL_ENV}, or "
            "run a CLI command first to store one."
        ),
    )
