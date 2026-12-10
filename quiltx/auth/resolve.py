"""Which API key an operation on a catalog uses.

The ladder is quilt-auth's selection, run once per operation:

  1. an explicit key: ``--api-key`` (CLI) or ``api_key=`` (API), else
     ``QUILT_API_KEY`` when ``QUILT_REGISTRY_URL`` binds it to this catalog's
     registry;
  2. the key stored for the catalog;
  3. CLI only: the interactive login, which mints and stores a key;
  4. an error.

``source`` is one of "flag", "env", "keyring", "auth-flow". Once chosen, a key
is used alone: its failure never moves the operation to another.

``QUILT_API_KEY`` applies only when the catalog's discovered registry has the
origin of ``QUILT_REGISTRY_URL``. An unbound key is ignored with one warning
that never shows it. A catalog given on the command line is never a binding.

``skip_keyring=True`` skips the store: the retry envelope in
``@catalog_command`` sets it after an auth failure to force the login.
"""

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING, Literal, NamedTuple

from quiltx.auth import _native
from quiltx.auth import store as credentials
from quiltx.auth.errors import CatalogAuthError, InvalidRegistryEndpoint

if TYPE_CHECKING:
    from quiltx.stack import Catalog

CredentialSource = Literal["flag", "env", "keyring", "auth-flow"]

API_KEY_ENV = "QUILT_API_KEY"
REGISTRY_URL_ENV = "QUILT_REGISTRY_URL"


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


def _select(
    catalog: "Catalog", explicit: str | None, *, skip_keyring: bool
) -> ResolvedCredentials | None:
    """The explicit key, flag or env, else the stored one, else None."""
    source: CredentialSource = "flag"
    if not explicit:
        explicit = env_api_key(catalog)
        source = "env"
    # An explicit key never reads the store, so it must not start the keyring.
    keyring = None if skip_keyring or explicit else credentials.keyring_backend()
    selected = _native.select_key(catalog.catalog_name, explicit, skip_keyring, keyring)
    if selected is None:
        return None
    kind, entry = selected
    return ResolvedCredentials(
        entry["api_key"], source if kind == "explicit" else "keyring"
    )


def resolve_cli(
    catalog: "Catalog",
    args: object | None = None,
    *,
    skip_keyring: bool = False,
) -> ResolvedCredentials:
    """Resolve the API key for a CLI invocation.

    ``args`` is the parsed argparse.Namespace (may be None).
    """
    found = _select(catalog, getattr(args, "api_key", None), skip_keyring=skip_keyring)
    if found is not None:
        return found

    dns = catalog.catalog_name
    if _no_prompt_active(args) or not sys.stdin.isatty():
        raise CredentialError(
            f"No API key available for {dns}. Provide --api-key, set "
            f"{API_KEY_ENV} with {REGISTRY_URL_ENV}, or run "
            f"`quiltx catalog api-key --catalog {dns}` interactively."
        )

    if skip_keyring:
        print(f"Stored API key for {dns} was rejected.", file=sys.stderr)
    else:
        print(f"No stored API key for {dns}.", file=sys.stderr)

    from quiltx.tools.catalog import login as login_tool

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


def resolve_api(
    catalog: "Catalog",
    *,
    api_key: str | None = None,
    skip_keyring: bool = False,
) -> ResolvedCredentials:
    """Resolve the API key for an API (non-CLI) invocation. Never prompts."""
    found = _select(catalog, api_key, skip_keyring=skip_keyring)
    if found is not None:
        return found
    dns = catalog.catalog_name
    raise CredentialError(
        f"No API key available for {dns}. Pass api_key=... to "
        f"Catalog.from_dns, set {API_KEY_ENV} with {REGISTRY_URL_ENV}, or run "
        "a CLI command first to store one."
    )
