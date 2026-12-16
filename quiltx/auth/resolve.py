"""Select one registry-bound key for an operation.

An automatic source that is absent, or fails before the first credential is
acquired, is skipped for the next. After acquisition the identity is fixed.
An explicit key is never skipped. The README describes the source order and
environment binding.
"""

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING, Callable, Literal, NamedTuple

from quiltx.auth import _native
from quiltx.auth import store as credentials
from quiltx.auth.errors import (
    ApiKeyRejected,
    CatalogAuthError,
    InvalidInput,
    InvalidRegistryEndpoint,
)

if TYPE_CHECKING:
    from quiltx.stack import Catalog

CredentialSource = Literal["flag", "env", "keyring", "auth-flow"]

API_KEY_ENV = "QUILT_API_KEY"
REGISTRY_URL_ENV = "QUILT_REGISTRY_URL"

# Explicit keys bypass the automatic ladder.
AUTO_ORDER: tuple[CredentialSource, ...] = ("keyring", "env", "auth-flow")
# A source that fails falls through to the next, with a notice. False: the
# first present source wins and its failure is the error.
FALL_THROUGH = True
# These are failures of the catalog or the input, not of a source, so they
# end the command. So does a failed login.
NEVER_SKIPPED: tuple[type[Exception], ...] = (InvalidRegistryEndpoint, InvalidInput)
# The login follows only these: it cannot repair a store or a registry.
LOGIN_AFTER: tuple[type[Exception], ...] = (ApiKeyRejected,)


# Acquires the operation's first credential with a key; raises if it cannot.
Acquire = Callable[[str], object]


class ResolvedCredentials(NamedTuple):
    api_key: str
    source: CredentialSource


class CredentialError(Exception):
    """Raised when credentials cannot be resolved."""


_WARNED: set[str] = set()


def _warn_unbound(why: str) -> None:
    _warn_once(f"WARNING: ignoring {API_KEY_ENV}: {why}")


def _warn_once(message: str) -> None:
    if message not in _WARNED:
        print(message, file=sys.stderr)
        _WARNED.add(message)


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
    selected = _native.select_key(catalog.catalog_name, explicit, keyring=keyring)
    if selected is None:
        return None
    kind, entry = selected
    return ResolvedCredentials(
        entry["api_key"], source if kind == "explicit" else "keyring"
    )


def _login(catalog: "Catalog", acquire: Acquire | None) -> ResolvedCredentials:
    """The CLI's interactive login, which mints and stores a key."""
    from quiltx.tools.catalog import login as login_tool

    dns = catalog.catalog_name

    try:
        minted = login_tool.mint_api_key(
            catalog.catalog_url,
            dns,
            no_prompt=False,
            insecure=catalog.insecure,
            validate=acquire,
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


def _warn_skipped(
    catalog: "Catalog",
    skipped: list[tuple[str, Exception]],
    *,
    using: str | None = None,
    raised: Exception | None = None,
) -> None:
    """Warn of each source skipped, never one whose failure is being raised.

    ``using`` names the source that took over, so a change of identity shows.
    """
    for source, exc in skipped:
        if exc is raised:
            continue
        print(
            f"WARNING: skipping {_SOURCE_NAMES[source]} for "
            f"{catalog.catalog_name}: {exc}"
            + (f"; using {using} instead" if using else ""),
            file=sys.stderr,
        )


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
    credential) raises. Its failure is skipped with a warning and the next
    source tried, unless it is in ``NEVER_SKIPPED``. The login is tried only
    after failures in ``LOGIN_AFTER``, and its own failure is raised. If every
    source is absent or skipped, the first skipped failure is raised.
    """
    if explicit:
        found = _select(catalog, explicit, "flag")
        assert found is not None
        if acquire is not None:
            acquire(found.api_key)
        return found

    finders: dict[CredentialSource, Callable[[], ResolvedCredentials | None]] = {}
    env_key = env_api_key(catalog)
    if env_key:
        finders["env"] = lambda: _select(catalog, env_key, "env")
    if not skip_keyring:
        finders["keyring"] = lambda: _select(catalog, None, "keyring")
    if login:
        finders["auth-flow"] = lambda: _login(catalog, acquire)
    sources = [(name, finders[name]) for name in AUTO_ORDER if name in finders]

    skipped: list[tuple[str, Exception]] = []
    for source, find in sources:
        if source == "auth-flow" and skipped:
            if not all(isinstance(exc, LOGIN_AFTER) for _, exc in skipped):
                break
            # Say why before the browser opens.
            _warn_skipped(catalog, skipped, using=_SOURCE_NAMES[source])
            skipped = []
        try:
            found = find()
            if found is None:
                if source == "keyring" and login and "env" not in finders:
                    print(
                        f"No stored API key for {catalog.catalog_name}.",
                        file=sys.stderr,
                    )
                continue
            if acquire is not None and source != "auth-flow":
                acquire(found.api_key)
        except (CatalogAuthError, CredentialError) as exc:
            if (
                not FALL_THROUGH
                or source == "auth-flow"
                or isinstance(exc, NEVER_SKIPPED)
            ):
                _warn_skipped(catalog, skipped, raised=exc)
                raise
            skipped.append((source, exc))
            continue
        _warn_skipped(catalog, skipped, using=_SOURCE_NAMES[source])
        return found
    if skipped:
        # Every source failed, or only the login was left and it could not help.
        _warn_skipped(catalog, skipped[1:])
        raise skipped[0][1]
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
