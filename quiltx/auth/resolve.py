"""Which API key an operation on a catalog uses.

An explicit key, ``--api-key`` (CLI) or ``api_key=`` (API), is used alone,
and its failure is the operation's. Without one, auto mode tries the sources
in ``AUTO_ORDER`` (the README says what it is).

A source that is absent is passed over. One whose key the registry rejects
before the operation's first credential (the caller's ``acquire``) is skipped
with a warning that never shows the key. Any other failure ends the
operation. Once a source
has produced the first credential it is fixed: a later failure, such as a
refused refresh, ends the operation.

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
from quiltx.auth.errors import (
    ApiKeyRejected,
    CatalogAuthError,
    InvalidRegistryEndpoint,
)

if TYPE_CHECKING:
    from quiltx.stack import Catalog

CredentialSource = Literal["flag", "env", "keyring", "auth-flow"]

API_KEY_ENV = "QUILT_API_KEY"
REGISTRY_URL_ENV = "QUILT_REGISTRY_URL"

# Auto mode's policy, all in one place, as Ernest ruled it on 2026-12-11 (8:21
# AM PT, quilt-specs#364 `engine-selection`). An explicit key never reaches
# here: it is used alone and never skipped. ``AUTO_ORDER`` is the order the
# other sources are tried; "auth-flow" is the CLI-only interactive login.
# (Ambient AWS credentials come last in the ruling, for data only; quiltx has
# no such source, since it reads no package data with catalog credentials.)
AUTO_ORDER: tuple[CredentialSource, ...] = ("auth-flow", "env", "keyring")
# A skipped source falls through to the next, with a notice. False: the first
# present source wins and its failure is the error.
FALL_THROUGH = True
# Only these failures skip a source: the registry rejected its key. Every
# other failure (5xx, unreachable, no role, unreadable store, a failed login)
# ends the command.
FALL_THROUGH_ON: tuple[type[Exception], ...] = (ApiKeyRejected,)
# A failure never reaches these: no key failure mints a key or prompts.
NEVER_AFTER_FAILURE: tuple[CredentialSource, ...] = ("auth-flow",)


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
    credential) raises. A failure in ``FALL_THROUGH_ON`` is skipped with a
    warning and the next source tried, except those in ``NEVER_AFTER_FAILURE``;
    any other is raised. If every source is absent or skipped, the first
    skipped failure is raised.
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
        finders["auth-flow"] = lambda: _login(catalog)
    sources = [(name, finders[name]) for name in AUTO_ORDER if name in finders]

    skipped: list[tuple[str, Exception]] = []
    for source, find in sources:
        if skipped and source in NEVER_AFTER_FAILURE:
            break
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
        except (CatalogAuthError, CredentialError) as exc:
            if not (FALL_THROUGH and isinstance(exc, FALL_THROUGH_ON)):
                _warn_skipped(catalog, skipped, raised=exc)
                raise
            skipped.append((source, exc))
            continue
        _warn_skipped(catalog, skipped, using=_SOURCE_NAMES[source])
        return found
    if skipped:
        # Every source failed or none was left that a failure may reach.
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
