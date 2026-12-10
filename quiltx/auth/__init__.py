"""quiltx authentication: credential resolution, storage and catalog login.

This subpackage holds every piece of quiltx's catalog authentication, split by
responsibility. The protocol, the key store and the selection ladder are the
``quilt-auth`` crate that Quilt's own clients share, reached through
``quiltx._core``. No module here imports quilt3.

* :mod:`quiltx.auth.resolve` - the API-key ladder (flag or ``api_key=``,
  ``QUILT_API_KEY`` when ``QUILT_REGISTRY_URL`` binds it, the store, then the
  interactive login). Its public names are re-exported here, so
  ``from quiltx.auth import resolve_cli`` keeps working.
* :mod:`quiltx.auth.store` - the shared key store and its keyring backend.
  Formerly ``quiltx.credentials``.
* :mod:`quiltx.auth.registry` - discovery, sign-in, minting and validation
  against a catalog's registry. Formerly ``quiltx.quilt_auth``.
* :mod:`quiltx.auth.session` - a botocore session whose credentials are vended
  from an explicit API key, fresh at each expiry.
* :mod:`quiltx.auth.errors` - one exception class per failure state.
* :mod:`quiltx.auth.transport` - the HTTP executor; it never follows a redirect.
* :mod:`quiltx.auth._native` - the single importer of the compiled
  ``quiltx._core`` extension, which is required.

``quiltx.credentials`` and ``quiltx.quilt_auth`` remain as aliases of
``store`` and ``registry`` for external importers; new code should import from
this package.

Where to patch in tests
-----------------------

Callers look the resolver up on this package at call time
(``from quiltx.auth import resolve_cli`` inside ``Catalog.ensure_auth``), so to
stub it patch ``quiltx.auth.resolve_cli`` (or ``resolve_api``). Patching
``quiltx.auth.resolve.resolve_cli`` changes only the submodule's attribute and
callers do not see it. State the resolver reads is patched on the module that
owns it: ``quiltx.auth.store`` (``quiltx.credentials`` is the same module) and
``quiltx.auth.registry`` (``quiltx.quilt_auth``).
"""

from quiltx.auth.resolve import (
    CredentialError,
    CredentialSource,
    ResolvedCredentials,
    resolve_api,
    resolve_cli,
)

__all__ = [
    "CredentialError",
    "CredentialSource",
    "ResolvedCredentials",
    "resolve_api",
    "resolve_cli",
]
