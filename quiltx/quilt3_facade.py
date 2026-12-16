"""Thin passthrough facade over the quilt3 runtime surface.

All code in quiltx/ that needs to call quilt3 at runtime should import from
here instead of importing quilt3 directly. This makes the quilt3 boundary
explicit and easy to stub in tests.

The only permitted direct quilt3 import outside this module is the type-only
``from quilt3.admin.types import Permission`` in acl.py.

Implementation note: every function uses a local ``import quilt3`` so that
test monkeypatches that replace ``sys.modules["quilt3"]`` take effect
correctly, matching the pattern used before this facade existed.

quilt3 serves the admin API only. Registry selection uses quilt3's supported
context-local resolver API, and API keys are passed to quilt3 with the
discovered registry URL explicitly, so no process-wide monkey-patch or
quiltx-side synchronization is required.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


def bind_active_catalog(registry_url: str):
    """Bind *registry_url* through quilt3's supported API.

    Use ``Catalog`` as a context manager so the binding is cleaned up
    automatically. Direct callers are responsible for calling
    ``reset_active_catalog(token)`` when done.
    """
    from quilt3.session import set_registry_url_resolver

    return set_registry_url_resolver(lambda: registry_url)


def reset_active_catalog(token) -> None:
    """Restore the quilt3 registry resolver replaced by a catalog binding."""
    from quilt3.session import reset_registry_url_resolver

    reset_registry_url_resolver(token)


@dataclass
class AdminClients:
    buckets: object
    policies: object
    roles: object
    sso_config: object
    users: object


def current_global_config() -> Mapping | None:
    import quilt3

    return quilt3.config()


def login_with_api_key(api_key: str, registry_url: str) -> None:
    """Bind *api_key* to *registry_url* for quilt3's admin calls.

    Nothing is written to disk; quilt3 keeps the key in its per-registry
    in-memory key registry.
    """
    from quilt3.session import login_with_api_key as _login_with_api_key

    _login_with_api_key(api_key, registry_url=registry_url)


def admin_modules() -> AdminClients:
    import quilt3.admin

    return AdminClients(
        buckets=quilt3.admin.buckets,
        policies=quilt3.admin.policies,
        roles=quilt3.admin.roles,
        sso_config=quilt3.admin.sso_config,
        users=quilt3.admin.users,
    )


def admin_graphql_client() -> Any:
    """Return quilt3's authenticated admin GraphQL client for the active catalog."""
    from quilt3.admin import util

    return util.get_client()


def admin_graphql(query: str, variables: Mapping[str, Any]) -> Mapping[str, Any]:
    """Execute a raw admin GraphQL document and return its ``data`` payload.

    Used for operations quilt3 does not generate a typed method for — notably
    reading and re-submitting a bucket's complete configuration, which is how
    the catalog stack is asked to re-verify live bucket access with its own
    identity.
    """
    client = admin_graphql_client()
    response = client.execute(query=query, variables=dict(variables))
    return client.get_data(response)


def make_bucket(bucket_uri: str) -> object:
    """Return a quilt3.Bucket instance for the given s3:// URI."""
    import quilt3

    return quilt3.Bucket(bucket_uri)


__all__ = [
    "AdminClients",
    "admin_graphql",
    "admin_graphql_client",
    "admin_modules",
    "bind_active_catalog",
    "current_global_config",
    "login_with_api_key",
    "make_bucket",
    "reset_active_catalog",
]
