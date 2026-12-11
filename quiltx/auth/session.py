"""Registry-issued AWS credentials for an explicit API key.

A botocore session whose only credential provider vends from the registry
through one bound key: each refresh vends again through the same binding,
and a failed vend raises rather than falling back to cached or ambient AWS
credentials (issue #91). Nothing is written to disk, and quilt3 is not
involved.
"""

from __future__ import annotations

from typing import Any

from botocore.credentials import (
    CredentialProvider,
    CredentialResolver,
    RefreshableCredentials,
)

from quiltx.auth import _native

# botocore method name of the vended credentials.
QUILT_CREDENTIALS_METHOD = "quiltx-registry"


class _FailClosedCredentials(RefreshableCredentials):
    # botocore swallows a failed refresh inside the advisory window and keeps
    # the cached credentials; with the windows equal, every refresh is
    # mandatory, so a failed vend always raises.
    _advisory_refresh_timeout = RefreshableCredentials._mandatory_refresh_timeout


class RegistryKeyProvider(CredentialProvider):
    METHOD = QUILT_CREDENTIALS_METHOD
    CANONICAL_NAME = "QuiltxRegistry"

    def __init__(self, context: _native.KeyContext) -> None:
        super().__init__()
        self._context = context

    def load(self) -> RefreshableCredentials:
        return _FailClosedCredentials.create_from_metadata(
            metadata=_native.vend(self._context),
            refresh_using=lambda: _native.vend(self._context),
            method=self.METHOD,
        )


def catalog_botocore_session(context: _native.KeyContext) -> Any:
    """A botocore session that can only use credentials *context* vends."""
    import botocore.session

    session = botocore.session.Session()
    session.register_component(
        "credential_provider", CredentialResolver([RegistryKeyProvider(context)])
    )
    return session


def catalog_sts_account_id(context: _native.KeyContext) -> str:
    """The AWS account behind *context*'s vended credentials.

    Any catalog user can vend, so no admin role is needed; the account is the
    catalog stack's control account.
    """
    sts = catalog_botocore_session(context).create_client("sts")
    return str(sts.get_caller_identity()["Account"])
