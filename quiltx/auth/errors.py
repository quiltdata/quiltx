"""Typed authentication failures, one class per state ``quilt-auth`` names.

``code`` is the state as Quilt's other clients report it, such as
``api_key_rejected``. No message holds a secret.
"""

from __future__ import annotations


class CatalogAuthError(RuntimeError):
    """A catalog authentication or credential failure."""

    code = "auth_error"


class ApiKeyRejected(CatalogAuthError):
    """The registry answered 401 to the API key: unknown, expired or revoked."""

    code = "api_key_rejected"


class CredentialsRejected(CatalogAuthError):
    """The registry answered 401 to a password or sign-in token."""

    code = "credentials_rejected"


class NoRole(CatalogAuthError):
    """The key's user has no role to vend credentials for."""

    code = "no_role"


class RegistryFailure(CatalogAuthError):
    code = "registry_failure"


class RegistryUnreachable(CatalogAuthError):
    code = "registry_unreachable"


class InvalidRegistryResponse(CatalogAuthError):
    """A redirect, an answer from another origin, or a malformed body."""

    code = "invalid_registry_response"


class InvalidRegistryEndpoint(CatalogAuthError):
    """Discovery failed, or the registry URL is missing or not allowed."""

    code = "invalid_registry_endpoint"


class InvalidInput(CatalogAuthError, ValueError):
    code = "invalid_input"


class NoStoredKey(CatalogAuthError):
    code = "no_stored_key"


class CredentialStoreError(CatalogAuthError):
    """The key store could not be read or written."""

    code = "credential_store_error"


BY_CODE: dict[str, type[CatalogAuthError]] = {
    cls.code: cls
    for cls in (
        ApiKeyRejected,
        CredentialsRejected,
        NoRole,
        RegistryFailure,
        RegistryUnreachable,
        InvalidRegistryResponse,
        InvalidRegistryEndpoint,
        InvalidInput,
        NoStoredKey,
        CredentialStoreError,
    )
}


def from_code(code: str, message: str) -> CatalogAuthError:
    """The exception for *code*; called from ``quiltx._core``."""
    return BY_CODE.get(code, CatalogAuthError)(message)
