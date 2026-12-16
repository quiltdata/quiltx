"""The only importer of ``quiltx._core``.

Everything Rust-backed that auth needs goes through this module, so the
boundary between the Python auth code and the Rust core is one file. The
registry protocol passes ``transport.execute`` to Rust as the executor. The
core is required, so a missing extension is an error at import, with a
message that says how to fix it, rather than a degraded mode.
"""

from __future__ import annotations

from quiltx.auth import transport

try:
    from quiltx import _core
except ImportError as exc:  # pragma: no cover - only without the compiled core
    raise ImportError(
        "quiltx's compiled core (quiltx._core) is missing. Reinstall quiltx from a "
        "wheel (pip install --force-reinstall quiltx); from a source checkout run "
        "`uv sync`, which builds it and needs a Rust toolchain (1.99 or newer)."
    ) from exc

KeyContext = _core.KeyContext


def core_version() -> str:
    """Version of the Rust crate behind ``quiltx._core``."""
    return _core.core_version()


def ping(message: str) -> str:
    """Round-trip *message* through Rust; returns ``pong:<message>``."""
    return _core.ping(message)


def catalog_identity(value: str, *, insecure: bool = False) -> str:
    return _core.catalog_identity(value, insecure)


def discover_registry(catalog_url: str, *, insecure: bool = False) -> str:
    return _core.discover_registry(catalog_url, transport.execute, insecure)


def registry_origin(registry_url: str, *, insecure: bool = False) -> str:
    return _core.registry_origin(registry_url, insecure)


def sign_in(
    registry_url: str, username: str, password: str, *, insecure: bool = False
) -> str:
    return _core.sign_in(registry_url, username, password, transport.execute, insecure)


def redeem_code(registry_url: str, code: str, *, insecure: bool = False) -> str:
    return _core.redeem_code(registry_url, code, transport.execute, insecure)


def mint_api_key(
    registry_url: str,
    access_token: str,
    name: str,
    expires_in_days: int,
    *,
    insecure: bool = False,
) -> dict:
    return _core.mint_api_key(
        registry_url, access_token, name, expires_in_days, transport.execute, insecure
    )


store_dir = _core.store_dir
user_data_dir = _core.user_data_dir
store_get = _core.store_get
store_save = _core.store_save
store_remove = _core.store_remove
store_catalogs = _core.store_catalogs
select_key = _core.select_key
Walk = _core.Walk
auto_order = _core.auto_order


def vend(context: KeyContext) -> dict:
    """Fresh AWS credentials, as botocore's refreshable-credential metadata."""
    return context.vend(transport.execute)


def validate(context: KeyContext) -> None:
    context.validate(transport.execute)
