"""Catalog identity: the host (and non-default port) that keys a catalog."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from quiltx.auth import _native
from quiltx.auth.errors import CatalogAuthError


def is_loopback(dns: str) -> bool:
    """True if *dns* is a literal ``127.0.0.0/8`` or ``::1`` address."""
    host = urlsplit(f"//{dns.strip()}").hostname or ""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _insecure_refused(dns: str) -> ValueError:
    return ValueError(
        "--insecure is only for a literal loopback address such as "
        f"127.0.0.1, not {dns}"
    )


def build_catalog_url(dns: str, *, insecure: bool = False) -> str:
    """The catalog URL: http:// with ``insecure``, https:// otherwise.

    Raises:
        ValueError: For ``insecure`` off a literal loopback address.
    """
    if not insecure:
        return f"https://{dns}"
    if not is_loopback(dns):
        raise _insecure_refused(dns)
    return f"http://{dns}"


def normalize_dns(value: str, *, insecure: bool = False) -> str:
    """The identity of the catalog *value* names: a host name or https:// URL.

    Returns the lowercase host, with ``:port`` where the port is not the
    default, e.g. ``"customer-acme.quilt.example"``. ``insecure=True`` also
    accepts ``http://`` to a literal loopback address, such as
    ``http://127.0.0.1:3000``, and refuses every other catalog, ``localhost``
    included.

    Raises:
        ValueError: For anything that names no catalog, plain http, or
            ``insecure`` off a literal loopback address.
    """
    try:
        identity = _native.catalog_identity(value, insecure=insecure)
    except UnicodeEncodeError as exc:
        # A lone surrogate (an undecodable command-line byte) cannot cross into Rust.
        raise ValueError(
            "catalog DNS name is not valid text (it contains bytes that are not UTF-8)"
        ) from exc
    except CatalogAuthError as exc:
        # Callers catch ValueError; only InvalidInput is one already.
        raise ValueError(str(exc)) from exc
    if insecure and not is_loopback(identity):
        raise _insecure_refused(identity)
    return identity
