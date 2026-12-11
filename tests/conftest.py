"""Shared pytest fixtures and factories for quiltx tests."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any, Iterator, Mapping

import pytest

from quiltx.stack import AdminClients, Catalog

_SENTINEL = object()


@pytest.fixture(autouse=True)
def isolated_key_store(monkeypatch: pytest.MonkeyPatch, tmp_path_factory) -> None:
    """Every test gets an empty file-only key store and no env key.

    The store is the one Quilt's own clients share, so no test may touch the
    real one or the OS keyring.
    """
    from quiltx.auth import resolve, store

    monkeypatch.setenv("QUILT_AUTH_DIR", str(tmp_path_factory.mktemp("auth")))
    monkeypatch.setattr(store, "keyring_backend", lambda: None)
    monkeypatch.setattr(store, "_FILE_FALLBACK_WARNED", True)
    monkeypatch.setattr(resolve, "_UNBOUND_WARNED", False)
    for name in ("QUILT_API_KEY", "QUILT_REGISTRY_URL", "QUILTX_NO_PROMPT"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def accepting_registry(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Every registry accepts every key; returns the contexts checked."""
    from quiltx.auth import _native

    checked: list[Any] = []
    monkeypatch.setattr(_native, "validate", checked.append)
    return checked


class FakeRegistry:
    """A catalog and its registry on one loopback HTTP server.

    ``answer`` queues responses for a method and path; the last one queued
    keeps answering. Until one is queued, ``config.json`` names this server
    as the registry. ``requests`` records what arrived, headers included.
    """

    def __init__(self, url: str) -> None:
        self.url = url
        self.requests: list[dict[str, Any]] = []
        self._answers: dict[tuple[str, str], list[tuple[int, dict, bytes]]] = {}

    def answer(
        self,
        method: str,
        path: str,
        status: int = 200,
        body: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self._answers.setdefault((method, path), []).append(
            (status, headers or {}, raw)
        )

    def vend_body(self, key_id: str, expiration: str) -> dict[str, str]:
        return {
            "AccessKeyId": key_id,
            "SecretAccessKey": f"secret-{key_id}",
            "SessionToken": f"token-{key_id}",
            "Expiration": expiration,
        }

    def bearers(self, path: str) -> list[str | None]:
        return [
            r["headers"].get("Authorization")
            for r in self.requests
            if r["path"] == path
        ]

    def _respond(self, handler: BaseHTTPRequestHandler) -> None:
        length = int(handler.headers.get("Content-Length") or 0)
        self.requests.append(
            {
                "method": handler.command,
                "path": handler.path,
                "headers": dict(handler.headers),
                "body": handler.rfile.read(length) if length else b"",
            }
        )
        queued = self._answers.get((handler.command, handler.path))
        headers: dict[str, str]
        if not queued and handler.path == "/config.json":
            status, headers = 200, {}
            raw = json.dumps({"registryUrl": self.url}).encode()
        elif not queued:
            status, headers, raw = 404, {}, b"{}"
        else:
            status, headers, raw = queued.pop(0) if len(queued) > 1 else queued[0]
        handler.send_response(status)
        for name, value in headers.items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        handler.wfile.write(raw)


@pytest.fixture
def fake_registry() -> Iterator[FakeRegistry]:
    registry: FakeRegistry

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            registry._respond(self)

        def do_POST(self) -> None:
            registry._respond(self)

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    registry = FakeRegistry(f"http://127.0.0.1:{server.server_address[1]}")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield registry
    finally:
        server.shutdown()
        server.server_close()


class _FakeCatalog(Catalog):
    """A Catalog subclass that returns a fixed payload for tests."""

    _test_payload: Mapping[str, Any] | None

    @property
    def payload(self) -> Mapping[str, Any] | None:
        return self._test_payload


def make_fake_catalog(
    catalog_name: str = "nightly.quilttest.com",
    *,
    authed: bool = True,
    payload: dict[str, Any] | None = None,
    buckets: Any = _SENTINEL,
    policies: Any = _SENTINEL,
    roles: Any = _SENTINEL,
    sso_config: Any = _SENTINEL,
    users: Any = _SENTINEL,
) -> Catalog:
    """Return a Catalog with stub admin, stub boto3_session, and no-op ensure_auth.

    When any of buckets/policies/roles/sso_config/users are provided, a
    pre-built AdminClients is injected so tests do not need quilt3 in
    sys.modules. If none are provided the catalog behaves like a normal
    Catalog and loads admin lazily from quilt3 (suitable for tests that
    separately monkeypatch sys.modules["quilt3.admin"]).

    Args:
        catalog_name: DNS name for the fake catalog.
        authed: Reserved; ensure_auth is always a no-op for now.
        payload: Optional fixed stack payload returned by catalog.payload.
        buckets/policies/roles/sso_config/users: Stub admin sub-modules.
            Providing any of these causes an AdminClients to be pre-injected.

    Returns:
        A Catalog instance suitable for unit tests.
    """
    has_admin_stubs = any(
        v is not _SENTINEL for v in (buckets, policies, roles, sso_config, users)
    )

    if payload is not None:
        cat: Catalog = _FakeCatalog(
            catalog_name=catalog_name,
            catalog_url=f"https://{catalog_name}",
            source="flag",
            auth_required=False,
        )
        object.__setattr__(cat, "_test_payload", payload)
    else:
        cat = Catalog(
            catalog_name=catalog_name,
            catalog_url=f"https://{catalog_name}",
            source="flag",
            auth_required=False,
        )

    if has_admin_stubs:
        admin = AdminClients(
            buckets=buckets if buckets is not _SENTINEL else SimpleNamespace(),
            policies=policies if policies is not _SENTINEL else SimpleNamespace(),
            roles=roles if roles is not _SENTINEL else SimpleNamespace(),
            sso_config=sso_config if sso_config is not _SENTINEL else SimpleNamespace(),
            users=users if users is not _SENTINEL else SimpleNamespace(),
        )
        object.__setattr__(cat, "_admin", admin)

    return cat
