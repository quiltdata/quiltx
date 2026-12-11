"""Tests for the quilt3_facade boundary."""

from __future__ import annotations

import sys
from types import ModuleType

import pytest

from quiltx import quilt3_facade


def _install_fake_quilt3_session(monkeypatch) -> ModuleType:
    fake_session = ModuleType("quilt3.session")
    fake_quilt3 = ModuleType("quilt3")
    fake_quilt3.session = fake_session  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "quilt3", fake_quilt3)
    monkeypatch.setitem(sys.modules, "quilt3.session", fake_session)
    return fake_session


def test_login_with_api_key_calls_quilt3_session(monkeypatch) -> None:
    captured: dict[str, str] = {}

    def fake_login_with_api_key(key: str, *, registry_url: str) -> None:
        captured["key"] = key
        captured["registry_url"] = registry_url

    fake_session = _install_fake_quilt3_session(monkeypatch)
    fake_session.login_with_api_key = fake_login_with_api_key  # type: ignore[attr-defined]

    quilt3_facade.login_with_api_key("qk_test_value", "https://registry.example.com")

    assert captured == {
        "key": "qk_test_value",
        "registry_url": "https://registry.example.com",
    }


def test_login_with_api_key_propagates_quilt3_errors(monkeypatch) -> None:
    def fake_login_with_api_key(_key: str, *, registry_url: str) -> None:
        assert registry_url == "https://registry.example.com"
        raise ValueError("invalid api key prefix")

    fake_session = _install_fake_quilt3_session(monkeypatch)
    fake_session.login_with_api_key = fake_login_with_api_key  # type: ignore[attr-defined]

    with pytest.raises(ValueError, match="invalid api key prefix"):
        quilt3_facade.login_with_api_key(
            "not-a-real-key", "https://registry.example.com"
        )


def test_catalog_binding_uses_quilt3_registry_resolver(monkeypatch) -> None:
    calls: dict[str, object] = {}
    token = object()

    def set_registry_url_resolver(resolver):
        calls["registry_url"] = resolver()
        return token

    def reset_registry_url_resolver(received_token) -> None:
        calls["reset_token"] = received_token

    fake_session = _install_fake_quilt3_session(monkeypatch)
    fake_session.set_registry_url_resolver = set_registry_url_resolver  # type: ignore[attr-defined]
    fake_session.reset_registry_url_resolver = reset_registry_url_resolver  # type: ignore[attr-defined]

    received_token = quilt3_facade.bind_active_catalog("https://registry.example.com")
    quilt3_facade.reset_active_catalog(received_token)

    assert received_token is token
    assert calls == {
        "registry_url": "https://registry.example.com",
        "reset_token": token,
    }


def test_published_quilt3_apis_isolate_catalog_api_keys() -> None:
    import quilt3.session

    registry_a = "https://registry-a.example.com"
    registry_b = "https://registry-b.example.com"

    quilt3.session.clear_api_key()
    token_a = quilt3_facade.bind_active_catalog(registry_a)
    try:
        quilt3_facade.login_with_api_key("qk_catalog_a", registry_a)
        session_a = quilt3.session.get_session()

        token_b = quilt3_facade.bind_active_catalog(registry_b)
        try:
            quilt3_facade.login_with_api_key("qk_catalog_b", registry_b)
            session_b = quilt3.session.get_session()
        finally:
            quilt3_facade.reset_active_catalog(token_b)

        assert quilt3.session.get_registry_url() == registry_a
        assert session_a.headers["Authorization"] == "Bearer qk_catalog_a"
        assert session_b.headers["Authorization"] == "Bearer qk_catalog_b"
    finally:
        quilt3_facade.reset_active_catalog(token_a)
        quilt3.session.clear_api_key()


def test_admin_graphql_returns_the_data_payload(monkeypatch) -> None:
    calls: list[dict[str, object]] = []

    class _FakeClient:
        def execute(self, query: str, variables: dict[str, object]):
            calls.append({"query": query, "variables": variables})
            return "raw-response"

        def get_data(self, response: object) -> dict[str, object]:
            assert response == "raw-response"
            return {"bucketConfig": {"name": "bucket-a"}}

    monkeypatch.setattr(quilt3_facade, "admin_graphql_client", lambda: _FakeClient())

    data = quilt3_facade.admin_graphql("query Q($name: String!) { x }", {"name": "b"})

    assert data == {"bucketConfig": {"name": "bucket-a"}}
    assert calls == [
        {"query": "query Q($name: String!) { x }", "variables": {"name": "b"}}
    ]
