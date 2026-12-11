"""Tests for @catalog_command with active ensure_auth (§4)."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from quiltx.auth import store as credentials
from quiltx.stack import Catalog, catalog_command

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


REGISTRY = "https://registry.test.example.com"


def _fake_catalog(auth_required: bool = True) -> Catalog:
    catalog = Catalog(
        catalog_name="test.example.com",
        catalog_url="https://test.example.com",
        source="flag",
        auth_required=auth_required,
    )
    # The registry discovery would find, so no request is sent.
    object.__setattr__(catalog, "_registry_url", REGISTRY)
    return catalog


# ---------------------------------------------------------------------------
# ensure_auth no-op when auth_required=False
# ---------------------------------------------------------------------------


def test_ensure_auth_noop_when_not_required():
    cat = _fake_catalog(auth_required=False)
    cat.ensure_auth()  # should not raise


# ---------------------------------------------------------------------------
# ensure_auth raises when no credentials and headless
# ---------------------------------------------------------------------------


def test_ensure_auth_raises_no_credentials():

    cat = _fake_catalog(auth_required=True)
    with pytest.raises(ValueError, match="No API key available"):
        cat.ensure_auth()


# ---------------------------------------------------------------------------
# ensure_auth uses stored API key
# ---------------------------------------------------------------------------


def test_ensure_auth_uses_keyring_api_key(accepting_registry):
    """ensure_auth() pulls API key from keyring and calls login_with_api_key."""

    credentials.store("test.example.com", "qk_stored")

    bound: list[str] = []
    logged_in: list[tuple[str, str]] = []

    cat = _fake_catalog(auth_required=True)

    with (
        patch(
            "quiltx.quilt3_facade.bind_active_catalog",
            lambda url: bound.append(url) or "TOKEN",
        ),
        patch(
            "quiltx.quilt3_facade.login_with_api_key",
            lambda key, registry_url: logged_in.append((key, registry_url)),
        ),
    ):
        cat.ensure_auth()

    assert bound == [REGISTRY]
    assert logged_in == [("qk_stored", REGISTRY)]


# ---------------------------------------------------------------------------
# ensure_auth(skip_keyring=True) bypasses stored entry
# ---------------------------------------------------------------------------


def test_ensure_auth_skip_keyring_bypasses_stored():

    credentials.store("test.example.com", "qk_stale")

    cat = _fake_catalog(auth_required=True)

    with pytest.raises(ValueError, match="No API key available"):
        cat.ensure_auth(skip_keyring=True)


# ---------------------------------------------------------------------------
# @catalog_command preserves the selected identity after the operation starts
# ---------------------------------------------------------------------------


def test_catalog_command_rejection_does_not_mint_or_run_again(
    monkeypatch, accepting_registry
):
    from quiltx.tools.catalog import login

    cat = _fake_catalog()
    monkeypatch.setattr(
        "quiltx.stack.resolve_catalog_context", lambda _catalog=None, **kw: cat
    )
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    minted = []
    calls = []

    def bootstrap(*_args, **_kwargs):
        minted.append("qk_minted")
        return {"secret": "qk_minted", "expires_at": None}

    monkeypatch.setattr(login, "_bootstrap_from_browser", bootstrap)
    monkeypatch.setattr("quiltx.quilt3_facade.bind_active_catalog", lambda url: "TOKEN")
    monkeypatch.setattr("quiltx.quilt3_facade.login_with_api_key", lambda *a: None)

    @catalog_command
    def guarded(stack_arg: Catalog, args: SimpleNamespace) -> str:
        calls.append(stack_arg._resolved_key)
        if len(calls) == 1:
            raise Exception("Authentication failed.")
        return "ok"

    with pytest.raises(Exception, match="Authentication failed"):
        guarded(SimpleNamespace(api_key=None, no_prompt=False))
    assert calls == ["qk_minted"]
    assert minted == ["qk_minted"]
    assert len(accepting_registry) == 1
