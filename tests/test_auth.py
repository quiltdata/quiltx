"""Tests for quiltx.auth's API-key ladder and QUILT_API_KEY's binding."""

from __future__ import annotations

import io
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from quiltx import auth
from quiltx.auth import errors
from quiltx.auth import store as credentials
from quiltx.stack import Catalog

DNS = "nightly.quilttest.com"
REGISTRY = "https://nightly-registry.quilttest.com"


def catalog(registry: str | None = REGISTRY) -> Catalog:
    """A catalog whose registry is already known, so nothing is discovered."""
    made = Catalog(catalog_name=DNS, catalog_url=f"https://{DNS}", source="flag")
    if registry is not None:
        object.__setattr__(made, "_registry_url", registry)
    return made


def cli_args(api_key: str | None = None, no_prompt: bool = False) -> SimpleNamespace:
    return SimpleNamespace(api_key=api_key, no_prompt=no_prompt)


def bind_env(monkeypatch, key: str = "qk_env", registry: str | None = REGISTRY):
    monkeypatch.setenv("QUILT_API_KEY", key)
    if registry is not None:
        monkeypatch.setenv("QUILT_REGISTRY_URL", registry)


def corrupt_store() -> None:
    """Make any read of the store fail, to show when it is read."""
    path = credentials.store_dir() / "api-keys.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("not json")


# ---------------------------------------------------------------------------
# CLI ladder
# ---------------------------------------------------------------------------


def test_cli_flag_comes_first(monkeypatch):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    result = auth.resolve_cli(catalog(), cli_args("qk_flag"))
    assert result == ("qk_flag", "flag")


def test_cli_bound_env_key_comes_before_the_store(monkeypatch):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    assert auth.resolve_cli(catalog(), cli_args()) == ("qk_env", "env")


def test_cli_stored_key(monkeypatch):
    credentials.store(DNS, "qk_stored")
    assert auth.resolve_cli(catalog(), cli_args()) == ("qk_stored", "keyring")


def test_cli_headless_without_a_key_raises():
    with pytest.raises(auth.CredentialError, match="No API key available"):
        auth.resolve_cli(catalog(), cli_args(no_prompt=True))


def test_cli_quiltx_no_prompt_env_blocks_the_login(monkeypatch):
    monkeypatch.setenv("QUILTX_NO_PROMPT", "1")
    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(auth.CredentialError, match="No API key available"):
            auth.resolve_cli(catalog(), cli_args())


def test_cli_skip_keyring_ignores_the_stored_key():
    credentials.store(DNS, "qk_stored")
    with pytest.raises(auth.CredentialError, match="No API key available"):
        auth.resolve_cli(catalog(), cli_args(no_prompt=True), skip_keyring=True)


def test_cli_login_mints_a_key_for_the_catalog(monkeypatch):
    from quiltx.tools.catalog import login as login_tool

    seen = {}

    def fake_mint(catalog_url, dns, **kwargs):
        seen.update(catalog_url=catalog_url, dns=dns, **kwargs)
        return login_tool.MintedApiKey(secret="qk_minted", name="m", expires_at=None)

    monkeypatch.setattr(login_tool, "mint_api_key", fake_mint)
    loopback = Catalog(
        catalog_name="127.0.0.1:3000",
        catalog_url="http://127.0.0.1:3000",
        source="flag",
        insecure=True,
    )
    with patch("sys.stdin.isatty", return_value=True):
        result = auth.resolve_cli(loopback, cli_args())
    assert result == ("qk_minted", "auth-flow")
    assert seen["catalog_url"] == "http://127.0.0.1:3000"
    assert seen["dns"] == "127.0.0.1:3000"
    assert seen["insecure"] is True


def test_cli_login_error_propagates(monkeypatch):
    from quiltx.tools.catalog import login as login_tool

    def fake_mint(*_a, **_kw):
        raise login_tool.LoginError("No code provided.")

    monkeypatch.setattr(login_tool, "mint_api_key", fake_mint)
    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(auth.CredentialError, match="No code provided"):
            auth.resolve_cli(catalog(), cli_args())


@pytest.mark.parametrize("stdin", ["closed", None])
def test_cli_flag_needs_no_stdin(monkeypatch, stdin):
    if stdin == "closed":
        stdin = io.StringIO()
        stdin.close()
    monkeypatch.setattr("sys.stdin", stdin)
    assert auth.resolve_cli(catalog(), cli_args("qk_flag")) == ("qk_flag", "flag")


def test_a_blank_flag_falls_through_and_a_whitespace_one_is_refused():
    credentials.store(DNS, "qk_stored")
    assert auth.resolve_cli(catalog(), cli_args("")) == ("qk_stored", "keyring")
    with pytest.raises(errors.InvalidInput, match="blank"):
        auth.resolve_cli(catalog(), cli_args("  "))


# ---------------------------------------------------------------------------
# The store is read only when no explicit key was given, and its failure is
# an error, never a reason to try something else
# ---------------------------------------------------------------------------


def test_an_explicit_key_does_not_read_the_store(monkeypatch):
    def no_keyring():
        raise AssertionError("started the keyring")

    monkeypatch.setattr(credentials, "keyring_backend", no_keyring)
    corrupt_store()
    assert auth.resolve_cli(catalog(), cli_args("qk_flag")) == ("qk_flag", "flag")
    assert auth.resolve_api(catalog(), api_key="qk_kw") == ("qk_kw", "flag")
    bind_env(monkeypatch)
    assert auth.resolve_api(catalog()) == ("qk_env", "env")


def test_a_store_failure_is_an_error():
    corrupt_store()
    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(errors.CredentialStoreError):
            auth.resolve_cli(catalog(), cli_args())
    with pytest.raises(errors.CredentialStoreError):
        auth.resolve_api(catalog())


# ---------------------------------------------------------------------------
# API ladder
# ---------------------------------------------------------------------------


def test_api_kwarg_comes_first(monkeypatch):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    assert auth.resolve_api(catalog(), api_key="qk_kw") == ("qk_kw", "flag")


def test_api_bound_env_key(monkeypatch):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    assert auth.resolve_api(catalog()) == ("qk_env", "env")


def test_api_stored_key():
    credentials.store(DNS, "qk_stored")
    assert auth.resolve_api(catalog()) == ("qk_stored", "keyring")


def test_api_without_a_key_raises_without_prompting():
    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(auth.CredentialError, match="Pass api_key="):
            auth.resolve_api(catalog())


def test_api_skip_keyring_ignores_the_stored_key():
    credentials.store(DNS, "qk_stored")
    with pytest.raises(auth.CredentialError):
        auth.resolve_api(catalog(), skip_keyring=True)


# ---------------------------------------------------------------------------
# QUILT_API_KEY is bound by QUILT_REGISTRY_URL
# ---------------------------------------------------------------------------


def test_an_unbound_env_key_is_ignored_with_one_warning(monkeypatch, capsys):
    bind_env(monkeypatch, key="qk_secret_env_key", registry=None)
    credentials.store(DNS, "qk_stored")
    assert auth.resolve_api(catalog()) == ("qk_stored", "keyring")
    assert auth.resolve_cli(catalog(), cli_args()) == ("qk_stored", "keyring")
    err = capsys.readouterr().err
    assert err.count("WARNING: ignoring QUILT_API_KEY") == 1
    assert "QUILT_REGISTRY_URL is not set" in err
    assert "qk_secret_env_key" not in err


def test_a_key_bound_to_another_registry_is_ignored(monkeypatch, capsys):
    bind_env(monkeypatch, key="qk_secret_env_key", registry="https://other.example.com")
    with pytest.raises(auth.CredentialError, match="No API key available"):
        auth.resolve_api(catalog())
    err = capsys.readouterr().err
    assert "https://other.example.com" in err and REGISTRY in err
    assert "qk_secret_env_key" not in err


@pytest.mark.parametrize(
    "binding",
    [f"{REGISTRY}/", f"{REGISTRY}/some/path", f"{REGISTRY}:443", REGISTRY.upper()],
)
def test_the_binding_compares_origins(monkeypatch, binding):
    bind_env(monkeypatch, registry=binding)
    assert auth.resolve_api(catalog()) == ("qk_env", "env")


@pytest.mark.parametrize(
    "binding",
    [
        "nightly-registry.quilttest.com",
        "http://nightly-registry.quilttest.com",
        "https://",
    ],
)
def test_a_malformed_binding_is_an_input_error(monkeypatch, binding):
    bind_env(monkeypatch, registry=binding)
    with pytest.raises(auth.CredentialError, match="QUILT_REGISTRY_URL"):
        auth.resolve_api(catalog())


def test_a_failed_discovery_is_a_credential_error(monkeypatch):
    def no_registry(*_args, **_kwargs):
        raise errors.RegistryUnreachable("could not reach config.json")

    monkeypatch.setattr("quiltx.auth.registry.resolve_registry_url", no_registry)
    bind_env(monkeypatch)
    with pytest.raises(auth.CredentialError, match="could not reach config.json"):
        auth.resolve_api(catalog(registry=None))


def test_a_blank_binding_counts_as_unset(monkeypatch, capsys):
    bind_env(monkeypatch, registry="   ")
    with pytest.raises(auth.CredentialError, match="No API key available"):
        auth.resolve_api(catalog())
    assert "QUILT_REGISTRY_URL is not set" in capsys.readouterr().err


def test_the_binding_is_checked_against_the_discovered_registry(
    monkeypatch, fake_registry
):
    # config.json names the fake server itself as the registry.
    bind_env(monkeypatch, registry=fake_registry.url + "/")
    local = Catalog(
        catalog_name=fake_registry.url.removeprefix("http://"),
        catalog_url=fake_registry.url,
        source="flag",
        insecure=True,
    )
    assert auth.resolve_api(local) == ("qk_env", "env")
    assert [r["path"] for r in fake_registry.requests] == ["/config.json"]


def test_an_explicit_key_does_not_discover_the_registry(monkeypatch, fake_registry):
    bind_env(monkeypatch, registry=fake_registry.url)
    local = Catalog(
        catalog_name=fake_registry.url.removeprefix("http://"),
        catalog_url=fake_registry.url,
        source="flag",
        insecure=True,
    )
    assert auth.resolve_api(local, api_key="qk_kw") == ("qk_kw", "flag")
    assert fake_registry.requests == []


def test_quiltx_api_key_is_no_longer_read(monkeypatch, capsys):
    monkeypatch.setenv("QUILTX_API_KEY", "qk_old")
    with pytest.raises(auth.CredentialError, match="No API key available"):
        auth.resolve_api(catalog())
    err = capsys.readouterr().err
    assert "ignoring QUILTX_API_KEY" in err and "QUILT_REGISTRY_URL" in err
    assert "qk_old" not in err
