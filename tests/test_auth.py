"""Tests for quiltx.auth's API-key ladder and QUILT_API_KEY's binding."""

from __future__ import annotations

import io
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from quiltx import auth
from quiltx.auth import errors
from quiltx.auth import store as credentials
from quiltx.auth.resolve import AUTO_ORDER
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
    path = credentials.store_dir() / "credentials.json"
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


ORDERS = [
    pytest.param(AUTO_ORDER, id="shipped"),
    pytest.param(("env", "auth-flow", "keyring"), id="login-before-store"),
    pytest.param(("auth-flow", "env", "keyring"), id="login-first"),
]


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize(
    "present",
    [
        {"env"},
        {"keyring"},
        {"auth-flow"},
        {"env", "keyring"},
        {"env", "auth-flow"},
        {"keyring", "auth-flow"},
        {"env", "keyring", "auth-flow"},
    ],
    ids=lambda p: "+".join(sorted(p)),
)
def test_auto_takes_the_first_present_source_in_auto_order(monkeypatch, order, present):
    """The one place the order is tested: it follows ``resolve.AUTO_ORDER``.

    The first row is the shipped order, ruled in quilt-specs#364
    `engine-selection`; a change to the order is a change to ``AUTO_ORDER``.
    """
    from quiltx.auth import resolve
    from quiltx.tools.catalog import login as login_tool

    monkeypatch.setattr(resolve, "AUTO_ORDER", order)
    if "env" in present:
        bind_env(monkeypatch)
    if "keyring" in present:
        credentials.store(DNS, "qk_stored")
    monkeypatch.setattr(
        login_tool,
        "mint_api_key",
        lambda *_a, **_kw: login_tool.MintedApiKey("qk_minted", "m", None),
    )
    expected = next(name for name in order if name in present)
    key = {"env": "qk_env", "keyring": "qk_stored", "auth-flow": "qk_minted"}
    with patch("sys.stdin.isatty", return_value="auth-flow" in present):
        result = auth.resolve_cli(catalog(), cli_args(no_prompt=False))
    assert result == (key[expected], expected)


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

    def fake_bootstrap(catalog_url, dns, **kwargs):
        seen.update(catalog_url=catalog_url, dns=dns, **kwargs)
        return {"secret": "qk_minted", "expires_at": "2027-05-04T00:00:00Z"}

    monkeypatch.setattr(login_tool, "_bootstrap_from_browser", fake_bootstrap)
    loopback = Catalog(
        catalog_name="127.0.0.1:3000",
        catalog_url="http://127.0.0.1:3000",
        source="flag",
        insecure=True,
    )
    credentials.store(loopback.catalog_name, "qk_stored")
    checked = []

    def acquire(key):
        checked.append((key, credentials.get(loopback.catalog_name)["api_key"]))

    with patch("sys.stdin.isatty", return_value=True):
        result = auth.resolve_cli(
            loopback, cli_args(), skip_keyring=True, acquire=acquire
        )
    assert result == ("qk_minted", "auth-flow")
    assert checked == [("qk_minted", "qk_stored")]
    assert (
        credentials.get(loopback.catalog_name)["expires_at"] == "2027-05-04T00:00:00Z"
    )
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
def test_cli_flag_and_stored_key_need_no_stdin(monkeypatch, stdin):
    if stdin == "closed":
        stdin = io.StringIO()
        stdin.close()
    monkeypatch.setattr("sys.stdin", stdin)
    assert auth.resolve_cli(catalog(), cli_args("qk_flag")) == ("qk_flag", "flag")
    credentials.store(DNS, "qk_stored")
    assert auth.resolve_cli(catalog(), cli_args()) == ("qk_stored", "keyring")


def test_a_blank_flag_falls_through_and_a_whitespace_one_is_refused():
    credentials.store(DNS, "qk_stored")
    assert auth.resolve_cli(catalog(), cli_args("")) == ("qk_stored", "keyring")
    with pytest.raises(errors.InvalidInput, match="blank"):
        auth.resolve_cli(catalog(), cli_args("  "))


# ---------------------------------------------------------------------------
# The store is read only when no explicit key was given
# ---------------------------------------------------------------------------


def test_an_explicit_key_does_not_read_the_store(monkeypatch):
    def no_keyring():
        raise AssertionError("started the keyring")

    monkeypatch.setattr(credentials, "keyring_backend", no_keyring)
    corrupt_store()
    assert auth.resolve_cli(catalog(), cli_args("qk_flag")) == ("qk_flag", "flag")
    assert auth.resolve_api(catalog(), api_key="qk_kw") == ("qk_kw", "flag")


def test_an_unreadable_store_is_skipped_for_the_env_key(monkeypatch, capsys):
    bind_env(monkeypatch)
    corrupt_store()
    assert auth.resolve_api(catalog()) == ("qk_env", "env")
    err = capsys.readouterr().err
    assert err.count("WARNING: skipping the stored API key") == 1
    assert "using QUILT_API_KEY instead" in err


# ---------------------------------------------------------------------------
# Auto mode skips a source that fails before the first credential
# ---------------------------------------------------------------------------


def rejecting(*keys: str):
    """An acquire that refuses *keys*, as the registry answers 401."""

    def acquire(api_key: str) -> None:
        if api_key in keys:
            raise errors.ApiKeyRejected("the registry rejected the API key")

    return acquire


def fake_login(monkeypatch, secret: str = "qk_minted") -> None:
    from quiltx.tools.catalog import login as login_tool

    monkeypatch.setattr(
        login_tool,
        "_bootstrap_from_browser",
        lambda *_a, **_kw: {"secret": secret, "expires_at": "2027-05-04T00:00:00Z"},
    )


def test_a_rejected_stored_key_falls_through_to_the_env_key(monkeypatch, capsys):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_secret_stored_key")
    acquire = rejecting("qk_secret_stored_key")
    assert auth.resolve_api(catalog(), acquire=acquire) == ("qk_env", "env")
    err = capsys.readouterr().err
    assert err.count("WARNING: skipping") == 1
    assert "skipping the stored API key" in err and "rejected" in err
    assert "using QUILT_API_KEY instead" in err
    assert "qk_secret_stored_key" not in err


def test_a_rejected_stored_key_starts_the_login_on_a_terminal(monkeypatch, capsys):
    from quiltx.tools.catalog import login as login_tool

    credentials.store(DNS, "qk_secret_stored_key")
    warned_before_login = []

    def bootstrap(*_a, **_kw):
        warned_before_login.append(capsys.readouterr().err)
        return {"secret": "qk_minted", "expires_at": "2027-05-04T00:00:00Z"}

    monkeypatch.setattr(login_tool, "_bootstrap_from_browser", bootstrap)
    acquire = rejecting("qk_secret_stored_key")
    with patch("sys.stdin.isatty", return_value=True):
        result = auth.resolve_cli(catalog(), cli_args(), acquire=acquire)
    assert result == ("qk_minted", "auth-flow")
    assert credentials.get(DNS)["api_key"] == "qk_minted"
    (said,) = warned_before_login
    assert said.count("WARNING: skipping the stored API key") == 1
    assert "using the interactive login instead" in said
    assert "qk_secret_stored_key" not in said
    assert "WARNING: skipping" not in capsys.readouterr().err


def test_every_rejected_key_is_tried_before_the_login(monkeypatch, capsys):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    fake_login(monkeypatch)
    tried = []

    def acquire(key):
        tried.append(key)
        rejecting("qk_stored", "qk_env")(key)

    with patch("sys.stdin.isatty", return_value=True):
        result = auth.resolve_cli(catalog(), cli_args(), acquire=acquire)
    assert result == ("qk_minted", "auth-flow")
    assert tried == ["qk_stored", "qk_env", "qk_minted"]
    err = capsys.readouterr().err
    assert err.count("WARNING: skipping") == 2


@pytest.mark.parametrize("no_prompt", [True, False])
def test_a_rejected_key_without_a_login_is_the_error(monkeypatch, capsys, no_prompt):
    credentials.store(DNS, "qk_stored")
    fake_login(monkeypatch)
    with patch("sys.stdin.isatty", return_value=not no_prompt):
        with pytest.raises(errors.ApiKeyRejected):
            auth.resolve_cli(
                catalog(), cli_args(no_prompt=True), acquire=rejecting("qk_stored")
            )
    assert credentials.get(DNS)["api_key"] == "qk_stored"
    assert "WARNING: skipping" not in capsys.readouterr().err


def test_a_failed_login_after_a_rejected_key_is_the_error(monkeypatch, capsys):
    from quiltx.tools.catalog import login as login_tool

    def fake_mint(*_a, **_kw):
        raise login_tool.LoginError("No code provided.")

    monkeypatch.setattr(login_tool, "mint_api_key", fake_mint)
    credentials.store(DNS, "qk_stored")
    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(auth.CredentialError, match="No code provided"):
            auth.resolve_cli(catalog(), cli_args(), acquire=rejecting("qk_stored"))
    assert credentials.get(DNS)["api_key"] == "qk_stored"
    assert capsys.readouterr().err.count("WARNING: skipping the stored API key") == 1


def test_an_unreadable_store_alone_ends_the_command(monkeypatch, capsys):
    """The login would have to write to the store that cannot be read."""
    corrupt_store()
    fake_login(monkeypatch)
    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(errors.CredentialStoreError):
            auth.resolve_cli(catalog(), cli_args(), acquire=rejecting())
    assert "WARNING: skipping" not in capsys.readouterr().err


def test_a_key_minted_into_an_unwritable_store_is_reported(monkeypatch, capsys):
    from quiltx.tools.catalog import login as login_tool

    def unwritable(*_a, **_kw):
        raise errors.CredentialStoreError("the store cannot be written")

    monkeypatch.setattr(credentials, "store", unwritable)
    monkeypatch.setattr(
        login_tool,
        "_bootstrap_from_browser",
        lambda *_a, **_kw: {"secret": "qk_orphan", "expires_at": None},
    )
    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(auth.CredentialError) as raised:
            auth.resolve_cli(catalog(), cli_args())
    assert "could not store it" in str(raised.value)
    assert "Revoke it" in str(raised.value)
    assert "qk_orphan" not in str(raised.value) + capsys.readouterr().err


def test_an_explicit_key_is_never_skipped_for_the_login(monkeypatch):
    fake_login(monkeypatch)
    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(errors.ApiKeyRejected):
            auth.resolve_cli(
                catalog(), cli_args("qk_flag"), acquire=rejecting("qk_flag")
            )


FAILURES = [
    errors.RegistryFailure("the registry answered 503"),
    errors.RegistryUnreachable("could not reach the registry"),
    errors.InvalidRegistryResponse("not a registry answer"),
    errors.NoRole("the user has no role"),
    errors.CredentialStoreError("the store is unreadable"),
]


@pytest.mark.parametrize("failure", FAILURES, ids=lambda e: e.code)
def test_any_failure_of_a_key_is_skipped_for_the_next_key(monkeypatch, capsys, failure):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    tried = []

    def acquire(api_key: str) -> None:
        tried.append(api_key)
        if api_key == "qk_stored":
            raise failure

    assert auth.resolve_api(catalog(), acquire=acquire) == ("qk_env", "env")
    assert tried == ["qk_stored", "qk_env"]
    err = capsys.readouterr().err
    assert err.count("WARNING: skipping the stored API key") == 1
    assert "using QUILT_API_KEY instead" in err


@pytest.mark.parametrize("failure", FAILURES, ids=lambda e: e.code)
@pytest.mark.parametrize("source", ["keyring", "env"])
def test_the_login_follows_only_a_rejected_key(monkeypatch, capsys, failure, source):
    """A login cannot repair a store or a registry, so it is not offered."""
    if source == "env":
        bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    fake_login(monkeypatch)
    tried = []

    def acquire(api_key: str) -> None:
        tried.append(api_key)
        raise failure

    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(type(failure)):
            auth.resolve_cli(
                catalog(), cli_args(), skip_keyring=source != "keyring", acquire=acquire
            )
    assert tried == [{"keyring": "qk_stored", "env": "qk_env"}[source]]
    assert credentials.get(DNS)["api_key"] == "qk_stored"
    assert "WARNING: skipping" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "failure",
    [*FAILURES, errors.ApiKeyRejected("the registry rejected the API key")],
    ids=lambda e: e.code,
)
def test_a_failed_login_ends_the_command(monkeypatch, capsys, failure):
    credentials.store(DNS, "qk_stored")
    fake_login(monkeypatch)
    tried = []

    def acquire(api_key: str) -> None:
        tried.append(api_key)
        raise failure

    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(type(failure)) as raised:
            auth.resolve_cli(catalog(), cli_args(), skip_keyring=True, acquire=acquire)
    assert tried == ["qk_minted"]
    assert credentials.get(DNS)["api_key"] == "qk_stored"
    said = str(raised.value) + capsys.readouterr().err
    assert "WARNING: skipping" not in said
    assert "Revoke it" in said
    assert "qk_minted" not in said


@pytest.mark.parametrize(
    "failure",
    [
        errors.InvalidRegistryEndpoint("the registry URL is not allowed"),
        errors.InvalidInput("the key is blank"),
    ],
    ids=lambda e: e.code,
)
def test_a_failure_of_the_catalog_or_the_input_is_never_skipped(
    monkeypatch, capsys, failure
):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    tried = []

    def acquire(api_key: str) -> None:
        tried.append(api_key)
        raise failure

    with pytest.raises(type(failure)):
        auth.resolve_api(catalog(), acquire=acquire)
    assert tried == ["qk_stored"]
    assert "WARNING: skipping" not in capsys.readouterr().err


def test_when_every_source_fails_the_first_failure_is_the_error(monkeypatch, capsys):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")

    def acquire(api_key: str) -> None:
        if api_key == "qk_stored":
            raise errors.ApiKeyRejected("the registry rejected the API key")
        raise errors.RegistryFailure("the registry answered 503")

    with pytest.raises(errors.ApiKeyRejected):
        auth.resolve_api(catalog(), acquire=acquire)
    err = capsys.readouterr().err
    assert err.count("WARNING: skipping") == 1
    assert "skipping QUILT_API_KEY" in err and "503" in err


def test_without_fall_through_the_first_source_wins(monkeypatch):
    from quiltx.auth import resolve

    monkeypatch.setattr(resolve, "FALL_THROUGH", False)
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    with pytest.raises(errors.ApiKeyRejected):
        auth.resolve_api(catalog(), acquire=rejecting("qk_stored"))


def test_a_rejected_explicit_key_fails_closed(monkeypatch, capsys):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    fake_login(monkeypatch)
    with pytest.raises(errors.ApiKeyRejected):
        auth.resolve_api(catalog(), api_key="qk_kw", acquire=rejecting("qk_kw"))
    with patch("sys.stdin.isatty", return_value=True):
        with pytest.raises(errors.ApiKeyRejected):
            auth.resolve_cli(
                catalog(), cli_args("qk_flag"), acquire=rejecting("qk_flag")
            )
    assert "WARNING: skipping" not in capsys.readouterr().err


def test_the_catalog_skips_a_key_its_registry_rejects(
    monkeypatch, fake_registry, capsys
):
    bind_env(monkeypatch, key="qk_env", registry=fake_registry.url)
    local = Catalog.from_dns(
        fake_registry.url.removeprefix("http://"), source="flag", insecure=True
    )
    credentials.store(local.catalog_name, "qk_stored")
    fake_registry.answer("POST", "/graphql", status=401, body={})
    fake_registry.answer("POST", "/graphql", body={"data": {"me": {"name": "u"}}})
    assert local.key_context().registry_url.startswith(fake_registry.url)
    assert local._resolved_key == "qk_env"
    assert fake_registry.bearers("/graphql") == ["Bearer qk_stored", "Bearer qk_env"]
    assert capsys.readouterr().err.count("WARNING: skipping the stored API key") == 1


def test_a_refresh_failure_after_the_first_credential_fails_closed(
    monkeypatch, fake_registry
):
    import datetime as dt

    from quiltx.auth import _native, session

    def expiring(key_id: str, seconds: int) -> dict[str, str]:
        when = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=seconds)
        return fake_registry.vend_body(key_id, when.isoformat())

    vend = "/api/auth/get_credentials"
    bind_env(monkeypatch, key="qk_env", registry=fake_registry.url)
    local = Catalog.from_dns(
        fake_registry.url.removeprefix("http://"), source="flag", insecure=True
    )
    credentials.store(local.catalog_name, "qk_stored")
    fake_registry.answer("GET", vend, body=expiring("ASIAFIRST", 3600))
    fake_registry.answer("GET", vend, body=expiring("ASIALOAD", 60))
    fake_registry.answer("GET", vend, status=401, body={})
    context = local.key_context(first=_native.vend)
    creds = session.catalog_botocore_session(context).get_credentials()
    with pytest.raises(errors.ApiKeyRejected):
        creds.get_frozen_credentials()
    assert set(fake_registry.bearers(vend)) == {"Bearer qk_stored"}


# ---------------------------------------------------------------------------
# API ladder
# ---------------------------------------------------------------------------


def test_api_kwarg_comes_first(monkeypatch):
    bind_env(monkeypatch)
    credentials.store(DNS, "qk_stored")
    assert auth.resolve_api(catalog(), api_key="qk_kw") == ("qk_kw", "flag")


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


def test_both_env_warnings_are_printed_once_each(monkeypatch, capsys):
    monkeypatch.setenv("QUILT_API_KEY", "qk_secret_env_key")
    monkeypatch.setenv("QUILTX_API_KEY", "qk_old")
    credentials.store(DNS, "qk_stored")
    for _ in range(2):
        assert auth.resolve_api(catalog()) == ("qk_stored", "keyring")
    monkeypatch.delenv("QUILT_API_KEY")
    auth.resolve_api(catalog())
    err = capsys.readouterr().err
    assert err.count("ignoring QUILT_API_KEY") == 1
    assert err.count("ignoring QUILTX_API_KEY") == 1


@pytest.mark.parametrize(
    ("bound", "stored", "label"),
    [
        (True, True, "keyring"),
        (True, False, "env"),
        (False, True, "keyring (QUILT_API_KEY ignored: QUILT_REGISTRY_URL not set)"),
        (False, False, "none (QUILT_API_KEY ignored: QUILT_REGISTRY_URL not set)"),
    ],
)
def test_the_verbose_label_does_not_call_an_unbound_env_key_env(
    monkeypatch, bound, stored, label
):
    from quiltx.stack import _probe_auth_source

    bind_env(monkeypatch, registry=REGISTRY if bound else None)
    if stored:
        credentials.store(DNS, "qk_stored")
    assert _probe_auth_source(catalog(), cli_args()) == label


@pytest.mark.parametrize(
    "api_key,stored,bound,no_prompt,expected",
    [
        (None, True, True, False, "keyring"),
        (None, False, True, False, "env"),
        (None, False, False, False, "auth-flow"),
        (None, False, False, True, "none"),
        ("qk_flag", True, True, False, "flag"),
    ],
)
def test_the_verbose_label_follows_the_order_on_a_terminal(
    monkeypatch, api_key, stored, bound, no_prompt, expected
):
    from quiltx.stack import _probe_auth_source

    if bound:
        bind_env(monkeypatch)
    if stored:
        credentials.store(DNS, "qk_stored")
    with patch("sys.stdin.isatty", return_value=True):
        assert _probe_auth_source(catalog(), cli_args(api_key, no_prompt)) == expected
