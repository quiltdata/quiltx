"""Tests for `quiltx catalog login` and `quiltx catalog api-key`.

The autouse ``isolated_key_store`` fixture gives each test an empty store.
"""

from __future__ import annotations

import pytest

from quiltx.auth import errors
from quiltx.auth import registry as quilt_auth
from quiltx.auth import store as credentials
from quiltx.tools.catalog import api_key as api_key_cmd
from quiltx.tools.catalog import login as login_cmd


def test_login_with_api_key_paste_validates_and_stores(monkeypatch, capsys):
    validate_calls: list[tuple[str, str]] = []

    def fake_validate(catalog_url, api_key, *, insecure):
        validate_calls.append((catalog_url, api_key))

    monkeypatch.setattr(quilt_auth, "validate_api_key", fake_validate)

    rc = login_cmd.main(
        ["--catalog", "nightly.quilttest.com", "--api-key", "qk_pasted"]
    )
    assert rc == 0
    assert validate_calls == [("https://nightly.quilttest.com", "qk_pasted")]
    stored = credentials.get("nightly.quilttest.com")
    assert stored is not None and stored["api_key"] == "qk_pasted"


def test_login_with_api_key_paste_rejected_by_catalog(monkeypatch, capsys):
    """Bad paste: catalog rejects the key. Don't store it; error non-zero."""

    def fake_validate(catalog_url, api_key, *, insecure):
        raise errors.ApiKeyRejected("the registry rejected the API key")

    monkeypatch.setattr(quilt_auth, "validate_api_key", fake_validate)

    rc = login_cmd.main(["--catalog", "nightly.quilttest.com", "--api-key", "qk_bogus"])
    assert rc == 1
    assert "rejected" in capsys.readouterr().err
    assert credentials.get("nightly.quilttest.com") is None


def test_login_rejects_api_key_without_qk_prefix(capsys):
    rc = login_cmd.main(
        ["--catalog", "nightly.quilttest.com", "--api-key", "not-a-key"]
    )
    assert rc == 1
    assert "qk_" in capsys.readouterr().err


def test_login_with_username_password_bootstraps(monkeypatch, capsys):
    """Headless U/P -> qk_ via stubbed bootstrap chain."""
    bootstrap_calls: list[dict] = []

    def fake_bootstrap(
        catalog_url, *, username, password, name, expires_in_days, insecure
    ):
        bootstrap_calls.append(
            {
                "url": catalog_url,
                "user": username,
                "password": password,
                "name": name,
                "expires_in_days": expires_in_days,
            }
        )
        return {
            "secret": "qk_minted",
            "name": name,
            "expires_at": "2027-05-04T00:00:00Z",
        }

    monkeypatch.setattr(quilt_auth, "bootstrap_api_key", fake_bootstrap)

    rc = login_cmd.main(
        [
            "--catalog",
            "nightly.quilttest.com",
            "--username",
            "admin",
            "--password",
            "hunter2",
            "--key-name",
            "ci-key",
            "--expires-in-days",
            "365",
        ]
    )
    assert rc == 0
    assert bootstrap_calls[0]["url"] == "https://nightly.quilttest.com"
    assert bootstrap_calls[0]["user"] == "admin"
    assert bootstrap_calls[0]["expires_in_days"] == 365
    assert credentials.get("nightly.quilttest.com") == {
        "api_key": "qk_minted",
        "name": "ci-key",
        # The registry's expiresAt, as the shared store keeps it.
        "expires_at": "2027-05-04T00:00:00Z",
    }
    assert "(expires 2027-05-04)" in capsys.readouterr().err


def test_a_minted_key_the_store_refuses_is_reported(monkeypatch, capsys):
    monkeypatch.setattr(
        quilt_auth,
        "bootstrap_api_key",
        lambda *_a, **_k: {"secret": "qk_bad\n", "name": "n", "expires_at": None},
    )
    argv = ["--catalog", "nightly.quilttest.com", "--username", "u"]
    rc = login_cmd.main(argv + ["--password", "p", "--key-name", "laptop"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "Minted API key 'laptop'" in err and "could not store it" in err


@pytest.mark.parametrize("days", ["0", "-1", "366", "70000"])
def test_an_expiry_outside_the_range_is_refused_before_sign_in(
    monkeypatch, capsys, days
):
    def no_sign_in(*_args, **_kwargs):
        raise AssertionError("signed in")

    monkeypatch.setattr(quilt_auth, "bootstrap_api_key", no_sign_in)
    argv = ["--catalog", "nightly.quilttest.com", "--username", "u"]
    rc = login_cmd.main(argv + ["--password", "p", "--expires-in-days", days])
    assert rc == 2
    assert "between 1 and 365" in capsys.readouterr().err


def test_login_no_prompt_without_creds_errors(capsys):
    rc = login_cmd.main(["--catalog", "nightly.quilttest.com", "--no-prompt"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "--username" in err and "interactive TTY" in err


@pytest.mark.parametrize(
    "failure",
    [
        errors.CredentialsRejected("the registry rejected the credentials"),
        errors.RegistryFailure('{"error": "SSO is required for this catalog"}'),
    ],
)
def test_login_rejected_password_points_at_the_browser(monkeypatch, capsys, failure):
    """A refused password (as on an SSO-only catalog) suggests the browser flow."""

    def fake_bootstrap(*a, **kw):
        raise failure

    monkeypatch.setattr(quilt_auth, "bootstrap_api_key", fake_bootstrap)

    rc = login_cmd.main(
        [
            "--catalog",
            "nightly.quilttest.com",
            "--username",
            "admin",
            "--password",
            "x",
        ]
    )
    assert rc == 1
    err = capsys.readouterr().err
    assert str(failure) in err
    assert "browser auth flow" in err
    assert credentials.get("nightly.quilttest.com") is None  # not stored


def test_login_insecure_loopback_uses_http_url(monkeypatch):
    """--insecure on a literal loopback address uses http."""
    captured: list[tuple[str, bool]] = []

    def fake_bootstrap(catalog_url, **kw):
        captured.append((catalog_url, kw["insecure"]))
        return {"secret": "qk_local", "name": kw["name"], "expires_at": None}

    monkeypatch.setattr(quilt_auth, "bootstrap_api_key", fake_bootstrap)

    rc = login_cmd.main(
        [
            "--catalog",
            "127.0.0.1:3000",
            "--insecure",
            "--username",
            "admin",
            "--password",
            "x",
        ]
    )
    assert rc == 0
    assert captured == [("http://127.0.0.1:3000", True)]
    assert credentials.get("127.0.0.1:3000")["api_key"] == "qk_local"


@pytest.mark.parametrize("catalog", ["example.com", "localhost", "http://localhost"])
def test_login_insecure_refused_off_loopback(monkeypatch, capsys, catalog):
    monkeypatch.setattr(
        quilt_auth,
        "bootstrap_api_key",
        lambda *_a, **_kw: pytest.fail("an insecure catalog was contacted"),
    )
    rc = login_cmd.main(
        [
            "--catalog",
            catalog,
            "--insecure",
            "--username",
            "admin",
            "--password",
            "x",
        ]
    )
    assert rc == 2
    assert "127.0.0.1" in capsys.readouterr().err


def _browser(monkeypatch, module, code: str = "code_pasted") -> list[str]:
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    opened: list[str] = []

    def open_browser(url: str) -> bool:
        opened.append(url)
        return True

    monkeypatch.setattr(module.quilt_auth, "open_browser", open_browser)
    monkeypatch.setattr(
        module.quilt_auth,
        "browser_login_url",
        lambda _catalog_url, *, insecure: "https://nightly.quilttest.com/login",
    )
    monkeypatch.setattr("builtins.input", lambda *_a, **_kw: code)
    return opened


def test_login_browser_flow_default_on_tty(monkeypatch, capsys):
    """No --username, no --api-key, on a TTY: open browser and accept paste."""
    opened = _browser(monkeypatch, login_cmd)
    bootstrap_calls: list[dict] = []

    def fake_bootstrap(catalog_url, *, code, name, expires_in_days, insecure):
        bootstrap_calls.append({"url": catalog_url, "code": code})
        return {
            "secret": "qk_browser",
            "name": name,
            "expires_at": "2027-05-04T00:00:00Z",
        }

    monkeypatch.setattr(quilt_auth, "bootstrap_api_key_from_code", fake_bootstrap)

    rc = login_cmd.main(["--catalog", "nightly.quilttest.com"])
    assert rc == 0
    assert opened == ["https://nightly.quilttest.com/login"]
    assert bootstrap_calls == [
        {"url": "https://nightly.quilttest.com", "code": "code_pasted"}
    ]
    stored = credentials.get("nightly.quilttest.com")
    assert stored is not None
    assert stored["api_key"] == "qk_browser"


def test_api_key_command_prints_stored_secret_without_auth_flow(monkeypatch, capsys):
    credentials.store("nightly.quilttest.com", "qk_stored", name="stored")

    opened: list[str] = []
    monkeypatch.setattr(
        api_key_cmd.login_cmd.quilt_auth,
        "open_browser",
        lambda url: opened.append(url) or True,
    )

    rc = api_key_cmd.main(["--catalog", "nightly.quilttest.com"])

    assert rc == 0
    assert capsys.readouterr().out == "qk_stored\n"
    assert opened == []


@pytest.mark.parametrize("new", [True, False])
def test_api_key_command_mints_stores_and_prints(monkeypatch, capsys, new):
    if new:
        credentials.store("nightly.quilttest.com", "qk_old")
    _browser(monkeypatch, api_key_cmd.login_cmd)

    def fake_bootstrap(catalog_url, *, code, name, expires_in_days, insecure):
        assert catalog_url == "https://nightly.quilttest.com"
        assert code == "code_pasted"
        return {
            "secret": "qk_printed",
            "name": name,
            "expires_at": "2027-05-04T00:00:00Z",
        }

    monkeypatch.setattr(quilt_auth, "bootstrap_api_key_from_code", fake_bootstrap)

    argv = ["--catalog", "nightly.quilttest.com"] + (["--new"] if new else [])
    rc = api_key_cmd.main(argv)

    assert rc == 0
    assert "qk_printed" in capsys.readouterr().out
    stored = credentials.get("nightly.quilttest.com")
    assert stored is not None
    assert stored["api_key"] == "qk_printed"


def test_api_key_command_no_prompt_errors_without_stored_secret(capsys):
    rc = api_key_cmd.main(["--catalog", "nightly.quilttest.com", "--no-prompt"])

    assert rc == 1
    assert "no stored API key" in capsys.readouterr().err


def test_login_no_browser_falls_back_to_username_prompt(monkeypatch, capsys):
    """--no-browser on a TTY without --username: prompt for U/P instead."""
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    inputs = iter(["admin"])
    monkeypatch.setattr("builtins.input", lambda *_a, **_kw: next(inputs))
    monkeypatch.setattr(login_cmd.getpass, "getpass", lambda *_a, **_kw: "hunter2")

    captured: list[dict] = []

    def fake_bootstrap(catalog_url, *, username, password, name, expires_in_days, **_):
        captured.append({"user": username, "password": password})
        return {"secret": "qk_up", "name": name, "expires_at": None}

    monkeypatch.setattr(quilt_auth, "bootstrap_api_key", fake_bootstrap)

    rc = login_cmd.main(["--catalog", "nightly.quilttest.com", "--no-browser"])
    assert rc == 0
    assert captured == [{"user": "admin", "password": "hunter2"}]


def test_login_uses_env_password_without_storing(monkeypatch, capsys):
    """CI can mint a key without exposing argv or touching credential storage."""
    bootstrap_calls: list[dict] = []

    def fake_bootstrap(catalog_url, *, username, password, name, expires_in_days, **_):
        bootstrap_calls.append({"username": username, "password": password})
        return {
            "secret": "qk_ephemeral",
            "name": name,
            "expires_at": "2027-05-04T00:00:00Z",
        }

    monkeypatch.setenv("QUILTX_PASSWORD", "env-secret")
    monkeypatch.setattr(quilt_auth, "bootstrap_api_key", fake_bootstrap)
    monkeypatch.setattr(
        credentials,
        "store",
        lambda *_a, **_kw: pytest.fail("--no-store touched credential storage"),
    )

    rc = login_cmd.main(
        [
            "--catalog",
            "nightly.quilttest.com",
            "--username",
            "admin",
            "--no-prompt",
            "--no-store",
        ]
    )

    captured = capsys.readouterr()
    assert rc == 0
    assert bootstrap_calls == [{"username": "admin", "password": "env-secret"}]
    assert captured.out == "qk_ephemeral\n"
    assert "not stored" in captured.err
    assert "qk_ephemeral" not in captured.err


def test_login_password_stdin_overrides_environment(monkeypatch, capsys):
    from io import StringIO

    received_passwords: list[str] = []

    def fake_bootstrap(catalog_url, *, username, password, name, expires_in_days, **_):
        received_passwords.append(password)
        return {"secret": "qk_stdin", "name": name, "expires_at": None}

    monkeypatch.setenv("QUILTX_PASSWORD", "env-secret")
    monkeypatch.setattr("sys.stdin", StringIO("stdin secret\n"))
    monkeypatch.setattr(quilt_auth, "bootstrap_api_key", fake_bootstrap)

    rc = login_cmd.main(
        [
            "--catalog",
            "nightly.quilttest.com",
            "--username",
            "admin",
            "--password-stdin",
            "--no-store",
        ]
    )

    assert rc == 0
    assert received_passwords == ["stdin secret"]
    assert capsys.readouterr().out == "qk_stdin\n"


def test_login_password_stdin_rejects_empty_input(monkeypatch, capsys):
    from io import StringIO

    monkeypatch.setattr("sys.stdin", StringIO(""))

    rc = login_cmd.main(
        [
            "--catalog",
            "nightly.quilttest.com",
            "--username",
            "admin",
            "--password-stdin",
            "--no-store",
        ]
    )

    assert rc == 2
    assert "No password was provided on stdin" in capsys.readouterr().err


def test_login_password_option_requires_username(capsys):
    rc = login_cmd.main(
        [
            "--catalog",
            "nightly.quilttest.com",
            "--password-stdin",
            "--no-store",
        ]
    )

    assert rc == 2
    assert "--username is required" in capsys.readouterr().err


def test_login_api_key_no_store_validates_without_persisting(monkeypatch, capsys):
    validated: list[tuple[str, str]] = []
    monkeypatch.setattr(
        quilt_auth,
        "validate_api_key",
        lambda url, key, *, insecure: validated.append((url, key)),
    )
    monkeypatch.setattr(
        credentials,
        "store",
        lambda *_a, **_kw: pytest.fail("--no-store touched credential storage"),
    )

    rc = login_cmd.main(
        [
            "--catalog",
            "nightly.quilttest.com",
            "--api-key",
            "qk_existing",
            "--no-store",
        ]
    )

    captured = capsys.readouterr()
    assert rc == 0
    assert validated == [("https://nightly.quilttest.com", "qk_existing")]
    assert captured.out == "qk_existing\n"
    assert "not stored" in captured.err


def test_login_rejects_api_key_with_password_option(monkeypatch, capsys):
    monkeypatch.setattr(
        quilt_auth,
        "validate_api_key",
        lambda *_a, **_kw: pytest.fail("conflicting inputs reached validation"),
    )

    rc = login_cmd.main(
        [
            "--catalog",
            "nightly.quilttest.com",
            "--api-key",
            "qk_existing",
            "--password-stdin",
        ]
    )

    assert rc == 2
    assert "cannot be combined" in capsys.readouterr().err


def test_login_password_stdin_announces_interactive_read(monkeypatch, capsys):
    from io import StringIO

    stdin = StringIO("stdin-secret\n")
    monkeypatch.setattr(stdin, "isatty", lambda: True)
    monkeypatch.setattr("sys.stdin", stdin)
    monkeypatch.setattr(
        quilt_auth,
        "bootstrap_api_key",
        lambda catalog_url, **kwargs: {
            "secret": "qk_stdin",
            "name": kwargs["name"],
            "expires_at": None,
        },
    )

    rc = login_cmd.main(
        [
            "--catalog",
            "nightly.quilttest.com",
            "--username",
            "admin",
            "--password-stdin",
            "--no-store",
        ]
    )

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out == "qk_stdin\n"
    assert "Reading password from stdin" in captured.err


def test_login_rejects_empty_env_password(monkeypatch, capsys):
    monkeypatch.setenv("QUILTX_PASSWORD", "")
    monkeypatch.setattr(
        quilt_auth,
        "bootstrap_api_key",
        lambda *_a, **_kw: pytest.fail("empty password reached bootstrap"),
    )

    rc = login_cmd.main(
        [
            "--catalog",
            "nightly.quilttest.com",
            "--username",
            "admin",
            "--no-prompt",
            "--no-store",
        ]
    )

    assert rc == 2
    assert "QUILTX_PASSWORD is set but empty" in capsys.readouterr().err
