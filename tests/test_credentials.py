"""Tests for quiltx.auth.store: the key store QuiltX shares with Quilt's clients.

The autouse ``isolated_key_store`` fixture points ``QUILT_AUTH_DIR`` at an
empty directory and leaves the store without a keyring; tests that want one
inject it.
"""

from __future__ import annotations

import functools
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from quiltx import auth
from quiltx.auth import errors
from quiltx.auth import store as credentials
from quiltx.stack import Catalog

DNS = "nightly.quilttest.com"
# Taken at import, before the autouse fixture replaces it.
_REAL_BACKEND = credentials.keyring_backend


class MemoryKeyring:
    """A keyring in the shape quilt-auth calls."""

    def __init__(self) -> None:
        self.entries: dict[tuple[str, str], str] = {}

    def get(self, service: str, account: str) -> str | None:
        return self.entries.get((service, account))

    def set(self, service: str, account: str, secret: str) -> None:
        self.entries[(service, account)] = secret

    def delete(self, service: str, account: str) -> None:
        self.entries.pop((service, account), None)


@pytest.fixture
def keyring(monkeypatch) -> MemoryKeyring:
    memory = MemoryKeyring()
    monkeypatch.setattr(credentials, "keyring_backend", lambda: memory)
    return memory


def store_file(name: str = "credentials.json") -> Path:
    return credentials.store_dir() / name


# ---------------------------------------------------------------------------
# Where the store is
# ---------------------------------------------------------------------------


def test_quilt_auth_dir_is_the_store(tmp_path, monkeypatch):
    monkeypatch.setenv("QUILT_AUTH_DIR", str(tmp_path))
    credentials.store(DNS, "qk_abc")
    assert (tmp_path / "credentials.json").is_file()


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="XDG_DATA_HOME is Linux-only"
)
def test_a_key_saved_by_an_earlier_release_is_read(tmp_path, monkeypatch):
    # The store is where quiltx has always kept its keys, so a key an earlier
    # release saved there, with its expiry in Unix seconds, still works.
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    old = tmp_path / "quiltx"
    old.mkdir()
    (old / "credentials.json").write_text(
        json.dumps({DNS: {"api_key": "qk_old", "name": "ci", "expires_at": 1798761600}})
    )
    monkeypatch.delenv("QUILT_AUTH_DIR")
    assert credentials.store_dir() == old
    expected = {
        "api_key": "qk_old",
        "name": "ci",
        "expires_at": "2027-01-01T00:00:00Z",
    }
    assert credentials.get(DNS) == expected
    assert credentials.catalog_list() == [(DNS, expected)]


# ---------------------------------------------------------------------------
# The owner-only file, without a keyring
# ---------------------------------------------------------------------------


def test_file_round_trip_with_metadata():
    assert credentials.get(DNS) is None
    credentials.store(DNS, "qk_abc", name="laptop", expires_at="2027-05-04T00:00:00Z")
    assert credentials.get(DNS) == {
        "api_key": "qk_abc",
        "name": "laptop",
        "expires_at": "2027-05-04T00:00:00Z",
    }
    assert credentials.has_credentials(DNS)
    on_disk = json.loads(store_file().read_text())
    assert on_disk == {
        DNS: {
            "api_key": "qk_abc",
            "name": "laptop",
            "expires_at": "2027-05-04T00:00:00Z",
        }
    }


@pytest.mark.parametrize(
    "bad", ["not-a-key", " ", "", " qk_abc", "qk_abc\n", "qk_ab cd"]
)
def test_only_a_qk_key_is_saved(bad):
    with pytest.raises(errors.InvalidInput, match="qk_"):
        credentials.store(DNS, bad)
    assert credentials.catalog_list() == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_the_file_is_owner_only():
    credentials.store(DNS, "qk_abc")
    assert store_file().stat().st_mode & 0o777 == 0o600
    assert store_file().parent.stat().st_mode & 0o777 == 0o700


def test_the_first_file_write_warns_once(monkeypatch, capfd):
    monkeypatch.setattr(credentials, "_FILE_FALLBACK_WARNED", False)
    credentials.store(DNS, "qk_a")
    credentials.store("other.example.com", "qk_b")
    err = capfd.readouterr().err
    assert err.count("No system keyring backend found") == 1
    assert str(store_file()) in err


def test_delete_is_idempotent():
    credentials.store(DNS, "qk_abc")
    credentials.delete(DNS)
    credentials.delete(DNS)
    assert credentials.get(DNS) is None


def test_list_is_sorted_and_never_holds_more_than_the_entries():
    credentials.store("b.example.com", "qk_b", name="b")
    credentials.store("a.example.com", "qk_a")
    assert credentials.catalog_list() == [
        ("a.example.com", {"api_key": "qk_a", "name": None, "expires_at": None}),
        ("b.example.com", {"api_key": "qk_b", "name": "b", "expires_at": None}),
    ]


def test_catalogs_on_two_local_ports_keep_two_keys():
    credentials.store("127.0.0.1:3000", "qk_one")
    credentials.store("127.0.0.1:3001", "qk_two")
    assert credentials.get("127.0.0.1:3000")["api_key"] == "qk_one"
    assert credentials.get("127.0.0.1:3001")["api_key"] == "qk_two"


def test_a_malformed_file_is_an_error_and_is_not_overwritten():
    store_file().parent.mkdir(parents=True, exist_ok=True)
    store_file().write_text("{not json")
    for action in (
        lambda: credentials.get(DNS),
        lambda: credentials.store(DNS, "qk_x"),
        lambda: credentials.delete(DNS),
    ):
        with pytest.raises(errors.CredentialStoreError):
            action()
    assert store_file().read_text() == "{not json"


def test_public_aliases_match_internal_names():
    assert credentials.set is credentials.store
    assert credentials.list is credentials.catalog_list


# ---------------------------------------------------------------------------
# The keyring, when there is one
# ---------------------------------------------------------------------------


def test_the_keyring_is_preferred(keyring):
    credentials.store(DNS, "qk_abc", name="laptop")
    assert json.loads(keyring.entries[("quiltx", DNS)]) == {
        "api_key": "qk_abc",
        "name": "laptop",
        "expires_at": None,
    }
    assert json.loads(store_file("credentials_index.json").read_text()) == [DNS]
    assert not store_file().exists() or DNS not in json.loads(store_file().read_text())
    assert credentials.get(DNS)["api_key"] == "qk_abc"


def test_a_keyring_save_drops_the_file_copy(monkeypatch, keyring):
    monkeypatch.setattr(credentials, "keyring_backend", lambda: None)
    credentials.store(DNS, "qk_file")
    monkeypatch.setattr(credentials, "keyring_backend", lambda: keyring)
    credentials.store(DNS, "qk_keyring")
    assert DNS not in json.loads(store_file().read_text())
    assert credentials.get(DNS)["api_key"] == "qk_keyring"


def test_a_keyring_key_out_of_reach_is_an_error(monkeypatch, keyring):
    credentials.store(DNS, "qk_abc")
    monkeypatch.setattr(credentials, "keyring_backend", lambda: None)
    with pytest.raises(errors.CredentialStoreError, match="no keyring is available"):
        credentials.get(DNS)
    # Listed all the same, and shown as unreadable.
    assert credentials.catalog_list() == [(DNS, None)]
    assert credentials.has_credentials(DNS)
    assert not credentials.has_credentials("other.example.com")


def test_commands_report_a_keyring_key_out_of_reach(monkeypatch, keyring, capsys):
    from quiltx.auth import registry
    from quiltx.tools.catalog import api_key, forget, login

    credentials.store(DNS, "qk_abc")
    monkeypatch.setattr(credentials, "keyring_backend", lambda: None)
    monkeypatch.setattr(
        registry,
        "bootstrap_api_key",
        lambda *_a, **_k: {"secret": "qk_new", "name": "n", "expires_at": None},
    )
    monkeypatch.setattr(registry, "validate_api_key", lambda *_a, **_k: None)
    argv = ["--catalog", DNS, "--username", "u", "--password", "p"]

    assert forget.main([DNS]) == 1
    assert api_key.main(["--catalog", DNS]) == 1
    assert login.main(argv + ["--key-name", "laptop"]) == 1
    assert login.main(["--catalog", DNS, "--api-key", "qk_pasted"]) == 1
    err = capsys.readouterr().err
    assert err.count("no keyring is available") == 4
    assert "Minted API key 'laptop'" in err and "qk_new" not in err


def test_keyring_failures_are_store_errors(monkeypatch, keyring):
    def boom(*_args):
        raise RuntimeError("keyring is on fire")

    monkeypatch.setattr(keyring, "get", boom)
    monkeypatch.setattr(keyring, "set", boom)
    with pytest.raises(errors.CredentialStoreError, match="keyring is on fire"):
        credentials.get(DNS)
    with pytest.raises(errors.CredentialStoreError, match="keyring is on fire"):
        credentials.store(DNS, "qk_x")


def use_real_keyring_package(monkeypatch) -> None:
    """Undo the autouse fixture's "no keyring", keeping its temporary store."""
    monkeypatch.setattr(
        credentials, "keyring_backend", functools.lru_cache(_REAL_BACKEND.__wrapped__)
    )


def test_the_keyring_package_adapter(monkeypatch):
    import keyring
    from keyring.backend import KeyringBackend
    from keyring.errors import PasswordDeleteError

    class Memory(KeyringBackend):
        priority = 1
        entries: dict[tuple[str, str], str] = {}

        def get_password(self, service, username):
            return self.entries.get((service, username))

        def set_password(self, service, username, password):
            self.entries[(service, username)] = password

        def delete_password(self, service, username):
            if self.entries.pop((service, username), None) is None:
                raise PasswordDeleteError("missing")

    previous = keyring.get_keyring()
    use_real_keyring_package(monkeypatch)
    try:
        keyring.set_keyring(Memory())
        credentials.store(DNS, "qk_abc")
        assert ("quiltx", DNS) in Memory.entries
        assert credentials.get(DNS)["api_key"] == "qk_abc"
        credentials.delete(DNS)
        assert Memory.entries == {}
        # An indexed key whose keyring entry is already gone still removes.
        credentials.store(DNS, "qk_abc")
        Memory.entries.clear()
        credentials.delete(DNS)
        assert credentials.catalog_list() == []
    finally:
        keyring.set_keyring(previous)


def test_a_fail_backend_means_the_file(monkeypatch):
    import keyring
    from keyring.backends.fail import Keyring as FailKeyring

    previous = keyring.get_keyring()
    use_real_keyring_package(monkeypatch)
    try:
        keyring.set_keyring(FailKeyring())
        assert credentials.keyring_backend() is None
        credentials.store(DNS, "qk_x")
        assert DNS in json.loads(store_file().read_text())
    finally:
        keyring.set_keyring(previous)


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------


def test_concurrent_writers_lose_no_key():
    script = (
        "import sys\n"
        "from quiltx.auth import store\n"
        "store.keyring_backend = lambda: None\n"
        "store._FILE_FALLBACK_WARNED = True\n"
        "for i in range(10):\n"
        "    store.store(f'w{sys.argv[1]}-{i}.example.com', f'qk_{sys.argv[1]}_{i}')\n"
    )
    env = {**os.environ, "QUILT_AUTH_DIR": str(credentials.store_dir())}
    writers = [
        subprocess.Popen([sys.executable, "-c", script, str(n)], env=env)
        for n in range(6)
    ]
    assert [w.wait(timeout=120) for w in writers] == [0] * 6
    listed = dict(credentials.catalog_list())
    assert len(listed) == 60
    assert listed["w3-7.example.com"]["api_key"] == "qk_3_7"


def test_only_an_explicit_save_writes(monkeypatch, accepting_registry):
    # Resolving and using a key never stores it.
    monkeypatch.setenv("QUILT_API_KEY", "qk_env")
    monkeypatch.setenv("QUILT_REGISTRY_URL", "https://registry.example.com")
    made = Catalog(catalog_name=DNS, catalog_url=f"https://{DNS}", source="flag")
    object.__setattr__(made, "_registry_url", "https://registry.example.com")
    auth.resolve_cli(made, SimpleNamespace(api_key="qk_flag", no_prompt=True))
    auth.resolve_api(made)
    made.key_context(SimpleNamespace(api_key="qk_flag", no_prompt=True))
    assert credentials.catalog_list() == []
    assert not store_file().exists()


# ---------------------------------------------------------------------------
# Expiry
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value, epoch",
    [
        ("2027-05-04T00:00:00Z", 1809388800),
        ("2027-05-04T00:00:00+00:00", 1809388800),
        ("2027-05-04T00:00:00", 1809388800),
        ("soon", None),
        ("", None),
        (None, None),
        (1809388800, None),
    ],
)
def test_expiry_epoch(value, epoch):
    assert credentials.expiry_epoch(value) == epoch
