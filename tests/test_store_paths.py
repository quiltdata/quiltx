"""Where the store lives, and that the CLI needs the compiled core.

The store's directory must be quiltx's own, so the path tests set
``XDG_DATA_HOME`` and ``HOME`` to every combination that changes the answer
and compare with ``platformdirs.user_data_path("quiltx")`` on the
machine running the test, so each CI platform checks its own branch. The last
section checks that the CLI path refuses to run without the core.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Callable

import platformdirs
import pytest

from quiltx.auth import _native
from quiltx.auth.errors import CredentialStoreError

POSIX = sys.platform != "win32"

Outcome = tuple[str, ...]


def outcome(fn: Callable[[], str | Path]) -> Outcome:
    try:
        return ("ok", str(Path(fn())))
    except Exception as exc:  # the type and message are the contract
        return ("error", type(exc).__name__, str(exc))


def quiltx_data_home() -> Outcome:
    return outcome(lambda: platformdirs.user_data_path("quiltx"))


def core_data_home() -> Outcome:
    return outcome(_native.user_data_dir)


# ---------------------------------------------------------------------------
# Store paths
# ---------------------------------------------------------------------------


def test_the_store_is_in_quiltxs_data_directory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("QUILT_AUTH_DIR", raising=False)
    assert core_data_home() == quiltx_data_home()
    assert _native.store_dir() == Path(platformdirs.user_data_path("quiltx"))


@pytest.mark.parametrize("value", ["", None])
def test_an_empty_auth_dir_is_unset(monkeypatch: pytest.MonkeyPatch, value) -> None:
    if value is None:
        monkeypatch.delenv("QUILT_AUTH_DIR", raising=False)
    else:
        monkeypatch.setenv("QUILT_AUTH_DIR", value)
    assert _native.store_dir() == Path(platformdirs.user_data_path("quiltx"))


def test_quilt_auth_dir_moves_the_store(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("QUILT_AUTH_DIR", str(tmp_path))
    assert _native.store_dir() == tmp_path
    assert core_data_home() == quiltx_data_home()


@pytest.mark.parametrize("value", ["relative/dir", ".", "..", "   "])
def test_relative_auth_dir_is_rejected(monkeypatch, value) -> None:
    monkeypatch.setenv("QUILT_AUTH_DIR", value)
    with pytest.raises(
        CredentialStoreError, match="QUILT_AUTH_DIR must be an absolute path"
    ):
        _native.store_dir()


XDG = [
    None,
    "",
    "   ",
    "\t",
    "/data",
    "/data/",
    "/a//b/./c/",
    "rel",
    ".",
    "//two",
    "///three",
    "/a/../b",
    "/sp ace",
    "/ünï",
]
HOMES = [None, "", "/", "/home/u", "/home/u/", "/home/u///", "rel", "/Users/u"]


def platformdirs_version() -> tuple[int, ...]:
    return tuple(int(part) for part in platformdirs.__version__.split(".")[:3])


def platformdirs_differs(xdg: str | None, home: str | None) -> str | None:
    """Why an older platformdirs would answer differently from the core, if it would.

    quilt-auth follows platformdirs 4.14. Older releases treated these inputs
    differently, and quiltx does not pin the version.
    """
    version = platformdirs_version()
    xdg_used = xdg is not None and xdg.startswith("/")
    if xdg_used and sys.platform == "darwin" and version < (4, 6):
        return "macOS ignored XDG_DATA_HOME before platformdirs 4.6"
    if xdg in ("rel", ".") and version < (4, 12):
        return "a relative XDG_DATA_HOME was used as is before platformdirs 4.12"
    if not xdg_used and home == "" and version < (4, 12):
        return "an empty HOME was used verbatim before platformdirs 4.12"
    if not xdg_used and home == "rel" and version < (4, 14):
        return "a relative HOME was used as is before platformdirs 4.14"
    return None


@pytest.mark.skipif(
    not POSIX, reason="XDG_DATA_HOME and HOME do not move the Windows path"
)
@pytest.mark.parametrize("home", HOMES)
@pytest.mark.parametrize("xdg", XDG)
def test_paths_follow_xdg_and_home(monkeypatch: pytest.MonkeyPatch, xdg, home) -> None:
    reason = platformdirs_differs(xdg, home)
    if reason:
        pytest.skip(reason)
    for name, value in (("XDG_DATA_HOME", xdg), ("HOME", home)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    assert core_data_home() == quiltx_data_home()


@pytest.mark.skipif(not POSIX, reason="needs a POSIX environment")
def test_paths_without_a_home_use_the_passwd_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.delenv("HOME", raising=False)
    assert core_data_home() == quiltx_data_home()


# ---------------------------------------------------------------------------
# The core is required
# ---------------------------------------------------------------------------


def run_python(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=120
    )


@pytest.mark.parametrize(
    "module",
    [
        "quiltx.cli",
        "quiltx.identity",
        "quiltx.stack",
        "quiltx.auth.store",
        "quiltx.auth.registry",
        "quiltx.auth.session",
        "quiltx.auth.resolve",
    ],
)
def test_the_cli_path_needs_the_core(module: str) -> None:
    # `sys.modules[name] = None` makes `import name` raise ImportError.
    blocked = run_python(
        f"import sys; sys.modules['quiltx._core'] = None; import {module}"
    )
    assert blocked.returncode != 0
    assert "quiltx's compiled core (quiltx._core) is missing" in blocked.stderr
    assert run_python(f"import {module}").returncode == 0
