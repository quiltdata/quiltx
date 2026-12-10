"""Tests for quiltx.identity: the identity a catalog's key is stored under."""

from __future__ import annotations

import pytest

from quiltx.identity import build_catalog_url, is_loopback, normalize_dns


@pytest.mark.parametrize(
    "value",
    [
        "customer-acme.quilt.example",
        "https://customer-acme.quilt.example",
        "https://customer-acme.quilt.example/",
        "https://customer-acme.quilt.example/some/path?x=1",
        "HTTPS://Customer-Acme.Quilt.Example",
        "customer-acme.quilt.example:443",
    ],
)
def test_a_catalog_is_its_lowercase_host(value: str) -> None:
    assert normalize_dns(value) == "customer-acme.quilt.example"


def test_a_non_default_port_is_part_of_the_identity() -> None:
    assert normalize_dns("https://quilt.example:8443/") == "quilt.example:8443"


def test_plain_http_is_refused_without_insecure() -> None:
    with pytest.raises(ValueError, match="https"):
        normalize_dns("http://127.0.0.1:3000")


@pytest.mark.parametrize("value", ["", "   ", "https://", "quilt .example"])
def test_text_naming_no_catalog_is_refused(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_dns(value)


@pytest.mark.parametrize(
    "value, identity",
    [
        ("http://127.0.0.1:3000", "127.0.0.1:3000"),
        ("http://127.4.5.6", "127.4.5.6"),
        ("http://[::1]:8080/", "[::1]:8080"),
    ],
)
def test_insecure_admits_http_to_literal_loopback(value: str, identity: str) -> None:
    assert normalize_dns(value, insecure=True) == identity
    assert build_catalog_url(identity, insecure=True) == value.rstrip("/")


def test_insecure_refuses_localhost_naming_the_literal_address() -> None:
    with pytest.raises(ValueError, match="127.0.0.1"):
        normalize_dns("http://localhost:3000", insecure=True)


@pytest.mark.parametrize("value", ["http://10.0.0.5", "http://example.com"])
def test_insecure_refuses_http_off_loopback(value: str) -> None:
    with pytest.raises(ValueError, match="127.0.0.0/8"):
        normalize_dns(value, insecure=True)


@pytest.mark.parametrize(
    "value", ["localhost", "localhost:3000", "https://localhost", "example.com"]
)
def test_insecure_is_refused_for_any_other_catalog(value: str) -> None:
    with pytest.raises(ValueError, match="only for a literal loopback.*127.0.0.1"):
        normalize_dns(value, insecure=True)


def test_insecure_accepts_a_bare_loopback_address() -> None:
    assert normalize_dns("127.0.0.1:3000", insecure=True) == "127.0.0.1:3000"


def test_every_refusal_is_a_value_error(monkeypatch) -> None:
    from quiltx.auth import _native, errors

    def refuse(*_args, **_kwargs):
        raise errors.InvalidRegistryEndpoint("not a catalog endpoint")

    monkeypatch.setattr(_native, "catalog_identity", refuse)
    with pytest.raises(ValueError, match="not a catalog endpoint"):
        normalize_dns("example.com")


def test_is_loopback() -> None:
    assert is_loopback("127.0.0.1:3000") is True
    assert is_loopback("[::1]") is True
    assert is_loopback("localhost") is False
    assert is_loopback("example.com") is False


def test_catalog_url_is_https_unless_insecure_loopback() -> None:
    assert build_catalog_url("example.com") == "https://example.com"
    assert build_catalog_url("example.com", insecure=True) == "https://example.com"
    assert build_catalog_url("127.0.0.1:3000") == "https://127.0.0.1:3000"
