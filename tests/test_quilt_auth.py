"""Registry protocol, transport and vended credentials, against a loopback
catalog and registry (``fake_registry``)."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from quiltx.auth import _native, errors, session
from quiltx.auth import registry as quilt_auth

KEY = "qk_Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4"
VEND = "/api/auth/get_credentials"


def _in(seconds: int) -> str:
    when = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=seconds)
    return when.isoformat(timespec="seconds")


def _context(fake_registry, key: str = KEY) -> _native.KeyContext:
    return _native.KeyContext(fake_registry.url, key, insecure=True)


# --- discovery and endpoint binding -----------------------------------------


@pytest.mark.parametrize(
    "registry", ["http://127.0.0.2:8080/prefix", "http://127.0.0.2:8080"]
)
def test_the_registry_is_the_one_config_json_names(fake_registry, registry) -> None:
    # quilt3 appends "/graphql", so a bare origin gains no trailing slash.
    fake_registry.answer("GET", "/config.json", body={"registryUrl": registry})
    assert quilt_auth.resolve_registry_url(fake_registry.url, insecure=True) == registry
    assert fake_registry.requests[0]["headers"].get("Authorization") is None


@pytest.mark.parametrize(
    "status, body, error",
    [
        (200, {}, errors.InvalidRegistryEndpoint),
        (200, {"registryUrl": ""}, errors.InvalidRegistryEndpoint),
        (404, {}, errors.InvalidRegistryEndpoint),
        # A catalog that is down is a failure to retry, not a bad endpoint.
        (500, {}, errors.RegistryFailure),
    ],
)
def test_failed_discovery_is_an_error_not_a_fallback(
    fake_registry, status, body, error
) -> None:
    fake_registry.answer("GET", "/config.json", status=status, body=body)
    with pytest.raises(error):
        quilt_auth.resolve_registry_url(fake_registry.url, insecure=True)


def test_a_redirected_discovery_is_refused_unfollowed(fake_registry) -> None:
    fake_registry.answer(
        "GET", "/config.json", status=302, headers={"Location": "/elsewhere"}
    )
    with pytest.raises(errors.InvalidRegistryEndpoint, match="redirect"):
        quilt_auth.resolve_registry_url(fake_registry.url, insecure=True)
    assert [r["path"] for r in fake_registry.requests] == ["/config.json"]


def test_plain_http_needs_the_opt_in(fake_registry) -> None:
    with pytest.raises(errors.InvalidInput, match="https"):
        quilt_auth.resolve_registry_url(fake_registry.url)
    assert fake_registry.requests == []


def test_localhost_is_refused_naming_the_literal_address() -> None:
    with pytest.raises(errors.InvalidInput, match="127.0.0.1"):
        quilt_auth.resolve_registry_url("http://localhost:3000", insecure=True)


def test_a_registry_on_another_host_must_be_loopback_too(fake_registry) -> None:
    fake_registry.answer(
        "GET", "/config.json", body={"registryUrl": "http://registry.example.com"}
    )
    with pytest.raises(errors.InvalidRegistryEndpoint, match="127.0.0.0/8"):
        quilt_auth.resolve_registry_url(fake_registry.url, insecure=True)


# --- sign-in, minting and validation ----------------------------------------


def _created(secret: str) -> dict:
    return {
        "data": {
            "apiKeyCreate": {
                "__typename": "APIKeyCreated",
                "apiKey": {
                    "id": "ak",
                    "name": "n",
                    "expiresAt": "2027-05-04T00:00:00Z",
                },
                "secret": secret,
            }
        }
    }


def test_password_sign_in_mints_a_key_with_the_access_token(fake_registry) -> None:
    fake_registry.answer("POST", "/api/login", body={"access_token": "at-xyz"})
    fake_registry.answer("POST", "/graphql", body=_created("qk_minted"))
    out = quilt_auth.bootstrap_api_key(
        fake_registry.url,
        username="admin",
        password="hunter2",
        name="n",
        expires_in_days=90,
        insecure=True,
    )
    assert out == {
        "secret": "qk_minted",
        "name": "n",
        "expires_at": "2027-05-04T00:00:00Z",
    }
    login, mint = fake_registry.requests[1:]
    assert json.loads(login["body"]) == {"username": "admin", "password": "hunter2"}
    assert mint["headers"]["Authorization"] == "Bearer at-xyz"
    assert json.loads(mint["body"])["variables"] == {
        "input": {"name": "n", "expiresInDays": 90}
    }


def test_a_rejected_password_is_credentials_rejected(fake_registry) -> None:
    fake_registry.answer("POST", "/api/login", status=401, body={"message": "SSO"})
    with pytest.raises(errors.CredentialsRejected):
        quilt_auth.bootstrap_api_key(
            fake_registry.url,
            username="admin",
            password="hunter2",
            name="n",
            expires_in_days=90,
            insecure=True,
        )


def test_a_refused_mint_is_invalid_input(fake_registry) -> None:
    fake_registry.answer("POST", "/api/login", body={"access_token": "at"})
    fake_registry.answer(
        "POST",
        "/graphql",
        body={"data": {"apiKeyCreate": {"__typename": "InvalidInput", "errors": []}}},
    )
    with pytest.raises(errors.InvalidInput, match="apiKeyCreate"):
        quilt_auth.bootstrap_api_key(
            fake_registry.url,
            username="a",
            password="b",
            name="dup",
            expires_in_days=90,
            insecure=True,
        )


def test_a_browser_code_is_redeemed_then_minted(fake_registry) -> None:
    fake_registry.answer("POST", "/api/token", body={"access_token": "at-code"})
    fake_registry.answer("POST", "/graphql", body=_created("qk_from_code"))
    out = quilt_auth.bootstrap_api_key_from_code(
        fake_registry.url, code="pasted", name="n", expires_in_days=30, insecure=True
    )
    assert out["secret"] == "qk_from_code"
    (redeemed,) = [r for r in fake_registry.requests if r["path"] == "/api/token"]
    # The page's code is the registry's refresh token, sent as a form field.
    assert redeemed["body"] == b"refresh_token=pasted"
    assert redeemed["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert fake_registry.requests[-1]["headers"]["Authorization"] == "Bearer at-code"


def test_validation_sends_the_key_to_the_registry_only(fake_registry) -> None:
    fake_registry.answer("POST", "/graphql", body={"data": {"me": {"name": "u"}}})
    quilt_auth.validate_api_key(fake_registry.url, KEY, insecure=True)
    assert fake_registry.bearers("/config.json") == [None]
    assert fake_registry.bearers("/graphql") == [f"Bearer {KEY}"]


def test_a_rejected_key_fails_validation(fake_registry) -> None:
    fake_registry.answer("POST", "/graphql", status=401, body={})
    with pytest.raises(errors.ApiKeyRejected):
        quilt_auth.validate_api_key(fake_registry.url, KEY, insecure=True)


# --- vending ------------------------------------------------------------------


@pytest.mark.parametrize(
    "status, body, error",
    [
        (401, {"message": "Invalid or expired API key"}, errors.ApiKeyRejected),
        (400, {"error_code": "NoRole", "message": "no role"}, errors.NoRole),
        (500, {"error_code": "AWSError"}, errors.RegistryFailure),
        (200, {"AccessKeyId": "k"}, errors.InvalidRegistryResponse),
        (200, b"<html>", errors.InvalidRegistryResponse),
    ],
)
def test_vend_failures_are_typed(fake_registry, status, body, error) -> None:
    fake_registry.answer("GET", VEND, status=status, body=body)
    with pytest.raises(error) as raised:
        _native.vend(_context(fake_registry))
    assert KEY not in str(raised.value)


def test_an_unreachable_registry_is_typed() -> None:
    context = _native.KeyContext("http://127.0.0.1:9", KEY, insecure=True)
    with pytest.raises(errors.RegistryUnreachable):
        _native.vend(context)


def test_a_cut_answer_is_unreachable_and_requests_time_out(monkeypatch) -> None:
    import http.client

    from quiltx.auth import transport

    timeouts: list[object] = []

    class CutOpener:
        def open(self, request, timeout=None):
            timeouts.append(timeout)
            raise http.client.IncompleteRead(b"partial")

    monkeypatch.setattr(transport, "_opener", CutOpener)
    with pytest.raises(errors.RegistryUnreachable):
        _native.vend(_native.KeyContext("http://127.0.0.1:9", KEY, insecure=True))
    assert timeouts == [transport.TIMEOUT_SECONDS]


def test_a_redirected_vend_is_refused_and_not_followed(fake_registry) -> None:
    fake_registry.answer(
        "GET", VEND, status=307, headers={"Location": "/stolen"}, body={}
    )
    with pytest.raises(errors.InvalidRegistryResponse, match="redirect"):
        _native.vend(_context(fake_registry))
    assert "/stolen" not in [r["path"] for r in fake_registry.requests]


def test_a_redirect_is_answered_with_its_location_unfollowed(fake_registry) -> None:
    from quiltx.auth import transport

    fake_registry.answer("GET", "/login", status=302, headers={"Location": "/code"})
    answer = transport.execute("GET", f"{fake_registry.url}/login", [], None)
    assert isinstance(answer, tuple)
    assert (answer[0], answer[2]) == (302, "/code")
    assert [r["path"] for r in fake_registry.requests] == ["/login"]


def test_two_keys_for_one_registry_each_send_their_own(fake_registry) -> None:
    fake_registry.answer("GET", VEND, body=fake_registry.vend_body("ASIA1", _in(3600)))
    _native.vend(_context(fake_registry, "qk_first"))
    _native.vend(_context(fake_registry, "qk_second"))
    assert fake_registry.bearers(VEND) == ["Bearer qk_first", "Bearer qk_second"]


def test_a_context_never_shows_its_key(fake_registry) -> None:
    assert KEY not in repr(_context(fake_registry))


def test_a_key_without_the_qk_prefix_is_refused_unsent(fake_registry) -> None:
    with pytest.raises(errors.InvalidInput):
        _native.KeyContext(fake_registry.url, "not-a-key", insecure=True)


# --- the botocore provider ----------------------------------------------------


@pytest.fixture
def ambient_aws(monkeypatch, tmp_path) -> Path:
    """A working-looking ambient AWS profile, and a HOME to watch for writes."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAAMBIENTAMBIENT00")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret")
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def test_the_session_uses_vended_credentials_only(fake_registry, ambient_aws) -> None:
    fake_registry.answer(
        "GET", VEND, body=fake_registry.vend_body("ASIAONE", _in(3600))
    )
    creds = session.catalog_botocore_session(_context(fake_registry)).get_credentials()
    frozen = creds.get_frozen_credentials()
    assert (frozen.access_key, frozen.secret_key, frozen.token) == (
        "ASIAONE",
        "secret-ASIAONE",
        "token-ASIAONE",
    )
    assert creds.method == session.QUILT_CREDENTIALS_METHOD
    assert list(ambient_aws.iterdir()) == []


def test_expiry_vends_again_through_the_same_key(fake_registry, ambient_aws) -> None:
    fake_registry.answer("GET", VEND, body=fake_registry.vend_body("ASIAOLD", _in(60)))
    fake_registry.answer(
        "GET", VEND, body=fake_registry.vend_body("ASIANEW", _in(3600))
    )
    creds = session.catalog_botocore_session(_context(fake_registry)).get_credentials()
    assert creds.get_frozen_credentials().access_key == "ASIANEW"
    assert fake_registry.bearers(VEND) == [f"Bearer {KEY}", f"Bearer {KEY}"]
    assert list(ambient_aws.iterdir()) == []


def test_a_rejected_refresh_fails_closed(fake_registry, ambient_aws) -> None:
    fake_registry.answer("GET", VEND, body=fake_registry.vend_body("ASIAOLD", _in(60)))
    fake_registry.answer("GET", VEND, status=401, body={})
    creds = session.catalog_botocore_session(_context(fake_registry)).get_credentials()
    with pytest.raises(errors.ApiKeyRejected):
        creds.get_frozen_credentials()


def test_no_refresh_is_attempted_whose_failure_could_be_swallowed(
    fake_registry, ambient_aws
) -> None:
    # 12 minutes left is inside botocore's default advisory-only window, where
    # a failed refresh is ignored. No refresh runs there, so none is ignored.
    fake_registry.answer(
        "GET", VEND, body=fake_registry.vend_body("ASIAOLD", _in(12 * 60))
    )
    fake_registry.answer("GET", VEND, status=401, body={})
    creds = session.catalog_botocore_session(_context(fake_registry)).get_credentials()
    assert creds.get_frozen_credentials().access_key == "ASIAOLD"
    assert len(fake_registry.bearers(VEND)) == 1


def test_a_cut_error_body_is_unreachable(monkeypatch) -> None:
    import http.client
    import io
    import urllib.error

    from quiltx.auth import transport

    class CutBody(io.BytesIO):
        def read(self, *_args):
            raise http.client.IncompleteRead(b"partial")

    class ErrorOpener:
        def open(self, request, timeout=None):
            raise urllib.error.HTTPError(request.full_url, 500, "x", {}, CutBody())

    monkeypatch.setattr(transport, "_opener", ErrorOpener)
    with pytest.raises(errors.RegistryUnreachable):
        _native.vend(_native.KeyContext("http://127.0.0.1:9", KEY, insecure=True))


def test_a_failed_first_vend_fails_closed(fake_registry, ambient_aws) -> None:
    fake_registry.answer("GET", VEND, status=500, body={})
    with pytest.raises(errors.RegistryFailure):
        session.catalog_botocore_session(_context(fake_registry)).get_credentials()


def test_the_account_comes_from_sts_with_vended_credentials(
    fake_registry, ambient_aws, monkeypatch
) -> None:
    fake_registry.answer(
        "GET", VEND, body=fake_registry.vend_body("ASIASTS", _in(3600))
    )
    fake_registry.answer(
        "POST",
        "/",
        body=(
            b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
            b"<GetCallerIdentityResult><Account>123456789012</Account>"
            b"<Arn>arn:aws:sts::123456789012:assumed-role/r/s</Arn>"
            b"<UserId>U</UserId></GetCallerIdentityResult>"
            b"</GetCallerIdentityResponse>"
        ),
        headers={"Content-Type": "text/xml"},
    )
    monkeypatch.setenv("AWS_ENDPOINT_URL_STS", fake_registry.url)
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    assert session.catalog_sts_account_id(_context(fake_registry)) == "123456789012"
    sts = [r for r in fake_registry.requests if r["path"] == "/"][0]
    assert "Credential=ASIASTS/" in sts["headers"]["Authorization"]


@pytest.mark.parametrize("status", [200, 500])
def test_oversized_registry_responses_are_invalid(
    fake_registry, monkeypatch, status
) -> None:
    from quiltx.auth import transport

    monkeypatch.setattr(transport, "MAX_RESPONSE_BYTES", 64)
    fake_registry.answer("GET", VEND, status=status, body=b"x" * 65 + KEY.encode())
    with pytest.raises(errors.InvalidRegistryResponse, match="64-byte limit") as caught:
        _native.vend(_context(fake_registry))
    assert caught.value.code == "invalid_registry_response"
    assert KEY not in str(caught.value)
    assert len(fake_registry.requests) == 1


@pytest.mark.parametrize("status", [200, 500])
def test_response_at_size_limit_is_preserved(
    fake_registry, monkeypatch, status
) -> None:
    from quiltx.auth import transport

    monkeypatch.setattr(transport, "MAX_RESPONSE_BYTES", 64)
    body = b"x" * 64
    fake_registry.answer("GET", "/size-limit", status=status, body=body)
    answer = transport.execute("GET", f"{fake_registry.url}/size-limit", [], None)
    assert isinstance(answer, tuple)
    assert answer[0] == status
    assert answer[3] == body


def test_response_read_is_bounded_and_closed(monkeypatch) -> None:
    import io

    from quiltx.auth import transport

    sizes = []

    class Response(io.BytesIO):
        status = 200
        headers: dict[str, str] = {}

        def geturl(self):
            return "https://registry.example.com"

        def read(self, size=-1):
            sizes.append(size)
            assert size == transport.MAX_RESPONSE_BYTES + 1
            return super().read(size)

    response = Response(b"x" * (transport.MAX_RESPONSE_BYTES + 1))

    class Opener:
        def open(self, request, timeout=None):
            return response

    monkeypatch.setattr(transport, "_opener", Opener)
    with pytest.raises(errors.InvalidRegistryResponse):
        transport.execute("GET", response.geturl(), [], None)
    assert sizes == [transport.MAX_RESPONSE_BYTES + 1]
    assert response.closed
