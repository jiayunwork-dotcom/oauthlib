"""
Tests for device-code polling integrated via ``DeviceAuthorizationEndpoint``
and ``DeviceCodeGrant``.
"""

import json
from unittest import mock

import pytest

from oauthlib.oauth2.rfc6749.tokens import BearerToken
from oauthlib.oauth2.rfc8628 import DevicePollStore
from oauthlib.oauth2.rfc8628.endpoints import DeviceAuthorizationEndpoint
from oauthlib.oauth2.rfc8628.errors import AuthorizationPendingError
from oauthlib.oauth2.rfc8628.grant_types import DeviceCodeGrant

from .test_device_code import create_device_code_grant, create_request


GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
HEADERS = {"Content-Type": "application/x-www-form-urlencoded"}


class Clock:
    def __init__(self, value=0):
        self.value = value

    def __call__(self):
        return self.value


def make_validator(client_id="abcdef"):
    """Validator that records the authenticated client like a real one."""
    validator = mock.MagicMock()
    validator.validate_client_id.return_value = True
    validator.client_authentication_required.return_value = True
    validator.validate_grant_type.return_value = True
    validator.validate_scopes.return_value = True
    validator.authenticated_client_id = client_id

    def authenticate_client(request):
        request.client = mock.Mock()
        request.client.client_id = validator.authenticated_client_id
        return True

    validator.authenticate_client.side_effect = authenticate_client
    return validator


def make_endpoint(validator, poll_store, interval=None, expires_in=1800):
    return DeviceAuthorizationEndpoint(
        validator,
        "https://example.com/verify",
        interval=interval,
        expires_in=expires_in,
        poll_store=poll_store,
    )


def issue_code(endpoint, client_id="abcdef", codes=("user-code", "device-code")):
    with mock.patch(
        "oauthlib.oauth2.rfc8628.endpoints.device_authorization.generate_token",
        side_effect=list(codes),
    ):
        _, body, status = endpoint.create_device_authorization_response(
            "https://example.com/device_authorization",
            "POST",
            f"client_id={client_id}",
            dict(HEADERS),
        )
    assert status == 200
    return body


def poll_with(grant, validator, device_code, client_id="abcdef"):
    """Poll ``grant`` as ``client_id``; returns (headers, body, status)."""
    validator.authenticated_client_id = client_id
    request = create_request()
    request.device_code = device_code
    headers, body, status = grant.create_token_response(
        request, BearerToken(validator)
    )
    return headers, json.loads(body), status


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    return DevicePollStore(str(tmp_path / "polls.json"), clock=clock)


@pytest.fixture
def validator():
    return make_validator()


@pytest.fixture
def grant(validator, store):
    return create_device_code_grant(validator, poll_store=store)


def test_code_is_bound_to_client_id_written_by_validator(tmp_path, clock, validator):
    path = str(tmp_path / "polls.json")
    store = DevicePollStore(path, clock=clock)
    endpoint = make_endpoint(validator, store)
    body = issue_code(endpoint, client_id="abcdef")

    # another client cannot use the code
    other_validator = make_validator()
    other_grant = create_device_code_grant(
        other_validator, poll_store=DevicePollStore(path, clock=clock)
    )
    _, payload, status = poll_with(
        other_grant, other_validator, body["device_code"], client_id="other-client"
    )
    assert status == 400
    assert payload == {"error": "invalid_grant"}


def test_code_binding_uses_validator_value_not_request_parameter(
    tmp_path, clock, validator
):
    path = str(tmp_path / "polls.json")
    store = DevicePollStore(path, clock=clock)
    endpoint = make_endpoint(validator, store)

    # request carries client_id=abc but the validator authenticates abcdef
    with mock.patch(
        "oauthlib.oauth2.rfc8628.endpoints.device_authorization.generate_token",
        side_effect=["user", "code"],
    ):
        _, body, status = endpoint.create_device_authorization_response(
            "https://example.com/device_authorization",
            "POST",
            "client_id=abc",
            dict(HEADERS),
        )
    assert status == 200
    assert body["device_code"] == "code"

    grant = create_device_code_grant(validator, poll_store=store)
    # the wrong client is rejected
    assert poll_with(grant, validator, "code", client_id="abc")[1] == {
        "error": "invalid_grant"
    }
    # the authenticated client is bound and simply polled too early
    assert poll_with(grant, validator, "code", client_id="abcdef")[1] == {
        "error": "slow_down"
    }


def test_interval_is_at_least_two_seconds(tmp_path, clock, validator):
    store = DevicePollStore(str(tmp_path / "polls.json"), clock=clock)

    assert issue_code(make_endpoint(validator, store, interval=None))["interval"] == 5
    assert issue_code(make_endpoint(validator, store, interval=0))["interval"] == 2
    assert issue_code(make_endpoint(validator, store, interval=1))["interval"] == 2
    assert issue_code(make_endpoint(validator, store, interval=5))["interval"] == 5


@pytest.mark.parametrize("interval", [True, False, -1, 1.5, "5"])
def test_interval_config_validation(tmp_path, clock, validator, interval):
    store = DevicePollStore(str(tmp_path / "polls.json"), clock=clock)
    with pytest.raises(ValueError, match="interval"):
        make_endpoint(validator, store, interval=interval)


def test_interval_config_none_is_allowed(tmp_path, clock, validator):
    store = DevicePollStore(str(tmp_path / "polls.json"), clock=clock)
    make_endpoint(validator, store, interval=None)


def test_interval_ignored_without_poll_store(validator):
    endpoint = make_endpoint(validator, None, interval=None)
    # The legacy behaviour remains: no interval key when unset.
    assert "interval" not in issue_code(endpoint)


def test_poll_store_none_behaves_like_before(validator):
    grant = DeviceCodeGrant(validator)
    request = create_request()
    _, body, status = grant.create_token_response(
        request, BearerToken(validator)
    )
    assert status == 200
    assert json.loads(body)["access_token"]


def test_missing_device_code_is_invalid_grant(grant, validator):
    request = create_request()
    _, body, status = grant.create_token_response(
        request, BearerToken(validator)
    )
    assert status == 400
    assert json.loads(body) == {"error": "invalid_grant"}


def test_empty_device_code_is_invalid_grant(grant, validator):
    _, payload, status = poll_with(grant, validator, "")
    assert status == 400
    assert payload == {"error": "invalid_grant"}


def test_unknown_device_code_is_invalid_grant(grant, validator):
    _, payload, status = poll_with(grant, validator, "does-not-exist")
    assert status == 400
    assert payload == {"error": "invalid_grant"}


def test_expired_device_code_is_expired_token(tmp_path, clock, validator):
    store = DevicePollStore(str(tmp_path / "polls.json"), clock=clock)
    endpoint = make_endpoint(validator, store, expires_in=1800)
    body = issue_code(endpoint)
    grant = create_device_code_grant(validator, poll_store=store)

    clock.value = 1800
    _, payload, status = poll_with(grant, validator, body["device_code"])
    assert status == 400
    assert payload == {"error": "expired_token"}


def test_poll_interval_enforced(tmp_path, clock, validator):
    store = DevicePollStore(str(tmp_path / "polls.json"), clock=clock)
    endpoint = make_endpoint(validator, store, interval=5)
    body = issue_code(endpoint)
    grant = create_device_code_grant(validator, poll_store=store)

    clock.value = 4
    _, payload, status = poll_with(grant, validator, body["device_code"])
    assert status == 400
    assert payload == {"error": "slow_down"}
    assert validator.save_token.call_count == 0

    clock.value = 5
    _, payload, status = poll_with(grant, validator, body["device_code"])
    assert status == 200
    assert "access_token" in payload


def test_client_interval_across_codes(tmp_path, clock, validator):
    store = DevicePollStore(str(tmp_path / "polls.json"), clock=clock)
    endpoint = make_endpoint(validator, store, interval=5)
    first = issue_code(endpoint, codes=("u1", "d1"))
    second = issue_code(endpoint, codes=("u2", "d2"))
    grant = create_device_code_grant(validator, poll_store=store)

    clock.value = 5
    assert poll_with(grant, validator, first["device_code"])[2] == 200

    clock.value = 6
    _, payload, status = poll_with(grant, validator, second["device_code"])
    assert status == 400
    assert payload == {"error": "slow_down"}

    clock.value = 7
    assert poll_with(grant, validator, second["device_code"])[2] == 200


def test_rejection_does_not_change_waiting_time(tmp_path, clock, validator):
    store = DevicePollStore(str(tmp_path / "polls.json"), clock=clock)
    endpoint = make_endpoint(validator, store, interval=5)
    body = issue_code(endpoint)
    grant = create_device_code_grant(validator, poll_store=store)

    clock.value = 4
    assert poll_with(grant, validator, body["device_code"])[1] == {
        "error": "slow_down"
    }
    clock.value = 5
    assert poll_with(grant, validator, body["device_code"])[2] == 200


def test_rejection_skips_post_token_validator(tmp_path, clock, validator):
    store = DevicePollStore(str(tmp_path / "polls.json"), clock=clock)
    endpoint = make_endpoint(validator, store, interval=5)
    body = issue_code(endpoint)
    grant = create_device_code_grant(validator, poll_store=store)
    post_token = mock.Mock()
    grant.custom_validators.post_token.append(post_token)

    poll_with(grant, validator, body["device_code"])
    post_token.assert_not_called()

    clock.value = 5
    poll_with(grant, validator, body["device_code"])
    post_token.assert_called_once()


def test_authorization_pending_counts_as_release(tmp_path, clock, validator):
    def pending(request):
        raise AuthorizationPendingError(request=request)

    store = DevicePollStore(str(tmp_path / "polls.json"), clock=clock)
    endpoint = make_endpoint(validator, store, interval=5)
    body = issue_code(endpoint)
    grant = create_device_code_grant(validator, poll_store=store)
    grant.custom_validators.post_token.append(pending)

    clock.value = 5
    _, payload, status = poll_with(grant, validator, body["device_code"])
    assert status == 400
    assert payload == {"error": "authorization_pending"}

    # The release was registered even though the token was not issued.
    clock.value = 7
    _, payload, status = poll_with(grant, validator, body["device_code"])
    assert payload == {"error": "slow_down"}


def test_state_is_shared_when_reopening_file(tmp_path, clock, validator):
    path = str(tmp_path / "polls.json")
    endpoint = make_endpoint(validator, DevicePollStore(path, clock=clock), interval=5)
    body = issue_code(endpoint)

    # a different process (fresh store instance) still enforces the interval
    reopened = DevicePollStore(path, clock=clock)
    grant = create_device_code_grant(validator, poll_store=reopened)

    clock.value = 4
    assert poll_with(grant, validator, body["device_code"])[1] == {
        "error": "slow_down"
    }
    clock.value = 5
    assert poll_with(grant, validator, body["device_code"])[2] == 200
