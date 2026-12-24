"""The Google SecOps client: credentials, the regional instance, and one typed error per failure."""

import json
from typing import Any

import google.auth.credentials
import pytest
import requests
from google.auth.transport.requests import AuthorizedSession
from google.oauth2 import service_account

from src.source.secops_client import (
    SCOPES,
    SecOpsBadRequest,
    SecOpsClient,
    SecOpsNotFound,
    SecOpsPermissionDenied,
    SecOpsRateLimited,
    SecOpsServerError,
    SecOpsUnauthenticated,
    SecOpsUnreachable,
    build_credentials,
)
from tests.factories import INSTANCE, SourceConfigFactory, load
from tests.fake_secops import BASE_URL, Failure, FakeSecOps, session_with

SEARCH = f"{INSTANCE}:search"
BODY = {"query": 'detection.id != ""', "timeRange": {}}


def client_for(fake: FakeSecOps, **kwargs: Any) -> tuple[SecOpsClient, list[float]]:
    """A client talking to the fake, recording its waits instead of sleeping."""
    waits: list[float] = []
    session = session_with(fake)
    client = SecOpsClient(
        session,
        project_id="424430341464",
        region="us",
        customer_id=INSTANCE.rsplit("/", 1)[-1],
        sleep=waits.append,
        **kwargs,
    )
    return client, waits


# ---- the instance --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("region", "host"),
    [
        ("us", "https://us-chronicle.googleapis.com"),
        ("europe", "https://europe-chronicle.googleapis.com"),
        ("asia-southeast1", "https://asia-southeast1-chronicle.googleapis.com"),
    ],
)
def test_base_url_follows_the_region(region: str, host: str) -> None:
    client = SecOpsClient(
        requests.Session(), project_id="p", region=region, customer_id="c"
    )
    assert client.base_url == host
    assert client.instance == f"projects/p/locations/{region}/instances/c"


def test_a_call_reaches_the_regional_v1_resource(fake_secops: FakeSecOps) -> None:
    client, _ = client_for(fake_secops)
    assert client.post(SEARCH, BODY) == load("search_submit.json")
    call = fake_secops.calls[0]
    assert (call.method, call.path, call.body) == ("POST", f"/v1/{SEARCH}", BODY)


# ---- credentials ---------------------------------------------------------------------------------------------


def _key() -> str:
    """A throwaway service account key, generated for the test."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    pem = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )
    return json.dumps(
        {
            "type": "service_account",
            "project_id": "test-project",
            "private_key_id": "k1",
            "private_key": pem,
            "client_email": "collector@test-project.iam.gserviceaccount.com",
            "client_id": "1",
            "token_uri": "https://oauth2.googleapis.com/token",
        }
    )


def test_a_service_account_key_gives_cloud_platform_credentials() -> None:
    config = SourceConfigFactory.build(service_account_key=_key())
    credentials = build_credentials(config)
    assert isinstance(credentials, service_account.Credentials)
    assert credentials.service_account_email.startswith("collector@")
    assert tuple(credentials.scopes) == tuple(SCOPES)


def test_impersonation_uses_the_ambient_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ambient = _StaticCredentials("ambient")
    monkeypatch.setattr(
        "google.auth.default", lambda scopes=None: (ambient, "test-project")
    )
    target = "oaev-secops@test-project.iam.gserviceaccount.com"
    config = SourceConfigFactory.build(
        service_account_key=None, impersonate_service_account=target
    )
    credentials = build_credentials(config)
    assert credentials.service_account_email == target
    assert isinstance(credentials._source_credentials, _StaticCredentials)


def test_no_way_to_sign_in_is_refused() -> None:
    config = SourceConfigFactory.build(
        service_account_key=None, impersonate_service_account=None
    )
    with pytest.raises(ValueError, match="GOOGLE_SECOPS_SERVICE_ACCOUNT_KEY"):
        build_credentials(config)


def test_a_malformed_key_is_refused_without_showing_it() -> None:
    secret = '{"private_key": "do-not-print-me"'
    config = SourceConfigFactory.build(service_account_key=secret)
    with pytest.raises(ValueError) as error:
        build_credentials(config)
    assert "do-not-print-me" not in str(error.value)


class _StaticCredentials(google.auth.credentials.Credentials):
    """Credentials whose refresh hands out the next token of a list."""

    def __init__(self, *tokens: str) -> None:
        super().__init__()
        self.tokens = list(tokens)
        self.refreshes = 0
        self.token = None

    def refresh(self, request: Any) -> None:  # noqa: D102
        self.token = self.tokens[min(self.refreshes, len(self.tokens) - 1)]
        self.refreshes += 1


def test_the_token_is_fetched_then_refreshed_when_refused(
    fake_secops: FakeSecOps,
) -> None:
    credentials = _StaticCredentials("first", "second")
    session = AuthorizedSession(credentials)
    session.mount(BASE_URL, fake_secops)
    fake_secops.fail("submit", Failure(401, "errors/401_unauthenticated.json", times=1))
    client = SecOpsClient(session, project_id="p", region="us", customer_id="c")
    client.instance = INSTANCE

    assert client.post(SEARCH, BODY) == load("search_submit.json")
    assert credentials.refreshes == 2
    assert credentials.token == "second"


# ---- typed errors --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "fixture", "error"),
    [
        (400, "errors/400_invalid_argument.json", SecOpsBadRequest),
        (400, "errors/400_out_of_range.json", SecOpsBadRequest),
        (401, "errors/401_unauthenticated.json", SecOpsUnauthenticated),
        (403, "errors/403_permission_denied.json", SecOpsPermissionDenied),
        (404, "errors/404_session_expired.json", SecOpsNotFound),
        (429, "errors/429_resource_exhausted.json", SecOpsRateLimited),
        (500, "errors/500_internal.json", SecOpsServerError),
    ],
)
def test_each_error_maps_to_its_type(
    fake_secops: FakeSecOps, status: int, fixture: str, error: type
) -> None:
    fake_secops.fail("submit", Failure(status, fixture))
    client, _ = client_for(fake_secops)
    with pytest.raises(error) as raised:
        client.post(SEARCH, BODY)
    assert raised.value.status == status
    assert raised.value.code == load(fixture)["error"]["status"]
    assert load(fixture)["error"]["message"] in str(raised.value)


def test_403_names_the_missing_permission(fake_secops: FakeSecOps) -> None:
    fake_secops.fail("submit", Failure(403, "errors/403_permission_denied.json"))
    client, _ = client_for(fake_secops)
    with pytest.raises(SecOpsPermissionDenied) as raised:
        client.post(SEARCH, BODY)
    assert raised.value.permission == "chronicle.searchQueries.search"
    assert "chronicle.searchQueries.search" in str(raised.value)


def test_a_refused_connection_is_unreachable(fake_secops: FakeSecOps) -> None:
    fake_secops.fail("submit", Failure(refuse=True))
    client, waits = client_for(fake_secops)
    with pytest.raises(SecOpsUnreachable) as raised:
        client.post(SEARCH, BODY)
    assert raised.value.status is None
    assert len(waits) == client.retries


# ---- retries -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "failure",
    [
        Failure(429, "errors/429_resource_exhausted.json", times=2),
        Failure(500, "errors/500_internal.json", times=2),
        Failure(refuse=True, times=2),
    ],
)
def test_transient_failures_are_retried_with_backoff(
    fake_secops: FakeSecOps, failure: Failure
) -> None:
    fake_secops.fail("submit", failure)
    client, waits = client_for(fake_secops, backoff=1.0)
    assert client.post(SEARCH, BODY) == load("search_submit.json")
    assert waits == [1.0, 2.0]
    assert len(fake_secops.calls) == 3


def test_a_persistent_429_gives_up_after_the_retries(fake_secops: FakeSecOps) -> None:
    fake_secops.fail("submit", Failure(429, "errors/429_resource_exhausted.json"))
    client, waits = client_for(fake_secops, retries=3, backoff=1.0)
    with pytest.raises(SecOpsRateLimited):
        client.post(SEARCH, BODY)
    assert waits == [1.0, 2.0, 4.0]
    assert len(fake_secops.calls) == 4


@pytest.mark.parametrize("status", [400, 401, 403, 404])
def test_other_errors_are_not_retried(fake_secops: FakeSecOps, status: int) -> None:
    fixtures = {
        400: "errors/400_invalid_argument.json",
        401: "errors/401_unauthenticated.json",
        403: "errors/403_permission_denied.json",
        404: "errors/404_session_expired.json",
    }
    fake_secops.fail("submit", Failure(status, fixtures[status]))
    client, waits = client_for(fake_secops)
    with pytest.raises(Exception):
        client.post(SEARCH, BODY)
    assert waits == []
    assert len(fake_secops.calls) == 1


def test_get_passes_its_parameters(fake_secops: FakeSecOps) -> None:
    client, _ = client_for(fake_secops)
    session = "searchSessions/s-lro-1"
    client.get(f"{INSTANCE}/{session}/searchedResults", {"pageSize": 1000})
    assert fake_secops.calls[0].query == {"pageSize": ["1000"]}
