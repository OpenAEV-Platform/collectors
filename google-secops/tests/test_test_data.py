"""C1 checks: the test data loads, and the fake Google SecOps answers a full submit, poll and page sequence."""

from pathlib import Path

import pytest
import requests

from tests.factories import (
    FIXTURES,
    INSTANCE,
    MARKER,
    SourceConfigFactory,
    agent_expectation,
    detection,
    events,
    injector_expectation,
    load,
    marker,
    prevention_expectation,
    results_page,
    with_identifier,
    with_network,
    without_identifier,
)
from tests.fake_secops import BASE_URL, Failure, FakeSecOps, session_with


@pytest.mark.parametrize(
    "path", sorted(FIXTURES.rglob("*.json")), ids=lambda p: str(p.relative_to(FIXTURES))
)
def test_every_fixture_loads(path: Path) -> None:
    assert load(str(path.relative_to(FIXTURES))) is not None


def test_real_detection_carries_the_marker_in_the_implant_event() -> None:
    det = detection()
    assert det["id"].startswith("de_")
    assert det["type"] == "RULE_DETECTION"
    assert det["detection"][0]["alertState"] == "ALERTING"
    assert MARKER in events(det)[0]["principal"]["process"]["file"]["fullPath"]


def test_variants_change_only_what_they_name() -> None:
    plain = without_identifier(detection())
    assert all("oaev-implant-" not in str(e) for e in events(plain))
    other = marker()
    assert other in str(with_identifier(detection(), other))
    moved = with_network(detection(), target_ip=["fd00::31"], target_host="srv-02")
    assert events(moved)[0]["target"]["ip"] == ["fd00::31"]
    assert events(moved)[0]["target"]["hostname"] == "srv-02"


def test_expectations_are_built() -> None:
    agent = agent_expectation()
    assert {s.type.value for s in agent.inject_expectation_signatures} >= {
        "parent_process_name",
        "start_date",
        "end_date",
    }
    assert prevention_expectation().failure_label == "Not Prevented"
    injector = injector_expectation()
    assert {s["type"] for s in injector["inject_expectation_signatures"]} == {
        "source_ipv4",
        "target_ipv4",
        "start_time",
        "end_time",
    }


def test_settings_factory() -> None:
    config = SourceConfigFactory.build()
    assert config.region == "us" and config.expectation_batch_size == 50


def _search(session: requests.Session) -> list[dict]:
    submitted = session.post(
        f"{BASE_URL}/v1/{INSTANCE}:search",
        json={
            "query": 'detection.id != ""',
            "timeRange": {
                "startTime": "2026-12-07T08:00:00Z",
                "endTime": "2026-12-07T18:00:00Z",
            },
        },
    ).json()
    operation = session.get(f"{BASE_URL}/v1/{submitted['name']}").json()
    while not operation.get("done"):
        operation = session.get(f"{BASE_URL}/v1/{submitted['name']}").json()
    rows, token = [], None
    while True:
        params = {"pageSize": 100, **({"pageToken": token} if token else {})}
        page = session.get(
            f"{BASE_URL}/v1/{INSTANCE}/{operation['response']['name']}/searchedResults",
            params=params,
        ).json()
        rows += page.get("searchedResults", [])
        token = page.get("nextPageToken")
        if not token:
            return rows


def test_fake_answers_submit_poll_page(
    fake_secops: FakeSecOps, secops_session: requests.Session
) -> None:
    rows = _search(secops_session)
    assert [r["resultRow"]["detectionRecord"]["collection"]["id"] for r in rows] == [
        detection()["id"]
    ]
    assert [c.method for c in fake_secops.calls] == ["POST", "GET", "GET", "GET"]
    assert fake_secops.queries() == ['detection.id != ""']


def test_fake_serves_three_pages() -> None:
    fake = FakeSecOps().serve_pages(
        load("searched_results_page1.json"),
        load("searched_results_page2.json"),
        load("searched_results_page3.json"),
    )
    rows = _search(session_with(fake))
    assert len(rows) == 3 == int(load("searched_results_page1.json")["totalSize"])


def test_fake_serves_built_pages() -> None:
    fake = FakeSecOps().serve_pages(
        results_page([detection(), detection("curated_gcti_finding")])
    )
    assert len(_search(session_with(fake))) == 2


@pytest.mark.parametrize(
    "fixture,status",
    [
        ("errors/400_out_of_range.json", 400),
        ("errors/401_unauthenticated.json", 401),
        ("errors/403_permission_denied.json", 403),
        ("errors/429_resource_exhausted.json", 429),
        ("errors/500_internal.json", 500),
    ],
)
def test_fake_fails_a_step_with_an_error(fixture: str, status: int) -> None:
    fake = FakeSecOps().fail("submit", Failure(status=status, fixture=fixture))
    response = session_with(fake).post(
        f"{BASE_URL}/v1/{INSTANCE}:search", json={"query": "x"}
    )
    assert response.status_code == status
    assert response.json()["error"]["code"] == status


def test_fake_refuses_the_connection() -> None:
    fake = FakeSecOps().fail("poll", Failure(refuse=True))
    with pytest.raises(requests.ConnectionError):
        session_with(fake).get(f"{BASE_URL}/v1/{INSTANCE}/operations/s-lro-0001")


def test_expired_session_is_a_404() -> None:
    fake = FakeSecOps().fail(
        "page", Failure(status=404, fixture="errors/404_session_expired.json")
    )
    response = session_with(fake).get(
        f"{BASE_URL}/v1/{INSTANCE}/searchSessions/s-lro-0001/searchedResults"
    )
    assert response.status_code == 404
