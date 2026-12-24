"""The asynchronous detection search: submit, poll until done, then read every page."""

from datetime import UTC, datetime

import pytest

from src.source.secops_client import SecOpsClient, SecOpsNotFound
from src.source.secops_search import (
    SecOpsIncompleteResult,
    SecOpsSearch,
    SecOpsSearchFailed,
    SecOpsSearchTimeout,
)
from tests.factories import INSTANCE, detection, load, results_page
from tests.fake_secops import Failure, FakeSecOps, session_with

QUERY = 'detection.id != ""'
START = datetime(2026, 12, 7, 13, 46, 50, tzinfo=UTC)
END = datetime(2026, 12, 7, 15, 48, tzinfo=UTC)


class Clock:
    """A clock that moves only when the search sleeps."""

    def __init__(self) -> None:
        self.now = 0.0
        self.waits: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.now += seconds


def search_for(fake: FakeSecOps, **kwargs: object) -> tuple[SecOpsSearch, Clock]:
    clock = Clock()
    client = SecOpsClient(
        session_with(fake),
        project_id="424430341464",
        region="us",
        customer_id=INSTANCE.rsplit("/", 1)[-1],
        sleep=clock.sleep,
    )
    return (
        SecOpsSearch(client, clock=clock, sleep=clock.sleep, **kwargs),  # type: ignore[arg-type]
        clock,
    )


def test_one_detection_is_returned_with_its_collection(fake_secops: FakeSecOps) -> None:
    search, _ = search_for(fake_secops)
    detections = search.run(QUERY, START, END)
    assert detections == [
        load("searched_results_one.json")["searchedResults"][0]["resultRow"][
            "detectionRecord"
        ]["collection"]
    ]


def test_the_search_is_submitted_with_its_query_and_window(
    fake_secops: FakeSecOps,
) -> None:
    search, _ = search_for(fake_secops)
    search.run(QUERY, START, END)
    submit = fake_secops.calls[0]
    assert submit.path == f"/v1/{INSTANCE}:search"
    assert submit.body == {
        "query": QUERY,
        "timeRange": {
            "startTime": "2026-12-07T13:46:50Z",
            "endTime": "2026-12-07T15:48:00Z",
        },
    }


def test_the_operation_is_polled_until_done(fake_secops: FakeSecOps) -> None:
    fake_secops.polls.clear()
    fake_secops.polls.extend(
        [load("operation_running.json")] * 3 + [load("operation_done.json")]
    )
    search, clock = search_for(fake_secops, poll_interval=2.0)
    search.run(QUERY, START, END)
    polls = [c for c in fake_secops.calls if "/operations/" in c.path]
    assert len(polls) == 4
    assert clock.waits == [2.0] * 4


def test_the_three_page_set_is_read_in_full(fake_secops: FakeSecOps) -> None:
    fake_secops.polls.clear()
    fake_secops.polls.append(load("operation_done_three_pages.json"))
    fake_secops.serve_pages(
        load("searched_results_page1.json"),
        load("searched_results_page2.json"),
        load("searched_results_page3.json"),
    )
    search, _ = search_for(fake_secops, page_size=1)
    detections = search.run(QUERY, START, END)
    assert len(detections) == int(load("searched_results_page1.json")["totalSize"])
    pages = [c for c in fake_secops.calls if c.path.endswith("/searchedResults")]
    assert [p.query.get("pageToken") for p in pages] == [None, ["page-2"], ["page-3"]]
    assert all(p.query["pageSize"] == ["1"] for p in pages)
    assert pages[0].path == f"/v1/{INSTANCE}/searchSessions/s-lro-0001/searchedResults"


def test_no_detection_is_an_empty_list(fake_secops: FakeSecOps) -> None:
    fake_secops.serve_pages(load("searched_results_empty.json"))
    search, _ = search_for(fake_secops)
    assert search.run(QUERY, START, END) == []


def test_a_failed_operation_raises(fake_secops: FakeSecOps) -> None:
    fake_secops.polls.clear()
    fake_secops.polls.append(load("operation_error.json"))
    search, _ = search_for(fake_secops)
    with pytest.raises(SecOpsSearchFailed, match="could not be run"):
        search.run(QUERY, START, END)


def test_an_expired_session_raises(fake_secops: FakeSecOps) -> None:
    fake_secops.fail("page", Failure(404, "errors/404_session_expired.json"))
    search, _ = search_for(fake_secops)
    with pytest.raises(SecOpsNotFound):
        search.run(QUERY, START, END)


def test_a_search_still_running_after_the_timeout_raises(
    fake_secops: FakeSecOps,
) -> None:
    fake_secops.polls.clear()
    fake_secops.polls.append(load("operation_running.json"))
    search, clock = search_for(fake_secops, poll_interval=10.0, poll_timeout=60.0)
    with pytest.raises(SecOpsSearchTimeout):
        search.run(QUERY, START, END)
    assert clock.now <= 60.0


def test_fewer_rows_than_announced_is_incomplete(fake_secops: FakeSecOps) -> None:
    fake_secops.serve_pages(results_page([detection()], total=2))
    search, _ = search_for(fake_secops)
    with pytest.raises(SecOpsIncompleteResult):
        search.run(QUERY, START, END)


def test_a_page_failing_midway_raises_rather_than_returning_part(
    fake_secops: FakeSecOps,
) -> None:
    fake_secops.polls.clear()
    fake_secops.polls.append(load("operation_done_three_pages.json"))
    fake_secops.serve_pages(
        load("searched_results_page1.json"), load("searched_results_page2.json")
    )
    search, _ = search_for(fake_secops)
    with pytest.raises(SecOpsNotFound):
        search.run(QUERY, START, END)


def test_naive_dates_are_refused(fake_secops: FakeSecOps) -> None:
    search, _ = search_for(fake_secops)
    with pytest.raises(ValueError, match="time zone"):
        search.run(QUERY, START.replace(tzinfo=None), END)


def test_a_session_named_without_its_instance_is_read_too(
    fake_secops: FakeSecOps,
) -> None:
    done = load("operation_done.json")
    done["response"]["name"] = "searchSessions/s-lro-0001"
    fake_secops.polls.clear()
    fake_secops.polls.append(done)
    search, _ = search_for(fake_secops)
    assert len(search.run(QUERY, START, END)) == 1
    page = [c for c in fake_secops.calls if c.path.endswith("/searchedResults")][0]
    assert page.path == f"/v1/{INSTANCE}/searchSessions/s-lro-0001/searchedResults"
