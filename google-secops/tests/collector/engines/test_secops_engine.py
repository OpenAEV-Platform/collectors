"""The Google SecOps engine: one search per batch, with the batch's query and time range."""

import logging
from datetime import timedelta
from unittest.mock import MagicMock

import pytest

from src.source.secops_query import BatchTargets, build_query
from tests.engines import NOW, engine_for
from tests.factories import (
    ATTACK_START,
    agent_expectation,
    load,
    prevention_expectation,
)
from tests.fake_secops import Failure, FakeSecOps


def test_batching_is_always_on(fake_secops: FakeSecOps) -> None:
    engine = engine_for(fake_secops)
    assert engine.batching


def test_a_batch_is_searched_once_with_its_query_and_window(
    fake_secops: FakeSecOps,
) -> None:
    batch = [agent_expectation(), agent_expectation("oaev-implant-x-agent-y")]
    engine = engine_for(fake_secops)
    engine._process_batch(batch)
    assert fake_secops.queries() == [build_query(BatchTargets.of(batch))]
    assert fake_secops.calls[0].body["timeRange"] == {
        "startTime": (ATTACK_START - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "endTime": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def test_each_batch_of_a_cycle_gets_one_search(fake_secops: FakeSecOps) -> None:
    engine = engine_for(fake_secops, expectation_batch_size=2)
    expectations = [agent_expectation(f"oaev-implant-{i}-agent-a") for i in range(5)]
    engine._fetch_expectations = lambda: expectations  # type: ignore[method-assign]
    engine.expectation_uploader = MagicMock()
    engine.trace_uploader = MagicMock()
    engine.run_engine()
    assert len(fake_secops.queries()) == 3


def test_a_batch_of_prevention_expectations_is_not_searched(
    fake_secops: FakeSecOps,
) -> None:
    engine = engine_for(fake_secops)
    assert engine._process_batch([prevention_expectation()]) == []
    assert fake_secops.calls == []


@pytest.mark.parametrize(
    "failure",
    [
        Failure(refuse=True),
        Failure(403, "errors/403_permission_denied.json"),
        Failure(429, "errors/429_resource_exhausted.json"),
        Failure(500, "errors/500_internal.json"),
    ],
)
def test_a_failed_search_leaves_the_batch_pending_and_says_why(
    fake_secops: FakeSecOps, failure: Failure, caplog: pytest.LogCaptureFixture
) -> None:
    fake_secops.fail("submit", failure)
    engine = engine_for(fake_secops)
    with caplog.at_level(logging.WARNING):
        assert engine._process_batch([agent_expectation(), agent_expectation()]) == []
    assert "2 expectation(s) left pending" in caplog.text


def test_a_query_too_long_is_split_until_it_fits(fake_secops: FakeSecOps) -> None:
    batch = [agent_expectation(f"oaev-implant-{i}-agent-a") for i in range(4)]
    one = len(build_query(BatchTargets.of(batch[:1])))
    two = len(build_query(BatchTargets.of(batch[:2])))
    fake_secops.max_query_length = two
    engine = engine_for(fake_secops)
    engine._process_batch(batch)
    accepted = [q for q in fake_secops.queries() if len(q) <= two]
    assert len(fake_secops.queries()) == 3
    assert len(accepted) == 2
    assert one < two


def test_an_expectation_whose_own_query_is_refused_stays_pending(
    fake_secops: FakeSecOps, caplog: pytest.LogCaptureFixture
) -> None:
    fake_secops.max_query_length = 10
    engine = engine_for(fake_secops)
    with caplog.at_level(logging.WARNING):
        assert (
            engine._process_batch([agent_expectation(), agent_expectation("x")]) == []
        )
    assert len(fake_secops.queries()) == 3
    assert caplog.text.count("left pending") == 2


def test_an_out_of_range_400_is_not_split(fake_secops: FakeSecOps) -> None:
    fake_secops.fail("submit", Failure(400, "errors/400_out_of_range.json"))
    engine = engine_for(fake_secops)
    engine._process_batch([agent_expectation(), agent_expectation("x")])
    assert len(fake_secops.queries()) == 1


# ---- results -------------------------------------------------------------------------------------------------


def test_a_detection_carrying_the_identifier_marks_its_expectation_detected(
    fake_secops: FakeSecOps,
) -> None:
    mine = agent_expectation()
    other = agent_expectation(
        "oaev-implant-other-agent-x", target_ip=None, target_host=None
    )
    results = engine_for(fake_secops)._process_batch([mine, other])
    assert [(r.expectation_id, r.is_valid) for r in results] == [
        (str(mine.inject_expectation_id), True)
    ]
    assert results[0].to_result_text() == "Detected"
    alert = results[0].matched_alerts[0]
    assert alert["alert_name"] == "oaev_discovery_implant_child"
    assert alert["alert_link"] == (
        "https://flgrnx.backstory.chronicle.security/alert?alertId="
        "de_11b41b06-d240-608b-eb4e-adaf4867bb61"
    )


def test_no_detection_gives_no_result_yet(fake_secops: FakeSecOps) -> None:
    fake_secops.serve_pages(load("searched_results_empty.json"))
    assert engine_for(fake_secops)._process_batch([agent_expectation()]) == []
