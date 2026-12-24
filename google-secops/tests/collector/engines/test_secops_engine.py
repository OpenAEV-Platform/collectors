"""The Google SecOps engine: one search per batch, with the batch's query and time range."""

import logging
from datetime import timedelta
from typing import Any
from unittest.mock import MagicMock

import pytest

from src.source.secops_query import BatchTargets, build_query
from tests.engines import NOW, engine_for
from tests.factories import (
    ATTACK_START,
    agent_expectation,
    detection,
    load,
    prevention_expectation,
    results_page,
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


# ---- quota and coverage --------------------------------------------------------------------------------------


def run_cycle(engine: Any, expectations: list[Any]) -> None:
    """One cycle over these pending expectations, uploads stubbed."""
    engine._fetch_expectations = lambda: list(expectations)
    engine.expectation_uploader = MagicMock()
    engine.trace_uploader = MagicMock()
    engine.run_engine()


def attack(minutes_ago: int) -> Any:
    start = ATTACK_START - timedelta(minutes=minutes_ago)
    return agent_expectation(
        f"oaev-implant-{minutes_ago}-agent-a",
        target_ip=None,
        target_host=None,
        start=start,
        end=start + timedelta(minutes=1),
    )


def test_the_oldest_attacks_are_searched_first(fake_secops: FakeSecOps) -> None:
    engine = engine_for(fake_secops, expectation_batch_size=1)
    run_cycle(engine, [attack(10), attack(30), attack(20)])
    order = [q.split("/")[1] for q in fake_secops.queries()]
    assert order == [
        "oaev-implant-30-agent-a",
        "oaev-implant-20-agent-a",
        "oaev-implant-10-agent-a",
    ]


def test_no_more_searches_than_the_cap_per_cycle(
    fake_secops: FakeSecOps, caplog: pytest.LogCaptureFixture
) -> None:
    engine = engine_for(fake_secops, expectation_batch_size=1, max_searches_per_cycle=2)
    with caplog.at_level(logging.INFO):
        run_cycle(engine, [attack(10), attack(30), attack(20)])
    assert len(fake_secops.queries()) == 2
    assert "1 expectation(s) wait for the next cycle" in caplog.text


def test_the_cap_counts_the_splits(fake_secops: FakeSecOps) -> None:
    batch = [attack(i) for i in range(4)]
    fake_secops.max_query_length = len(build_query(BatchTargets.of(batch[:2])))
    engine = engine_for(fake_secops, max_searches_per_cycle=2)
    run_cycle(engine, batch)
    assert len(fake_secops.queries()) == 2


def test_the_cap_starts_again_each_cycle(fake_secops: FakeSecOps) -> None:
    engine = engine_for(fake_secops, expectation_batch_size=1, max_searches_per_cycle=1)
    run_cycle(engine, [attack(10), attack(20)])
    run_cycle(engine, [attack(10)])
    assert len(fake_secops.queries()) == 2


def test_a_persistent_429_ends_the_cycle(
    fake_secops: FakeSecOps, caplog: pytest.LogCaptureFixture
) -> None:
    fake_secops.fail("submit", Failure(429, "errors/429_resource_exhausted.json"))
    engine = engine_for(fake_secops, expectation_batch_size=1)
    with caplog.at_level(logging.INFO):
        run_cycle(engine, [attack(10), attack(20), attack(30)])
    submits = [c for c in fake_secops.calls if c.path.endswith(":search")]
    assert len(submits) == 1 + engine.search.client.retries
    assert "2 expectation(s) wait for the next cycle" in caplog.text


def test_prevention_expectations_take_no_place_in_a_batch(
    fake_secops: FakeSecOps,
) -> None:
    engine = engine_for(fake_secops, expectation_batch_size=1)
    run_cycle(engine, [prevention_expectation(), attack(10)])
    assert len(fake_secops.queries()) == 1


# ---- traces --------------------------------------------------------------------------------------------------

CONSOLE = "https://flgrnx.backstory.chronicle.security"


def test_the_trace_of_an_alerting_detection_links_to_the_alert(
    fake_secops: FakeSecOps,
) -> None:
    alert = (
        engine_for(fake_secops)
        ._process_batch([agent_expectation()])[0]
        .matched_alerts[0]
    )
    assert (
        alert["alert_link"]
        == f"{CONSOLE}/alert?alertId=de_11b41b06-d240-608b-eb4e-adaf4867bb61"
    )
    assert alert["alert_date"] == "2026-12-07T14:47:29+00:00"
    assert alert["metadata"] == {
        "matched_on": "parent_process_name",
        "matched_value": agent_expectation().inject_expectation_signatures[0].value,
        "detection_id": "de_11b41b06-d240-608b-eb4e-adaf4867bb61",
        "detection_type": "RULE_DETECTION",
    }


def test_the_trace_of_a_silent_rule_links_to_its_detections(
    fake_secops: FakeSecOps,
) -> None:
    raw = detection("rule_detection_not_alerting")
    fake_secops.serve_pages(results_page([raw]))
    alert = (
        engine_for(fake_secops)
        ._process_batch([agent_expectation()])[0]
        .matched_alerts[0]
    )
    rule = raw["detection"][0]["ruleId"]
    assert alert["alert_link"] == (
        f"{CONSOLE}/ruleDetections?ruleId={rule}&selectedParentDetectionId={raw['id']}"
    )
    assert len(alert["alert_link"]) < 2000


def test_traces_are_sent_before_verdicts(fake_secops: FakeSecOps) -> None:
    order = MagicMock()
    engine = engine_for(fake_secops)
    engine._fetch_expectations = lambda: [agent_expectation()]
    engine.trace_uploader = order.traces
    engine.expectation_uploader = order.verdicts
    engine.run_engine()
    assert [c[0] for c in order.mock_calls] == [
        "traces.upload_data",
        "verdicts.upload_data",
    ]


def test_no_verdict_is_sent_when_its_trace_could_not_be(
    fake_secops: FakeSecOps,
) -> None:
    engine = engine_for(fake_secops)
    engine._fetch_expectations = lambda: [agent_expectation()]
    engine.trace_uploader = MagicMock()
    engine.trace_uploader.upload_data.side_effect = RuntimeError("platform down")
    engine.expectation_uploader = MagicMock()
    with pytest.raises(Exception):
        engine.run_engine()
    engine.expectation_uploader.upload_data.assert_not_called()


# ---- probe ---------------------------------------------------------------------------------------------------


def test_the_probe_runs_once_before_the_first_cycle(fake_secops: FakeSecOps) -> None:
    engine = engine_for(fake_secops, probed=False)
    run_cycle(engine, [attack(10)])
    run_cycle(engine, [attack(10)])
    probes = [q for q in fake_secops.queries() if q == 'detection.id != ""']
    assert len(probes) == 1
    assert fake_secops.calls[0].body["timeRange"] == {
        "startTime": (NOW - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "endTime": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def test_the_probe_is_not_counted_in_the_budget(fake_secops: FakeSecOps) -> None:
    engine = engine_for(fake_secops, max_searches_per_cycle=1, probed=False)
    run_cycle(engine, [attack(10)])
    assert len(fake_secops.queries()) == 2


def test_a_failed_probe_skips_the_cycle_and_is_tried_again(
    fake_secops: FakeSecOps, caplog: pytest.LogCaptureFixture
) -> None:
    fake_secops.fail(
        "submit", Failure(403, "errors/403_permission_denied.json", times=1)
    )
    engine = engine_for(fake_secops, probed=False)
    with caplog.at_level(logging.ERROR):
        run_cycle(engine, [attack(10)])
    assert len(fake_secops.queries()) == 1
    engine.expectation_uploader.upload_data.assert_not_called()
    assert "chronicle.searchQueries.search" in caplog.text

    run_cycle(engine, [attack(10)])
    assert len(fake_secops.queries()) == 3


@pytest.mark.parametrize(
    ("failure", "said"),
    [
        (Failure(401, "errors/401_unauthenticated.json"), "HTTP 401"),
        (Failure(500, "errors/500_internal.json"), "HTTP 500"),
        (Failure(refuse=True), "unreachable"),
    ],
)
def test_a_failed_probe_says_why(
    fake_secops: FakeSecOps,
    caplog: pytest.LogCaptureFixture,
    failure: Failure,
    said: str,
) -> None:
    fake_secops.fail("submit", failure)
    engine = engine_for(fake_secops, probed=False)
    with caplog.at_level(logging.ERROR):
        run_cycle(engine, [attack(10)])
    assert said in caplog.text
