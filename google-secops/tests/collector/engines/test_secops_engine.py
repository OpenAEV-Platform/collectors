"""The Google SecOps engine: one search per batch, with the batch's query and time range."""

import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import MagicMock

import pytest

from src.collector.engines import basic
from src.collector.engines.secops import SecOpsCollectorEngine
from src.collector.models.source import SourceHandler
from src.source.secops_client import SecOpsClient
from src.source.secops_query import BatchTargets, build_query
from src.source.secops_search import SecOpsSearch
from tests.factories import (
    ATTACK_START,
    INSTANCE,
    SourceConfigFactory,
    agent_expectation,
    prevention_expectation,
)
from tests.fake_secops import Failure, FakeSecOps, session_with

NOW = datetime(2026, 12, 7, 18, 0, tzinfo=UTC)


def engine_for(fake: FakeSecOps, **settings: Any) -> SecOpsCollectorEngine:
    """An engine searching the fake, configured with these settings."""
    client = SecOpsClient(
        session_with(fake),
        project_id="424430341464",
        region="us",
        customer_id=INSTANCE.rsplit("/", 1)[-1],
        sleep=lambda _: None,
    )
    source = MagicMock(spec=basic.Source)
    source.relevant_signatures_types = []
    engine = SecOpsCollectorEngine(
        name="Google SecOps",
        collector_id="google-secops--test",
        source=source,
        source_handler=MagicMock(spec_set=SourceHandler),
        oaev_api=MagicMock(spec_set=basic.OpenAEV),
        search=SecOpsSearch(client, sleep=lambda _: None),
        now=lambda: NOW,
    )
    engine.configure_engine(SourceConfigFactory.build(**settings))
    return engine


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
        "endTime": "2026-12-07T18:00:00Z",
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
