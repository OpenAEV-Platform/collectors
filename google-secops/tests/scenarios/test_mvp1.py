"""MVP 1 scenarios (Detection), end to end through the engine.

One test per scenario the collector's first release must pass, each driving the engine against the fake
Google SecOps.
"""

import logging
from collections.abc import Callable
from datetime import timedelta
from typing import Any
from unittest.mock import MagicMock

import pytest
from pyoaev.apis.inject_expectation.model import (  # type: ignore[import-untyped]
    DetectionExpectation,
)

from src.source import signature_compat
from tests.engines import engine_for
from tests.factories import (
    ATTACK_END,
    ATTACK_START,
    MARKER,
    agent_expectation,
    detection,
    events,
    injector_expectation,
    load,
    marker,
    prevention_expectation,
    results_page,
    same_endpoint_pair,
    with_identifier,
    with_network,
    without_identifier,
)
from tests.fake_secops import Failure, FakeSecOps

AFTER_THE_WAIT = ATTACK_END + timedelta(hours=3)


def traces_sent(engine: Any, expectation: Any) -> list[dict[str, Any]]:
    """The trace payloads a cycle over one pending expectation sends."""
    engine._fetch_expectations = lambda: [expectation]
    engine.expectation_uploader = MagicMock()
    sent: list[dict[str, Any]] = []
    engine.trace_uploader.bulk_upload_data = lambda traces: sent.extend(
        t.to_api_dict() for t in traces
    )
    engine.run_engine()
    return sent


class Platform:
    """The platform's side: a trace is stored once per expectation, collector, link and name."""

    def __init__(self) -> None:
        self.traces: set[tuple[str, str, str, str]] = set()
        self.verdicts: dict[str, list[str]] = {}

    def store_traces(self, traces: Any) -> None:
        for trace in traces:
            payload = trace.to_api_dict()
            self.traces.add(
                tuple(
                    payload[f"inject_expectation_trace_{key}"]
                    for key in ("expectation", "source_id", "alert_link", "alert_name")
                )
            )

    def store_verdicts(self, verdicts: Any) -> None:
        for expectation_id, verdict in verdicts.items():
            self.verdicts.setdefault(expectation_id, []).append(verdict["result"])

    def crash(self, _: Any) -> None:
        raise RuntimeError("collector stopped")

    def pending(self, expectations: list[Any]) -> list[Any]:
        return [
            e for e in expectations if str(e.inject_expectation_id) not in self.verdicts
        ]


def network_detection(**network: Any) -> dict[str, Any]:
    """The real detection without its identifier, naming only these addresses and hosts."""
    raw = without_identifier(detection())
    for event in events(raw):
        event.pop("principal", None)
        event.pop("target", None)
    return with_network(raw, **network)


# ---- Detection expectations are answered from SecOps detections ---------------------------------------------


def test_a_detection_carries_the_marker(fake_secops: FakeSecOps) -> None:
    """Given a pending Detection expectation of an agent attack,
    when a Google SecOps detection's events carry its exact identifier,
    then the expectation is marked Detected."""
    expectation = agent_expectation()
    fake_secops.serve_pages(results_page([detection()]))
    results = engine_for(fake_secops)._process_batch([expectation])
    assert [(r.expectation_id, r.to_result_text()) for r in results] == [
        (str(expectation.inject_expectation_id), "Detected")
    ]


def test_prevention_expectations_are_never_answered(fake_secops: FakeSecOps) -> None:
    """Given a pending Prevention expectation,
    when a cycle runs, even with a detection carrying its identifier,
    then no result is written for it and no search is made for it."""
    engine = engine_for(fake_secops, now=AFTER_THE_WAIT)
    assert engine._process_batch([prevention_expectation()]) == []
    assert fake_secops.calls == []


@pytest.mark.parametrize(
    "near_miss",
    [
        MARKER.replace("-agent-", "0-agent-", 1),
        MARKER[:-1] + "f",
        MARKER + "x",
    ],
    ids=[
        "other inject, same prefix",
        "same inject, other agent",
        "marker with a suffix",
    ],
)
def test_marker_must_be_present_not_merely_similar(
    fake_secops: FakeSecOps, near_miss: str
) -> None:
    """Given a pending Detection expectation,
    when a detection carries an identifier that only looks like its own,
    then it does not match on the identifier."""
    fake_secops.serve_pages(results_page([with_identifier(detection(), near_miss)]))
    expectation = agent_expectation(target_ip=None, target_host=None)
    assert engine_for(fake_secops)._process_batch([expectation]) == []


def test_another_attacks_identifier_never_matches(fake_secops: FakeSecOps) -> None:
    """Given a detection carrying another attack's identifier and this attack's IP address,
    then it does not match this expectation, on the identifier or on the address.
    """
    fake_secops.serve_pages(results_page([with_identifier(detection(), marker())]))
    assert engine_for(fake_secops)._process_batch([agent_expectation()]) == []


@pytest.mark.parametrize(
    ("expectation", "network"),
    [
        (
            {"source_ip": "10.10.5.4", "target_ip": None, "target_host": None},
            {"principal_ip": ["10.10.5.4"]},
        ),
        (
            {"target_ip": "10.10.20.31", "target_host": None},
            {"target_ip": ["10.10.20.31"]},
        ),
        (
            {"target_ip": "2001:db8::31", "target_host": None},
            {"target_ip": ["2001:db8::31"]},
        ),
        (
            {"target_ip": None, "target_host": "win-target-01"},
            {"target_host": "win-target-01"},
        ),
    ],
    ids=["source IP", "target IP", "IPv6", "target host"],
)
def test_ip_or_host_within_the_window_matches(
    fake_secops: FakeSecOps, expectation: dict[str, Any], network: dict[str, Any]
) -> None:
    """Given a pending Detection expectation without an identifier match,
    when a detection's event names its address or host between start minus the margin and end plus it,
    then the expectation is marked Detected."""
    fake_secops.serve_pages(results_page([network_detection(at=ATTACK_END, **network)]))
    results = engine_for(fake_secops)._process_batch([agent_expectation(**expectation)])
    assert [r.to_result_text() for r in results] == ["Detected"]


def test_same_ip_outside_the_window_does_not_match(fake_secops: FakeSecOps) -> None:
    """Given a detection naming the attack's address beyond the margin,
    then it does not match."""
    late = ATTACK_END + timedelta(hours=1, minutes=1)
    fake_secops.serve_pages(
        results_page([network_detection(target_ip=["10.10.20.31"], at=late)])
    )
    expectation = agent_expectation(target_host=None)
    assert engine_for(fake_secops)._process_batch([expectation]) == []


def test_injector_attack_matches_on_its_ip_address(fake_secops: FakeSecOps) -> None:
    """Given a NetExec or Nmap expectation in the injectors' spelling (source_ipv4, start_time),
    when a detection names its target address in the window,
    then the expectation is marked Detected."""
    signature_compat.install()
    expectation = DetectionExpectation(api_client=None, **injector_expectation())
    fake_secops.serve_pages(
        results_page([network_detection(target_ip=["10.10.20.31"], at=ATTACK_START)])
    )
    results = engine_for(fake_secops)._process_batch([expectation])
    assert [r.to_result_text() for r in results] == ["Detected"]


def test_two_attacks_on_one_endpoint_both_match(fake_secops: FakeSecOps) -> None:
    """Given two attacks on the same endpoint at the same time,
    when one detection names that endpoint,
    then both get an IP or host match, and the trace says which signature matched.
    """
    first, second = same_endpoint_pair()
    fake_secops.serve_pages(
        results_page([network_detection(target_host="win-target-01", at=ATTACK_START)])
    )
    results = engine_for(fake_secops)._process_batch([first, second])
    assert [r.expectation_id for r in results] == [
        str(first.inject_expectation_id),
        str(second.inject_expectation_id),
    ]
    assert {r.matched_alerts[0]["metadata"]["matched_on"] for r in results} == {
        "target_hostname_address"
    }


def test_positive_answer_arriving_in_a_later_cycle(fake_secops: FakeSecOps) -> None:
    """Given a cycle that found nothing for an expectation,
    when a matching detection appears before the wait has passed,
    then a later cycle marks it Detected."""
    expectation = agent_expectation()
    fake_secops.serve_pages(load("searched_results_empty.json"))
    assert engine_for(fake_secops)._process_batch([expectation]) == []

    fake_secops.serve_pages(results_page([detection()]))
    results = engine_for(fake_secops)._process_batch([expectation])
    assert [r.to_result_text() for r in results] == ["Detected"]


# ---- A failed or blind look never produces a negative --------------------------------------------------------


FAILURES: dict[str, Callable[[FakeSecOps], object]] = {
    "unreachable": lambda f: f.fail("submit", Failure(refuse=True)),
    "server error": lambda f: f.fail(
        "submit", Failure(500, "errors/500_internal.json")
    ),
    "401": lambda f: f.fail("submit", Failure(401, "errors/401_unauthenticated.json")),
    "403": lambda f: f.fail(
        "submit", Failure(403, "errors/403_permission_denied.json")
    ),
    "429": lambda f: f.fail(
        "submit", Failure(429, "errors/429_resource_exhausted.json")
    ),
    "search failed": lambda f: f.polls.extendleft([load("operation_error.json")]),
    "session expired": lambda f: f.fail(
        "page", Failure(404, "errors/404_session_expired.json")
    ),
    "partial result": lambda f: f.serve_pages(results_page([], total=2)),
}


@pytest.mark.parametrize("cause", FAILURES)
def test_secops_cannot_answer(
    fake_secops: FakeSecOps, cause: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Given pending Detection expectations, long past the wait,
    when the search that covers them fails,
    then they stay pending, no result is written, and the reason is logged."""
    fake_secops.polls.clear()
    fake_secops.polls.append(load("operation_done.json"))
    FAILURES[cause](fake_secops)
    engine = engine_for(fake_secops, now=AFTER_THE_WAIT)
    with caplog.at_level(logging.WARNING):
        assert engine._process_batch([agent_expectation(), agent_expectation()]) == []
    assert "2 expectation(s) left pending" in caplog.text


def test_missing_access_is_reported(
    fake_secops: FakeSecOps, caplog: pytest.LogCaptureFixture
) -> None:
    """Given a service account that lacks an access,
    when the collector starts,
    then it reports which access is missing and writes no result."""
    fake_secops.fail("submit", Failure(403, "errors/403_permission_denied.json"))
    engine = engine_for(fake_secops, now=AFTER_THE_WAIT, probed=False)
    engine._fetch_expectations = lambda: [agent_expectation()]  # type: ignore[method-assign]
    engine.expectation_uploader = MagicMock()
    engine.trace_uploader = MagicMock()
    with caplog.at_level(logging.ERROR):
        engine.run_engine()
    assert "lacks chronicle.searchQueries.search" in caplog.text
    engine.expectation_uploader.upload_data.assert_not_called()
    engine.trace_uploader.upload_data.assert_not_called()


# ---- Waiting for SecOps before concluding anything ------------------------------------------------------------


def test_clean_miss_before_the_grace_window(fake_secops: FakeSecOps) -> None:
    """Given complete searches with no match,
    when the attack's end plus the wait has not passed,
    then the expectation stays pending."""
    fake_secops.serve_pages(load("searched_results_empty.json"))
    just_before = ATTACK_END + timedelta(hours=2) - timedelta(seconds=1)
    engine = engine_for(fake_secops, now=just_before)
    assert engine._process_batch([agent_expectation()]) == []


def test_not_detected_after_the_wait(fake_secops: FakeSecOps) -> None:
    """Given complete searches since the attack's start with no match,
    when the attack's end plus the wait has passed,
    then the expectation is marked Not Detected."""
    fake_secops.serve_pages(load("searched_results_empty.json"))
    expectation = agent_expectation()
    results = engine_for(
        fake_secops, now=ATTACK_END + timedelta(hours=2)
    )._process_batch([expectation])
    assert [(r.expectation_id, r.to_result_text()) for r in results] == [
        (str(expectation.inject_expectation_id), "Not Detected")
    ]


# ---- Coverage ------------------------------------------------------------------------------------------------


def test_every_expectation_is_looked_up_before_it_expires(
    fake_secops: FakeSecOps,
) -> None:
    """Given more pending expectations than one search covers,
    when cycles run within the searches allowed per cycle,
    then every expectation is looked up at least once before it expires."""
    pending = [
        agent_expectation(
            marker(),
            target_ip=None,
            target_host=None,
            start=ATTACK_START - timedelta(minutes=n),
            end=ATTACK_END - timedelta(minutes=n),
        )
        for n in range(6)
    ]
    identifiers = {e.inject_expectation_signatures[0].value for e in pending}
    fake_secops.serve_pages(load("searched_results_empty.json"))
    engine = engine_for(
        fake_secops,
        now=AFTER_THE_WAIT,
        expectation_batch_size=2,
        max_searches_per_cycle=1,
    )
    engine.trace_uploader = MagicMock()
    for _ in range(3):
        engine._fetch_expectations = lambda: list(pending)  # type: ignore[method-assign]
        engine.expectation_uploader = MagicMock()
        engine.run_engine()
        answered = {
            r.expectation_id
            for r in engine.expectation_uploader.upload_data.call_args.args[0]
        }
        pending = [e for e in pending if str(e.inject_expectation_id) not in answered]
    assert pending == []
    searched = " ".join(fake_secops.queries())
    assert all(identifier in searched for identifier in identifiers)
    assert len(fake_secops.queries()) == 3


# ---- Traces --------------------------------------------------------------------------------------------------


def test_evidence_time_is_the_events_own_time(fake_secops: FakeSecOps) -> None:
    """Given a match,
    then the trace carries the detection's own time, not the cycle's."""
    payload = traces_sent(
        engine_for(fake_secops, now=AFTER_THE_WAIT), agent_expectation()
    )
    assert [t["inject_expectation_trace_date"] for t in payload] == [
        detection()["detectionTime"]
    ]


def test_trace_names_the_rule_links_back_and_says_what_matched(
    fake_secops: FakeSecOps,
) -> None:
    """Given a match,
    then the trace carries the rule name, a stable link to the detection, and the signature that matched.
    """
    raw = detection()
    (trace,) = traces_sent(engine_for(fake_secops), agent_expectation())
    assert (
        trace["inject_expectation_trace_alert_name"] == raw["detection"][0]["ruleName"]
    )
    assert trace["inject_expectation_trace_alert_link"].endswith(f"alertId={raw['id']}")
    assert (
        trace["inject_expectation_trace_metadata"]["matched_on"]
        == "parent_process_name"
    )
    assert trace["inject_expectation_trace_metadata"]["matched_value"] == MARKER


def test_crash_between_verdict_and_trace(fake_secops: FakeSecOps) -> None:
    """Given a verdict written and the collector stopped before its trace,
    when the next cycle runs,
    then the trace is written once, and no verdict is written twice."""
    expectation = agent_expectation()
    platform = Platform()
    engine = engine_for(fake_secops)
    engine.trace_uploader.bulk_upload_data = platform.store_traces  # type: ignore[method-assign]
    engine.expectation_uploader.bulk_upload_data = platform.crash  # type: ignore[method-assign]
    engine._fetch_expectations = lambda: platform.pending([expectation])  # type: ignore[method-assign]
    with pytest.raises(Exception):
        engine.run_engine()

    engine.expectation_uploader.bulk_upload_data = platform.store_verdicts  # type: ignore[method-assign]
    engine.run_engine()
    engine.run_engine()

    assert len(platform.traces) == 1
    assert list(platform.verdicts.values()) == [["Detected"]]
