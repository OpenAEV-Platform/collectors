"""MVP 1 scenarios (Detection), as pending tests.

One test per scenario the collector's first release must pass. Each is marked ``xfail(strict=True)`` with the
chunk that makes it pass: when that chunk lands, the test body is written and the mark removed, and a scenario
that passes while still marked fails the suite.
"""

from datetime import timedelta
from typing import Any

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
    marker,
    results_page,
    same_endpoint_pair,
    with_identifier,
    with_network,
    without_identifier,
)
from tests.fake_secops import FakeSecOps


def network_detection(**network: Any) -> dict[str, Any]:
    """The real detection without its identifier, naming only these addresses and hosts."""
    raw = without_identifier(detection())
    for event in events(raw):
        event.pop("principal", None)
        event.pop("target", None)
    return with_network(raw, **network)


def pending(chunk: str, what: str):  # type: ignore[no-untyped-def]
    """Mark a scenario as waiting for its chunk."""
    return pytest.mark.xfail(
        reason=f"{chunk}: {what}", strict=True, raises=NotImplementedError
    )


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


@pending("C7", "verdicts")
def test_prevention_expectations_are_never_answered() -> None:
    """Given a pending Prevention expectation,
    when a cycle runs, even with a detection carrying its identifier,
    then no result is written for it and no search is made for it."""
    raise NotImplementedError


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
    assert {r.matched_alerts[0]["matched_on"] for r in results} == {
        "target_hostname_address"
    }


@pending("C7", "a later cycle")
def test_positive_answer_arriving_in_a_later_cycle() -> None:
    """Given a cycle that found nothing for an expectation,
    when a matching detection appears before the wait has passed,
    then a later cycle marks it Detected."""
    raise NotImplementedError


# ---- A failed or blind look never produces a negative --------------------------------------------------------


@pending("C7", "failures leave expectations pending")
@pytest.mark.parametrize(
    "cause",
    [
        "unreachable",
        "server error",
        "401",
        "403",
        "429",
        "search failed",
        "session expired",
        "partial result",
    ],
)
def test_secops_cannot_answer(cause: str) -> None:
    """Given pending Detection expectations,
    when the search that covers them fails,
    then they stay pending, no result is written, and the reason is logged.
    """
    raise NotImplementedError


@pending("C2", "missing access")
def test_missing_access_is_reported() -> None:
    """Given a service account that lacks an access,
    when the collector starts,
    then it reports which access is missing and writes no result."""
    raise NotImplementedError


# ---- Waiting for SecOps before concluding anything ------------------------------------------------------------


@pending("C7", "the wait")
def test_clean_miss_before_the_grace_window() -> None:
    """Given complete searches with no match,
    when the attack's end plus the wait has not passed,
    then the expectation stays pending."""
    raise NotImplementedError


@pending("C7", "Not Detected")
def test_not_detected_after_the_wait() -> None:
    """Given complete searches since the attack's start with no match,
    when the attack's end plus the wait has passed,
    then the expectation is marked Not Detected."""
    raise NotImplementedError


# ---- Coverage ------------------------------------------------------------------------------------------------


@pending("C8", "coverage within the quota")
def test_every_expectation_is_looked_up_before_it_expires() -> None:
    """Given more pending expectations than one search covers,
    when cycles run within the searches allowed per cycle,
    then every expectation is looked up at least once before it expires.
    """
    raise NotImplementedError


# ---- Traces --------------------------------------------------------------------------------------------------


@pending("C9", "evidence time")
def test_evidence_time_is_the_events_own_time() -> None:
    """Given a match,
    then the trace carries the detection's own time, not the cycle's."""
    raise NotImplementedError


@pending("C9", "trace content")
def test_trace_names_the_rule_links_back_and_says_what_matched() -> None:
    """Given a match,
     then the trace carries the rule name, a stable link to the detection, and the signature that matched
    ."""
    raise NotImplementedError


@pending("C9", "crash between verdict and trace")
def test_crash_between_verdict_and_trace() -> None:
    """Given a verdict written and the collector stopped before its trace,
    when the next cycle runs,
    then the trace is written once, and no verdict is written twice."""
    raise NotImplementedError
