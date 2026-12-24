"""The detection query of a batch: what it searches for, escaped, and over which time range."""

from datetime import UTC, datetime, timedelta

import pytest
from pyoaev.apis.inject_expectation.model import (  # type: ignore[import-untyped]
    DetectionExpectation,
)

from src.source import signature_compat
from src.source.secops_query import BatchTargets, build_query, time_range
from tests.factories import (
    ATTACK_END,
    ATTACK_START,
    MARKER,
    agent_expectation,
    injector_expectation,
    prevention_expectation,
)

EVENT = "detection.collection_elements.references.event"


def test_an_agent_attack_gives_its_identifier_address_host_and_dates() -> None:
    targets = BatchTargets.of([agent_expectation(source_ip="10.10.5.4")])
    assert targets.identifiers == (MARKER,)
    assert targets.addresses == ("10.10.20.31", "10.10.5.4")
    assert targets.hosts == ("win-target-01",)
    assert targets.earliest_start == ATTACK_START


def test_an_injector_attack_is_read_through_the_compatibility_layer() -> None:
    assert signature_compat.install()
    expectation = DetectionExpectation(api_client=None, **injector_expectation())
    targets = BatchTargets.of([expectation])
    assert targets.identifiers == ()
    assert targets.addresses == ("10.10.20.31", "10.10.5.4")
    assert targets.earliest_start == ATTACK_START


def test_prevention_expectations_add_nothing() -> None:
    assert BatchTargets.of([prevention_expectation()]).empty


def test_values_shared_by_a_batch_are_searched_once() -> None:
    first = agent_expectation()
    second = agent_expectation(
        "oaev-implant-x-agent-y", start=ATTACK_START - timedelta(minutes=5)
    )
    targets = BatchTargets.of([first, second, agent_expectation()])
    assert targets.identifiers == (MARKER, "oaev-implant-x-agent-y")
    assert targets.addresses == ("10.10.20.31",)
    assert targets.earliest_start == ATTACK_START - timedelta(minutes=5)


def test_the_query_of_an_agent_attack() -> None:
    query = build_query(BatchTargets.of([agent_expectation()]))
    escaped = MARKER
    assert query == (
        'detection.id != "" and ('
        f"{EVENT}.principal.process.file.full_path = /{escaped}/ nocase"
        f" or {EVENT}.target.process.file.full_path = /{escaped}/ nocase"
        f" or {EVENT}.principal.process.command_line = /{escaped}/ nocase"
        f" or {EVENT}.target.process.command_line = /{escaped}/ nocase"
        f' or {EVENT}.principal.ip = "10.10.20.31"'
        f' or {EVENT}.target.ip = "10.10.20.31"'
        f' or {EVENT}.principal.hostname = "win-target-01" nocase'
        f' or {EVENT}.target.hostname = "win-target-01" nocase'
        f' or {EVENT}.principal.asset.hostname = "win-target-01" nocase'
        f' or {EVENT}.target.asset.hostname = "win-target-01" nocase'
        ")"
    )


@pytest.mark.parametrize(
    ("identifier", "literal"),
    [
        ("a/b", r"a\/b"),
        ("a.b*c", r"a\.b\*c"),
        ("(a)|[b]{c}", r"\(a\)\|\[b\]\{c\}"),
        ("a\\b", r"a\\b"),
        ("^a$?+", r"\^a\$\?\+"),
    ],
)
def test_identifiers_are_matched_literally(identifier: str, literal: str) -> None:
    query = build_query(
        BatchTargets.of(
            [agent_expectation(identifier, target_ip=None, target_host=None)]
        )
    )
    assert f"full_path = /{literal}/ nocase" in query


def test_addresses_and_hosts_are_quoted_literally() -> None:
    query = build_query(
        BatchTargets.of(
            [agent_expectation(None, target_ip=None, target_host='host" or 1=1 \\')]
        )
    )
    assert 'hostname = "host\\" or 1=1 \\\\" nocase' in query


def test_an_empty_batch_has_no_query() -> None:
    with pytest.raises(ValueError):
        build_query(BatchTargets.of([]))


def test_the_time_range_starts_a_margin_before_the_earliest_attack() -> None:
    now = datetime(2026, 12, 7, 18, 0, tzinfo=UTC)
    targets = BatchTargets.of([agent_expectation()])
    assert time_range(targets, timedelta(hours=1), now) == (
        ATTACK_START - timedelta(hours=1),
        now,
    )
