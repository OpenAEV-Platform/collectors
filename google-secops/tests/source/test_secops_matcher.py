"""Detection mapping and the identifier match: exact, bounded and case-insensitive, never fuzzy."""

from datetime import UTC, datetime

import pytest

from src.source.secops_matcher import SecOpsDetection, identifier_of
from tests.factories import (
    MARKER,
    agent_expectation,
    detection,
    events,
    prevention_expectation,
    with_identifier,
    without_identifier,
)

INJECT = "5a1f3c2e-0b7d-4e8a-9c61-2f4d8b7e1a90"
AGENT = "c3e9a7b1-4d2f-4f0a-8b5e-6a1d9c2e7f43"
OTHER_INJECT = INJECT[:-1] + "f"
OTHER_AGENT = AGENT[:-1] + "f"


def test_a_detection_maps_its_id_time_rule_and_events() -> None:
    mapped = SecOpsDetection.from_collection(detection())
    assert mapped.id == "de_11b41b06-d240-608b-eb4e-adaf4867bb61"
    assert mapped.type == "RULE_DETECTION"
    assert mapped.detection_time == datetime(2026, 12, 7, 14, 47, 29, tzinfo=UTC)
    assert mapped.rule_id == "ru_7f1c2a9e-3b4d-4e5f-8a6b-1c2d3e4f5a6b"
    assert mapped.rule_name == "oaev_discovery_implant_child"
    assert mapped.alert_state == "ALERTING"
    assert mapped.events == events(detection())


def test_a_detection_without_rule_is_named_by_its_type() -> None:
    raw = detection()
    raw.pop("detection")
    mapped = SecOpsDetection.from_collection(raw)
    assert mapped.rule_name is None
    assert mapped.name == "RULE_DETECTION"


@pytest.mark.parametrize(
    "fixture",
    [
        "rule_detection_alerting",
        "rule_detection_not_alerting",
        "curated_gcti_finding",
        "forwarded_mde_alert",
    ],
)
def test_detections_carrying_the_identifier_match(fixture: str) -> None:
    mapped = SecOpsDetection.from_collection(detection(fixture))
    assert mapped.identifiers == {MARKER}
    assert mapped.carries(agent_expectation())


def test_a_detection_without_identifier_does_not_match_on_it() -> None:
    for raw in (
        detection("rule_detection_netexe_only"),
        without_identifier(detection()),
    ):
        mapped = SecOpsDetection.from_collection(raw)
        assert mapped.identifiers == set()
        assert not mapped.carries(agent_expectation())


def test_the_identifier_matches_whatever_its_case() -> None:
    mapped = SecOpsDetection.from_collection(
        with_identifier(detection(), MARKER.upper())
    )
    assert mapped.carries(agent_expectation())


def test_the_identifier_matches_in_a_command_line() -> None:
    raw = without_identifier(detection())
    events(raw)[0]["target"]["process"][
        "commandLine"
    ] = f'"C:\\agent\\{MARKER}.exe" --run'
    assert SecOpsDetection.from_collection(raw).carries(agent_expectation())


@pytest.mark.parametrize(
    "near_miss",
    [
        f"oaev-implant-{OTHER_INJECT}-agent-{AGENT}",
        f"oaev-implant-{INJECT}-agent-{OTHER_AGENT}",
        f"{MARKER}x",
        f"{MARKER}-2",
        f"x{MARKER}",
        f"oaev-implant-{INJECT}",
    ],
    ids=[
        "other inject",
        "other agent",
        "suffix",
        "dashed suffix",
        "prefix",
        "inject only",
    ],
)
def test_a_similar_identifier_does_not_match(near_miss: str) -> None:
    mapped = SecOpsDetection.from_collection(with_identifier(detection(), near_miss))
    assert not mapped.carries(agent_expectation())


def test_another_attacks_identifier_is_recognised_as_foreign() -> None:
    other = f"oaev-implant-{INJECT}-agent-{OTHER_AGENT}"
    mapped = SecOpsDetection.from_collection(with_identifier(detection(), other))
    assert mapped.identifiers == {other}
    assert mapped.foreign_to(agent_expectation())
    assert not SecOpsDetection.from_collection(detection()).foreign_to(
        agent_expectation()
    )


def test_an_expectation_without_identifier_is_never_matched_on_it() -> None:
    assert identifier_of(agent_expectation(None)) is None
    assert not SecOpsDetection.from_collection(detection()).carries(
        agent_expectation(None)
    )


def test_snake_case_fields_are_read_too() -> None:
    raw = without_identifier(detection())
    event = events(raw)[0]
    event["principal"]["process"]["file"] = {"full_path": f"C:\\{MARKER}.exe"}
    assert SecOpsDetection.from_collection(raw).carries(agent_expectation())


def test_prevention_expectations_carry_no_identifier_to_match() -> None:
    assert not SecOpsDetection.from_collection(detection()).carries(
        prevention_expectation()
    )
