"""Tests of the expectations the Atomic Red Team collector imports each payload with."""

from atomic_red_team.openaev_atomic_red_team import (
    EXPECTED_SECURITY_PLATFORMS,
    PAYLOAD_EXPECTATIONS,
)


def _upserted_payloads(collector):
    """Run one sync over the fixture and return the upserted payloads."""
    collector._process_message()
    return [call.args[0] for call in collector.api.payload.upsert.call_args_list]


def test_payloads_expect_logging_on_the_detection_platforms(collector):
    # Act
    payloads = _upserted_payloads(collector)

    # Assert
    assert payloads
    for payload in payloads:
        assert payload["payload_expectations"] == ["PREVENTION", "DETECTION", "LOGGING"]
        platforms = payload["payload_expected_security_platforms"]
        assert platforms["LOGGING"] == platforms["DETECTION"] == ["EDR", "XDR", "SIEM"]


def test_payloads_do_not_share_their_expectations(collector):
    # Arrange
    first, second = _upserted_payloads(collector)[:2]

    # Act
    first["payload_expectations"].append("MANUAL")
    first["payload_expected_security_platforms"]["LOGGING"].append("NDR")

    # Assert
    assert second["payload_expectations"] == ["PREVENTION", "DETECTION", "LOGGING"]
    assert second["payload_expected_security_platforms"]["LOGGING"] == [
        "EDR",
        "XDR",
        "SIEM",
    ]
    assert PAYLOAD_EXPECTATIONS == ["PREVENTION", "DETECTION", "LOGGING"]
    assert EXPECTED_SECURITY_PLATFORMS["LOGGING"] == ["EDR", "XDR", "SIEM"]
