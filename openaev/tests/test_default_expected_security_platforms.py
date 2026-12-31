import pytest

from openaev.openaev_openaev import (
    DEFAULT_EXPECTED_SECURITY_PLATFORMS,
    add_logging_expectation,
    apply_default_expected_security_platforms,
)


def test_fills_defaults_for_declared_expectation_types():
    payload_information = {"payload_expectations": ["PREVENTION", "DETECTION"]}

    apply_default_expected_security_platforms(payload_information)

    assert payload_information["payload_expected_security_platforms"] == {
        "DETECTION": ["EDR", "XDR", "SIEM"],
        "PREVENTION": ["EDR", "XDR"],
    }


def test_fills_logging_defaults_when_logging_is_declared():
    payload_information = {
        "payload_expectations": ["PREVENTION", "DETECTION", "LOGGING"]
    }

    apply_default_expected_security_platforms(payload_information)

    assert payload_information["payload_expected_security_platforms"] == {
        "DETECTION": ["EDR", "XDR", "SIEM"],
        "LOGGING": ["EDR", "XDR", "SIEM"],
        "PREVENTION": ["EDR", "XDR"],
    }


def test_fills_defaults_only_for_declared_expectation_types():
    payload_information = {"payload_expectations": ["DETECTION"]}

    apply_default_expected_security_platforms(payload_information)

    assert payload_information["payload_expected_security_platforms"] == {
        "DETECTION": ["EDR", "XDR", "SIEM"],
    }


def test_ignores_expectation_types_without_defaults():
    payload_information = {"payload_expectations": ["MANUAL"]}

    apply_default_expected_security_platforms(payload_information)

    assert "payload_expected_security_platforms" not in payload_information


def test_explicit_value_takes_precedence():
    explicit = {"DETECTION": ["SIEM"]}
    payload_information = {
        "payload_expectations": ["PREVENTION", "DETECTION"],
        "payload_expected_security_platforms": explicit,
    }

    apply_default_expected_security_platforms(payload_information)

    assert payload_information["payload_expected_security_platforms"] == {
        "DETECTION": ["SIEM"],
    }


def test_explicit_empty_map_is_preserved():
    # An explicit empty map means "any platform" and must not be overwritten.
    payload_information = {
        "payload_expectations": ["PREVENTION", "DETECTION"],
        "payload_expected_security_platforms": {},
    }

    apply_default_expected_security_platforms(payload_information)

    assert payload_information["payload_expected_security_platforms"] == {}


def test_explicit_null_is_treated_as_missing():
    # A JSON null (Python None) means "not declared" and gets the defaults.
    payload_information = {
        "payload_expectations": ["PREVENTION", "DETECTION"],
        "payload_expected_security_platforms": None,
    }

    apply_default_expected_security_platforms(payload_information)

    assert payload_information["payload_expected_security_platforms"] == {
        "DETECTION": ["EDR", "XDR", "SIEM"],
        "PREVENTION": ["EDR", "XDR"],
    }


def test_payload_without_expectations_left_untouched():
    for payload_information in ({}, {"payload_expectations": []}):
        apply_default_expected_security_platforms(payload_information)

        assert "payload_expected_security_platforms" not in payload_information


def test_defaults_are_copied_per_payload():
    first = {"payload_expectations": ["DETECTION"]}
    second = {"payload_expectations": ["DETECTION"]}

    apply_default_expected_security_platforms(first)
    apply_default_expected_security_platforms(second)

    first["payload_expected_security_platforms"]["DETECTION"].append("NDR")

    assert second["payload_expected_security_platforms"]["DETECTION"] == [
        "EDR",
        "XDR",
        "SIEM",
    ]
    assert DEFAULT_EXPECTED_SECURITY_PLATFORMS["DETECTION"] == ["EDR", "XDR", "SIEM"]


@pytest.mark.parametrize(
    "expectations",
    [["PREVENTION", "DETECTION"], ["DETECTION"], ["PREVENTION"]],
)
def test_logging_added_to_detection_or_prevention(expectations):
    payload_information = {"payload_expectations": list(expectations)}

    add_logging_expectation(payload_information)

    assert payload_information["payload_expectations"] == [*expectations, "LOGGING"]


@pytest.mark.parametrize(
    "payload_information",
    [{"payload_expectations": []}, {"payload_expectations": ["MANUAL"]}],
)
def test_logging_not_added_without_detection_nor_prevention(payload_information):
    before = dict(payload_information)

    add_logging_expectation(payload_information)

    assert payload_information == before


@pytest.mark.parametrize("payload_information", [{}, {"payload_expectations": None}])
def test_entry_without_expectations_gets_platform_defaults_and_logging(
    payload_information,
):
    # The platform stores PREVENTION and DETECTION for such an entry.
    add_logging_expectation(payload_information)
    apply_default_expected_security_platforms(payload_information)

    assert payload_information["payload_expectations"] == [
        "PREVENTION",
        "DETECTION",
        "LOGGING",
    ]
    assert payload_information["payload_expected_security_platforms"] == {
        "DETECTION": ["EDR", "XDR", "SIEM"],
        "LOGGING": ["EDR", "XDR", "SIEM"],
        "PREVENTION": ["EDR", "XDR"],
    }


def test_logging_not_duplicated():
    payload_information = {"payload_expectations": ["DETECTION", "LOGGING"]}

    add_logging_expectation(payload_information)

    assert payload_information["payload_expectations"] == ["DETECTION", "LOGGING"]


def test_logging_gets_explicit_detection_platforms():
    payload_information = {
        "payload_expectations": ["DETECTION"],
        "payload_expected_security_platforms": {"DETECTION": ["SIEM"]},
    }

    add_logging_expectation(payload_information)

    platforms = payload_information["payload_expected_security_platforms"]
    assert platforms == {"DETECTION": ["SIEM"], "LOGGING": ["SIEM"]}
    platforms["LOGGING"].append("EDR")
    assert platforms["DETECTION"] == ["SIEM"]


def test_explicit_empty_map_is_preserved_when_adding_logging():
    # An explicit empty map means "any platform", for LOGGING too.
    payload_information = {
        "payload_expectations": ["DETECTION"],
        "payload_expected_security_platforms": {},
    }

    add_logging_expectation(payload_information)

    assert payload_information["payload_expectations"] == ["DETECTION", "LOGGING"]
    assert payload_information["payload_expected_security_platforms"] == {}


def test_manifest_entry_gets_logging_and_its_defaults():
    # Same order as the collector: LOGGING first, then the defaults.
    payload_information = {
        "payload_external_id": "native-payload",
        "payload_expectations": ["PREVENTION", "DETECTION"],
    }

    add_logging_expectation(payload_information)
    apply_default_expected_security_platforms(payload_information)

    assert payload_information["payload_expectations"] == [
        "PREVENTION",
        "DETECTION",
        "LOGGING",
    ]
    assert payload_information["payload_expected_security_platforms"] == {
        "DETECTION": ["EDR", "XDR", "SIEM"],
        "LOGGING": ["EDR", "XDR", "SIEM"],
        "PREVENTION": ["EDR", "XDR"],
    }
