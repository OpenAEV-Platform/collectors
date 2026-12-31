"""Tests for the Splunk ES trace service."""

from datetime import datetime
from unittest.mock import Mock
from urllib.parse import unquote

import pytest
from src.collector.models import ExpectationResult
from src.services.client_api import SplunkESClientAPI
from src.services.exception import SplunkESValidationError
from src.services.trace_service import SplunkESTraceService
from tests.services.fixtures.factories import create_test_config

IMPLANT = (
    "oaev-implant-f47ae024-c801-40de-b37b-c94f43884fb4"
    "-agent-10a8dfeb-2068-4418-9762-d6e5ef3fc229"
)
START_DATE = "2026-12-14T15:42:48.161072835Z"
END_DATE = "2026-12-14T15:42:50.524073Z"
RULE = "ESCU - Suspicious Reg exe Process - Rule"


def _epoch(iso: str) -> int:
    return int(datetime.fromisoformat(iso).timestamp())


def _signature(sig_type: str, value: str) -> Mock:
    return Mock(type=Mock(value=sig_type), value=value)


def _expectation() -> Mock:
    return Mock(
        inject_expectation_signatures=[
            _signature("parent_process_name", IMPLANT),
            _signature("source_ipv4_address", "10.66.10.10"),
            _signature("start_date", START_DATE),
            _signature("end_date", END_DATE),
        ]
    )


def _service() -> SplunkESTraceService:
    """A trace service whose client builds the SPL of a custom template."""
    config = create_test_config()
    config.splunk_es.query_template = (
        "(index={alerts_index} OR index=risk) earliest={start_date} "
        "latest={end_date} | table _time, search_name, _raw"
    )
    return SplunkESTraceService(config, client_api=SplunkESClientAPI(config))


def _trace(alert_row: dict | None):
    result = ExpectationResult(
        expectation_id="exp-1",
        is_valid=True,
        expectation=_expectation(),
        matched_alerts=[{"target_ipv4_address": {"type": "simple", "data": ["dc01"]}}],
        matched_alert_row=alert_row,
    )
    [trace] = _service().create_traces_from_results([result], "collector-1")
    return trace


class TestSplunkESTraceServiceInit:
    """Test cases for SplunkESTraceService initialization."""

    def test_init_without_config_raises(self):
        """Initialization without a config raises a validation error."""
        with pytest.raises(SplunkESValidationError):
            SplunkESTraceService(config=None)

    def test_init_reuses_given_client(self):
        """A given client is reused, so the collector builds and logs a single one."""
        client_api = Mock()

        service = SplunkESTraceService(create_test_config(), client_api=client_api)

        assert service.client_api is client_api


class TestSplunkESTraceServiceUrl:
    """Test cases for the Detection trace link."""

    def test_link_opens_the_detection_search_on_splunk_web(self):
        """The link targets Splunk Web (port 8000) with the encoded Detection SPL."""
        client_api = Mock()
        client_api._build_search_criteria.return_value = Mock()
        client_api._build_spl_query.return_value = (
            'search index="_notable" src="1.2.3.4"'
        )
        service = SplunkESTraceService(create_test_config(), client_api=client_api)
        expectation = Mock(inject_expectation_signatures=[])

        url = service._build_trace_url_from_expectation(expectation)

        assert url == (
            "https://test-splunk.example.com:8000/en-US/app/search/search"
            "?q=search%20index%3D%22_notable%22%20src%3D%221.2.3.4%22"
        )

    def test_link_uses_the_configured_splunk_web_url(self):
        """A configured Splunk Web URL replaces the port-8000 guess."""
        client_api = Mock()
        client_api._build_search_criteria.return_value = Mock()
        client_api._build_spl_query.return_value = 'search index="_notable"'
        config = create_test_config()
        config.splunk_es.web_base_url = "https://splunk-web.example.com/"
        service = SplunkESTraceService(config, client_api=client_api)
        expectation = Mock(inject_expectation_signatures=[])

        url = service._build_trace_url_from_expectation(expectation)

        assert url == (
            "https://splunk-web.example.com/en-US/app/search/search"
            "?q=search%20index%3D%22_notable%22"
        )


class TestSplunkESTraceServiceMatchedAlert:
    """The trace names the rule of the matched alert and links to it."""

    def test_trace_is_named_after_the_rule_of_the_matched_alert(self):
        """The rule name tells the reader which detection fired."""
        trace = _trace({"_time": "2026-12-14T16:47:28.000+01:00", "search_name": RULE})

        assert trace.inject_expectation_trace_alert_name == RULE

    def test_trace_name_takes_the_first_value_of_a_multivalue_field(self):
        """A multivalue rule name field gives its first non-empty value."""
        trace = _trace({"rule_name": ["", RULE, "Other rule"]})

        assert trace.inject_expectation_trace_alert_name == RULE

    def test_trace_without_a_rule_name_keeps_the_generic_name(self):
        """With no rule name field, the name still says what matched."""
        trace = _trace(None)

        assert (
            trace.inject_expectation_trace_alert_name
            == "Splunk ES Detection Alert - Target IP"
        )

    def test_link_covers_an_alert_written_after_the_inject(self):
        """A rule writes its alert minutes after the inject: the link reaches it.

        Splunk's latest is exclusive, so the link ends one second after the
        alert, and filters on the implant name so only the matched alert shows.
        """
        trace = _trace(
            {
                "_time": "2026-12-14T16:47:28.000+01:00",
                "search_name": RULE,
                "_raw": f'search_name="{RULE}" parent_process_name="{IMPLANT}.exe"',
            }
        )

        link = unquote(trace.inject_expectation_trace_alert_link)
        assert f"earliest={_epoch(START_DATE.replace('835Z', 'Z'))} " in link
        assert f"latest={_epoch('2026-12-14T15:47:28+00:00') + 1} " in link
        assert link.endswith(f' | search "{IMPLANT}"')

    def test_link_ends_at_the_inject_end_for_an_alert_written_before_it(self):
        """An alert already in the inject window needs no extension."""
        trace = _trace({"_time": "2026-12-14T15:42:49.000+00:00", "_raw": IMPLANT})

        link = unquote(trace.inject_expectation_trace_alert_link)
        assert f"latest={_epoch('2026-12-14T15:42:50+00:00')} " in link

    def test_link_is_not_filtered_when_raw_lacks_the_implant_name(self):
        """A term filter searches _raw: without the name there, it would hide
        the alert, so the link keeps the whole search."""
        trace = _trace({"_time": "2026-12-14T15:47:28.000+00:00", "dest": IMPLANT})

        link = unquote(trace.inject_expectation_trace_alert_link)
        assert "| search" not in link
        assert link.endswith("| table _time, search_name, _raw")
