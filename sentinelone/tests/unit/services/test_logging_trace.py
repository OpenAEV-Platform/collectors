"""Tests for the Logging trace builder and the trace payload."""

import re
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
from pyoaev.apis.inject_expectation_trace import TraceMatchType
from src.services.exception import SentinelOneDataConversionError
from src.services.logging_fetch import LoggingEvent
from src.services.logging_matcher import Match
from src.services.logging_query import LoggingQuery
from src.services.logging_trace import build_logging_trace

START = datetime(2026, 11, 24, 8, 0, 0, tzinfo=timezone.utc)
END = datetime(2026, 11, 24, 9, 0, 1, tzinfo=timezone.utc)
FILTER = "dataSource.name='SentinelOne' (src.process.name contains:anycase 'oaev')"
CONSOLE = "https://usea1-partners.sentinelone.net/"


def _query() -> LoggingQuery:
    """Build a Logging query with a fixed window."""
    return LoggingQuery(
        filter=FILTER,
        markers=[],
        source_ips=[],
        target_ips=[],
        start=START,
        end=END,
        inject_start=START,
        inject_end=END,
    )


def _match(**fields) -> Match:
    """Build a marker match on an event at 08:30:15.900."""
    event = LoggingEvent(
        event_time=datetime(2026, 11, 24, 8, 30, 15, 900000, tzinfo=timezone.utc),
        **fields,
    )
    return Match(TraceMatchType.MARKER, event)


def _build(match: Match, base_url: str = CONSOLE, self_hosted: bool = False):
    """Build the trace of a match with fixed IDs."""
    return build_logging_trace(
        match, _query(), "expectation-1", "collector-1", base_url, self_hosted
    )


def test_trace_keeps_the_event_date_and_match_type():
    """The trace says when the event happened and which signal matched."""
    # Act
    trace = _build(_match(event_id="01JABC"))

    # Assert
    assert trace.inject_expectation_trace_date == "2026-11-24T08:30:15Z"  # noqa: S101
    assert trace.inject_expectation_trace_match_type == (  # noqa: S101
        TraceMatchType.MARKER
    )
    assert trace.inject_expectation_trace_expectation == "expectation-1"  # noqa: S101
    assert trace.inject_expectation_trace_source_id == "collector-1"  # noqa: S101


@pytest.mark.parametrize(
    "fields, expected",
    [
        (
            {
                "event_type": "Process Creation",
                "tgt_process_name": "powershell.exe",
                "src_process_name": "cmd.exe",
            },
            "Process Creation on meereen: powershell.exe",
        ),
        (
            {"event_type": "File Creation", "src_process_name": "cmd.exe"},
            "File Creation on meereen: by cmd.exe",
        ),
        (
            {
                "event_type": "File Deletion",
                "src_process_name": "cmd.exe",
                "tgt_file_name": "report.txt",
            },
            "File Deletion on meereen: report.txt by cmd.exe",
        ),
        (
            {
                "event_type": "Behavioral Indicators",
                "src_process_name": "cmd.exe",
                "indicator_name": "MaliciousAttackSequence",
            },
            "Behavioral Indicators on meereen: MaliciousAttackSequence by cmd.exe",
        ),
        (
            {"event_type": "File Deletion", "tgt_file_name": "report.txt"},
            "File Deletion on meereen: report.txt",
        ),
        (
            {
                "event_type": "IP Connect",
                "src_process_name": "cmd.exe",
                "src_ip": "10.66.30.12",
                "dst_ip": "5.135.76.6",
            },
            "IP Connect on meereen: 10.66.30.12 → 5.135.76.6",
        ),
        (
            {"event_type": "DNS Resolved"},
            "DNS Resolved on meereen",
        ),
    ],
)
def test_trace_name_says_what_happened(fields, expected):
    """The name shows the IPs, the process created, or the file or indicator and who acted."""
    trace = _build(_match(endpoint_name="meereen", event_id="01JABC", **fields))

    assert trace.inject_expectation_trace_alert_name == expected  # noqa: S101


def test_trace_name_without_type_machine_or_id():
    """Missing event fields still give a readable name; a fingerprint names the event."""
    trace = _build(_match())

    assert re.fullmatch(  # noqa: S101
        r"Unknown event on unknown machine \(event [0-9a-f]{12}\)",
        trace.inject_expectation_trace_alert_name,
    )


def test_id_less_events_with_the_same_details_and_time_get_distinct_names():
    """Same time, link and displayed details: only the parent process differs."""
    first = _build(_match(endpoint_name="meereen", src_parent_process_name="a.exe"))
    second = _build(_match(endpoint_name="meereen", src_parent_process_name="b.exe"))
    first_again = _build(
        _match(endpoint_name="meereen", src_parent_process_name="a.exe")
    )

    assert first.inject_expectation_trace_alert_link == (  # noqa: S101
        second.inject_expectation_trace_alert_link
    )
    assert first.inject_expectation_trace_alert_name != (  # noqa: S101
        second.inject_expectation_trace_alert_name
    )
    # Stable: a trace sent again is still recognized as the same one.
    assert first.inject_expectation_trace_alert_name == (  # noqa: S101
        first_again.inject_expectation_trace_alert_name
    )


def test_event_with_an_id_has_no_fingerprint_in_its_name():
    """Its own link already keeps it apart: the name stays short."""
    trace = _build(_match(endpoint_name="meereen", event_id="01JABC"))

    assert "(event" not in trace.inject_expectation_trace_alert_name  # noqa: S101


def test_two_events_of_the_same_kind_get_different_links():
    """Each event gets its own trace: its ID is in the link, not in the name."""
    # Act
    first = _build(_match(event_type="Process Creation", event_id="1"))
    second = _build(_match(event_type="Process Creation", event_id="2"))

    # Assert
    assert first.inject_expectation_trace_alert_name == (  # noqa: S101
        second.inject_expectation_trace_alert_name
    )
    assert first.inject_expectation_trace_alert_link != (  # noqa: S101
        second.inject_expectation_trace_alert_link
    )


def test_sdl_link_adds_the_event_id_to_the_logging_filter():
    """The link keeps the Logging search and opens only this event."""
    # Act
    link = _build(_match(event_id="01J'ABC")).inject_expectation_trace_alert_link

    # Assert
    params = parse_qs(urlsplit(link).query)
    assert params["filter"] == [f"{FILTER} event.id = '01J\\'ABC'"]  # noqa: S101
    assert params["startTime"] == [str(int(START.timestamp() * 1000))]  # noqa: S101
    assert params["endTime"] == [str(int(END.timestamp() * 1000))]  # noqa: S101
    assert " " not in link  # noqa: S101


def test_sdl_link_without_event_id_opens_the_logging_search():
    """Without an event ID, the link carries the Logging filter and the window."""
    # Act
    link = _build(_match()).inject_expectation_trace_alert_link

    # Assert
    parts = urlsplit(link)
    params = parse_qs(parts.query)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == (  # noqa: S101
        "https://usea1-partners.sentinelone.net/events/search"
    )
    assert params["_categoryId"] == ["eventSearch"]  # noqa: S101
    assert params["filter"] == [FILTER]  # noqa: S101
    assert params["startTime"] == [str(int(START.timestamp() * 1000))]  # noqa: S101
    assert params["endTime"] == [str(int(END.timestamp() * 1000))]  # noqa: S101
    assert " " not in link  # noqa: S101


def test_self_hosted_link_is_the_console_root():
    """Deep Visibility consoles have no Event Search page."""
    link = _build(_match(), self_hosted=True).inject_expectation_trace_alert_link

    assert link == "https://usea1-partners.sentinelone.net"  # noqa: S101


def test_missing_console_url_is_a_conversion_error():
    """A trace needs a link: an empty console URL cannot give one."""
    with pytest.raises(SentinelOneDataConversionError):
        _build(_match(), base_url="")


def test_payload_sends_the_match_type_value_only_when_set():
    """Logging traces send "marker"; other traces keep their payload."""
    # Arrange
    logging_trace = _build(_match())
    other_trace = logging_trace.model_copy(
        update={"inject_expectation_trace_match_type": None}
    )

    # Act
    logging_payload = logging_trace.to_api_dict()
    other_payload = other_trace.to_api_dict()

    # Assert
    assert logging_payload["inject_expectation_trace_match_type"] == (  # noqa: S101
        "marker"
    )
    assert "inject_expectation_trace_match_type" not in other_payload  # noqa: S101
