"""SentinelOne Logging trace builder.

This module turns a Logging match into the expectation trace sent to
OpenAEV. The trace says which signal matched, when the event happened, on
which machine, and how to open the event in the SentinelOne console.
It never carries raw event content.
"""

import logging
from datetime import datetime, timezone
from urllib.parse import quote, urlencode, urlsplit

from ..collector.models import ExpectationTrace
from .exception import SentinelOneDataConversionError
from .logging_fetch import LoggingEvent
from .logging_matcher import Match
from .logging_query import LoggingQuery
from .utils.s1ql import s1ql_string

LOG_PREFIX = "[SentinelOneLoggingTrace]"

# Console page of Event Search (SDL). Deep Visibility consoles have no such
# page, so their traces link to the console root.
EVENT_SEARCH_PATH = "/events/search"


def build_logging_trace(
    match: Match,
    query: LoggingQuery,
    expectation_id: str,
    collector_id: str,
    base_url: str,
    self_hosted: bool,
) -> ExpectationTrace:
    """Build the trace of a matched LOGGING expectation.

    Args:
        match: The matched signal and event.
        query: The Logging search that returned the event.
        expectation_id: ID of the LOGGING expectation.
        collector_id: ID of the collector.
        base_url: SentinelOne console URL.
        self_hosted: True on a Deep Visibility (self-hosted) console.

    Returns:
        The trace: what happened on which machine, link to the event,
        event time in UTC and match type.

    Raises:
        SentinelOneDataConversionError: If the trace cannot be built (e.g.
            empty ID or console URL).

    """
    event = match.event
    if not event.event_id:
        # SentinelOne gives every event an ID, so a missing one is unexpected.
        # The trace is still sent, but it links to the whole Logging search.
        logging.getLogger(__name__).error(
            f"{LOG_PREFIX} Event without an ID for expectation {expectation_id} "
            f"at {_utc_date(event.event_time)}: its trace links to the whole "
            "Logging search"
        )
    try:
        link = _search_link(base_url, query, event, self_hosted)
        trace = ExpectationTrace(
            inject_expectation_trace_expectation=expectation_id,
            inject_expectation_trace_source_id=collector_id,
            inject_expectation_trace_alert_name=_trace_name(event),
            inject_expectation_trace_alert_link=link,
            inject_expectation_trace_date=_utc_date(event.event_time),
            inject_expectation_trace_match_type=match.match_type,
            inject_expectation_trace_metadata=_metadata(event, link),
        )
    # ValueError covers the model checks (e.g. an empty ID or link).
    except ValueError as e:
        raise SentinelOneDataConversionError(
            f"Error creating Logging trace for expectation {expectation_id}: {e}"
        ) from e

    logging.getLogger(__name__).debug(
        f"{LOG_PREFIX} Created Logging trace for expectation {expectation_id}: "
        f"{match.match_type.value} at {trace.inject_expectation_trace_date}"
    )
    return trace


def _metadata(event: LoggingEvent, link: str) -> dict[str, str] | None:
    """Give the platform the event ID and the console host, not only the link.

    Args:
        event: The matching event.
        link: The trace link.

    Returns:
        The event ID and the console host of the link, when known; None when
        neither is known.

    """
    metadata = {"event_id": event.event_id, "host": urlsplit(link).netloc}
    return {key: value for key, value in metadata.items() if value} or None


def _trace_name(event: LoggingEvent) -> str:
    """The platform keeps a single trace per expectation, source, name and link.
    Examples: ``Process Creation on meereen: powershell.exe``,
    ``File Deletion on meereen: report.txt by cmd.exe``,
    ``Behavioral Indicators on meereen: MaliciousAttackSequence by cmd.exe``,
    ``IP Connect on meereen: 10.66.30.12 → 5.135.76.6``.

    Args:
        event: The matching event.

    Returns:
        The event type and machine, then the IPs of a network event, the
        process created, or the file or indicator and the process that did
        the action, when known.

    """
    name = (
        f"{event.event_type or 'Unknown event'} "
        f"on {event.endpoint_name or 'unknown machine'}"
    )
    if event.src_ip or event.dst_ip:
        name += f": {event.src_ip or 'unknown IP'} → {event.dst_ip or 'unknown IP'}"
    elif event.tgt_process_name:
        name += f": {event.tgt_process_name}"
    else:
        # What the action was on (a file) or what was seen (an indicator),
        # then who did it.
        details = [
            event.tgt_file_name or event.indicator_name,
            f"by {event.src_process_name}" if event.src_process_name else None,
        ]
        if any(details):
            name += ": " + " ".join(detail for detail in details if detail)
    return name


def _search_link(
    base_url: str, query: LoggingQuery, event: LoggingEvent, self_hosted: bool
) -> str:
    """Build the console link that opens the event of the trace.

    Args:
        base_url: SentinelOne console URL.
        query: The Logging search.
        event: The matching event.
        self_hosted: True on a Deep Visibility (self-hosted) console.

    Returns:
        The Event Search link on the inject window, with the Logging filter
        and the event ID: the console shows only this event, and the reader
        still sees the search that found it. Without an event ID, the link
        has the Logging filter alone. On a self-hosted console, the console
        root. Empty when there is no URL.

    """
    console = (base_url or "").strip().rstrip("/")
    if not console or self_hosted:
        return console
    search_filter = query.filter
    if event.event_id:
        # A space joins two conditions with AND, like in the Logging filter.
        search_filter = f"{query.filter} event.id = {s1ql_string(event.event_id)}"
    params = {
        "_categoryId": "eventSearch",
        # Event times are in milliseconds, like the window here.
        "startTime": int(query.start.timestamp() * 1000),
        "endTime": int(query.end.timestamp() * 1000),
        "gettingStarted": "false",
        "filter": search_filter,
    }
    return f"{console}{EVENT_SEARCH_PATH}?{urlencode(params, quote_via=quote)}"


def _utc_date(event_time: datetime) -> str:
    """Format an event time for the platform.

    Args:
        event_time: Event time.

    Returns:
        The time in UTC, ISO-8601 with a ``Z`` suffix, to the second (the
        platform stores the trace date without fractions).

    """
    return event_time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
