"""Splunk ES Logging trace builder.

This module turns a Logging match into the expectation trace sent to
OpenAEV. The trace says which signal matched, when the event happened, where
it was logged, and how to open the event in Splunk Web; it never carries raw
log content.
"""

import logging
import math
from datetime import datetime, timezone
from urllib.parse import urlsplit

from ..collector.models import ExpectationTrace
from ..models.configs.config_loader import ConfigLoader
from .exception import SplunkESDataConversionError
from .logging_matcher import Match
from .logging_query import LoggingQuery
from .models import LoggingEvent
from .utils.search_url import build_search_url
from .utils.spl import spl_string

LOG_PREFIX = "[SplunkESLoggingTrace]"


class LoggingTraceBuilder:
    """Build the expectation trace of a Logging match."""

    def __init__(self, config: ConfigLoader) -> None:
        """Initialize the trace builder.

        Args:
            config: Configuration loader, for the Splunk base URL.

        """
        self.logger = logging.getLogger(__name__)
        self.config = config

    def build(
        self,
        match: Match,
        query: LoggingQuery,
        expectation_id: str,
        collector_id: str,
    ) -> ExpectationTrace:
        """Build the trace of a matched LOGGING expectation.

        Args:
            match: The matched signal and event.
            query: The Logging search that returned the event.
            expectation_id: ID of the LOGGING expectation.
            collector_id: ID of the collector.

        Returns:
            The trace: what was logged where, link to the event, event time
            in UTC and match type.

        Raises:
            SplunkESDataConversionError: If the trace cannot be built (e.g.
                empty ID, event time out of range).

        """
        if not match.event.cd:
            # Splunk gives every event an address (_cd); a search template that
            # drops it is the usual cause. The trace is still sent, but it
            # links to the whole Logging search.
            self.logger.warning(
                f"{LOG_PREFIX} Event without an address (_cd) for expectation "
                f"{expectation_id}: keep _cd in the Logging search template so "
                "that each trace links to its own event"
            )
        try:
            # The window is also in the SPL; repeating it in the link keeps
            # the right range if the SPL ever loses it. Splunk's latest is
            # exclusive, the window's is not.
            link = build_search_url(
                str(self.config.splunk_es.base_url),
                self._event_search(query, match.event),
                web_base_url=self.config.splunk_es.web_base_url,
                earliest=query.earliest,
                latest=query.latest + 1,
            )
            trace = ExpectationTrace(
                inject_expectation_trace_expectation=expectation_id,
                inject_expectation_trace_source_id=collector_id,
                inject_expectation_trace_alert_name=self._name(match.event),
                inject_expectation_trace_alert_link=link,
                inject_expectation_trace_date=self._utc_date(match.event.event_epoch),
                inject_expectation_trace_match_type=match.match_type,
                inject_expectation_trace_metadata=self._metadata(match.event, link),
            )
        # ValueError covers pydantic validation and NaN; OverflowError and
        # OSError an event time out of the platform's range.
        except (ValueError, OverflowError, OSError) as e:
            raise SplunkESDataConversionError(
                f"Error creating Logging trace for expectation {expectation_id}: {e}"
            ) from e

        self.logger.debug(
            f"{LOG_PREFIX} Created Logging trace for expectation {expectation_id}: "
            f"{match.match_type.value} at {trace.inject_expectation_trace_date}"
        )
        return trace

    @staticmethod
    def _metadata(event: LoggingEvent, link: str) -> dict[str, str] | None:
        """Give the platform the event address and the Splunk host.

        Args:
            event: The matching event.
            link: The trace link.

        Returns:
            The event address (``_cd``) and the Splunk Web host of the link,
            when known; None when neither is known.

        """
        metadata = {"event_id": event.cd, "host": urlsplit(link).netloc}
        return {key: value for key, value in metadata.items() if value} or None

    @staticmethod
    def _name(event: LoggingEvent) -> str:
        """The platform keeps a single trace per expectation, source, name and
        link.

        Args:
            event: The matching event.

        Returns:
            The sourcetype, host and index of the event.

        """
        return (
            f"{event.sourcetype or 'Log event'} "
            f"on {event.host or 'unknown host'} (index={event.index})"
        )

    @staticmethod
    def _event_search(query: LoggingQuery, event: LoggingEvent) -> str:
        """Build the search of the trace link: the Logging search, then this event.

        Args:
            query: The Logging search.
            event: The matching event.

        Returns:
            The Logging search filtered on the event's index and address
            (``_cd``), so that Splunk Web shows only this event and the
            reader still sees the search that found it. Without an address,
            the Logging search alone.

        """
        if not event.cd:
            return query.spl
        return (
            f"{query.spl} | search index={spl_string(event.index)} "
            f"_cd={spl_string(event.cd)}"
        )

    @staticmethod
    def _utc_date(event_epoch: float) -> str:
        """Format an event time for the platform.

        Args:
            event_epoch: Event time as Unix epoch seconds.

        Returns:
            The time in UTC, ISO-8601 with a ``Z`` suffix, to the second (the
            platform stores the trace date without fractions).

        """
        # Truncate first: fromtimestamp rounds to the microsecond, which would
        # turn 21.9999999 into the next second.
        event_time = datetime.fromtimestamp(math.floor(event_epoch), tz=timezone.utc)
        return event_time.strftime("%Y-%m-%dT%H:%M:%SZ")
