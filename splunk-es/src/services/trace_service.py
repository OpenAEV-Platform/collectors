"""Splunk ES Trace Service Provider.

This module provides Splunk ES-specific logic for creating expectation traces
from processing results.
"""

import logging
from datetime import datetime
from typing import Any

from pyoaev.apis.inject_expectation.model import (  # type: ignore[import-untyped]
    DetectionExpectation,
    PreventionExpectation,
)

from ..collector.models import ExpectationResult, ExpectationTrace
from ..models.configs.config_loader import ConfigLoader
from .client_api import SplunkESClientAPI
from .exception import SplunkESDataConversionError, SplunkESValidationError
from .utils.epoch import to_epoch, to_epoch_ceil
from .utils.search_url import build_search_url
from .utils.spl import spl_string

LOG_PREFIX = "[SplunkESTraceService]"

# Fields of a notable or risk event that hold the name of the rule that raised
# it, most specific first ("source" is the rule name on these indexes only).
RULE_NAME_FIELDS = ("search_name", "rule_name", "signature", "source")


class SplunkESTraceService:
    """Splunk ES-specific trace service provider.

    This service extracts trace information from expectation processing results
    and converts them into OpenAEV expectation traces using proper Pydantic models.
    """

    def __init__(
        self,
        config: ConfigLoader | None = None,
        client_api: SplunkESClientAPI | None = None,
    ) -> None:
        """Initialize the Splunk ES trace service.

        Args:
            config: Configuration loader instance for trace service settings.
            client_api: Client to reuse (the expectation service's), so the
                collector builds and logs a single client. Created from
                ``config`` when omitted.

        Raises:
            SplunkESValidationError: If config is None.

        """
        if config is None:
            raise SplunkESValidationError("Config is required for trace service")

        self.logger = logging.getLogger(__name__)
        self.config = config
        self.client_api = client_api or SplunkESClientAPI(config)
        self.logger.debug(f"{LOG_PREFIX} Splunk ES trace service initialized")

    def create_traces_from_results(
        self, results: list[ExpectationResult], collector_id: str
    ) -> list[ExpectationTrace]:
        """Create trace data from processing results.

        Args:
            results: List of expectation processing results.
            collector_id: ID of the collector.

        Returns:
            List of ExpectationTrace models for OpenAEV.

        Raises:
            SplunkESValidationError: If inputs are invalid.
            SplunkESDataConversionError: If trace creation fails.

        """
        if not collector_id:
            raise SplunkESValidationError("collector_id cannot be empty")

        if not isinstance(results, list):
            raise SplunkESValidationError("results must be a list")

        try:
            valid_results = [r for r in results if r.is_valid and r.matched_alerts]

            if not valid_results:
                self.logger.info(
                    f"{LOG_PREFIX} No valid results with matching data for traces out of {len(results)} results"
                )
                return []

            self.logger.info(
                f"{LOG_PREFIX} Creating traces for {len(valid_results)} valid results out of {len(results)} total"
            )

            traces = []

            for i, result in enumerate(valid_results, 1):
                expectation_id = result.expectation_id
                if not expectation_id:
                    self.logger.warning(
                        f"{LOG_PREFIX} Skipping result {i} - missing expectation_id"
                    )
                    continue

                self.logger.debug(
                    f"{LOG_PREFIX} Creating trace {i}/{len(valid_results)} for expectation {expectation_id}"
                )

                try:
                    trace = self._create_expectation_trace(
                        result, expectation_id, collector_id
                    )

                    if trace:
                        traces.append(trace)
                        self.logger.debug(
                            f"{LOG_PREFIX} Created trace for expectation {expectation_id}: {trace.inject_expectation_trace_alert_name}"
                        )
                    else:
                        self.logger.warning(
                            f"{LOG_PREFIX} Trace creation returned None for expectation {expectation_id}"
                        )
                except Exception as e:
                    raise SplunkESDataConversionError(
                        f"Error creating trace for expectation {expectation_id}: {e}"
                    ) from e

            self.logger.info(
                f"{LOG_PREFIX} Successfully created {len(traces)} traces from {len(valid_results)} valid results"
            )
            return traces

        except SplunkESDataConversionError:
            raise
        except Exception as e:
            raise SplunkESDataConversionError(
                f"Unexpected error creating traces from results: {e}"
            ) from e

    def _create_expectation_trace(
        self, result: ExpectationResult, expectation_id: str, collector_id: str
    ) -> ExpectationTrace:
        """Create ExpectationTrace model from a single result.

        Args:
            result: Processing result dictionary.
            expectation_id: ID of the expectation.
            collector_id: ID of the collector.

        Returns:
            ExpectationTrace model for OpenAEV.

        Raises:
            SplunkESValidationError: If inputs are invalid.
            SplunkESDataConversionError: If trace creation fails.

        """
        if not expectation_id:
            raise SplunkESValidationError("expectation_id cannot be empty")

        if not collector_id:
            raise SplunkESValidationError("collector_id cannot be empty")

        if not result.matched_alerts:
            raise SplunkESValidationError(
                "result must have matched_alerts for trace creation"
            )

        try:
            matching_data = result.matched_alerts[0] or {}
            self.logger.debug(
                f"{LOG_PREFIX} Processing matching data with {len(matching_data)} fields"
            )

            alert_row = result.matched_alert_row or {}
            alert_name = self._rule_name(alert_row) or self._determine_alert_name(
                matching_data
            )

            self.logger.debug(f"{LOG_PREFIX} Building trace URL from matching data...")
            trace_link = self._build_trace_url_from_expectation(
                result.expectation, alert_row
            )
            self.logger.debug(f"{LOG_PREFIX} Generated trace link: {trace_link}")

            trace_date = datetime.utcnow().replace(microsecond=0)
            date_str = trace_date.isoformat() + "Z"
            self.logger.debug(f"{LOG_PREFIX} Generated trace date: {date_str}")

            trace = ExpectationTrace(
                inject_expectation_trace_expectation=str(expectation_id),
                inject_expectation_trace_source_id=str(collector_id),
                inject_expectation_trace_alert_name=alert_name,
                inject_expectation_trace_alert_link=trace_link,
                inject_expectation_trace_date=date_str,
            )

            self.logger.debug(
                f"{LOG_PREFIX} Created ExpectationTrace with alert name: {alert_name}"
            )
            return trace

        except SplunkESValidationError:
            raise
        except Exception as e:
            raise SplunkESDataConversionError(
                f"Error creating expectation trace: {e}"
            ) from e

    def _determine_alert_name(self, matching_data: dict[str, Any]) -> str:
        """Determine alert name based on matching data content.

        Args:
            matching_data: Dictionary containing the matched data elements.

        Returns:
            Human-readable alert name based on data content.

        """
        self.logger.debug(f"{LOG_PREFIX} Creating trace for Splunk ES alert")
        self.logger.debug(
            f"{LOG_PREFIX} Creating trace from matching data {matching_data}"
        )

        if (
            "source_ipv4_address" in matching_data
            or "source_ipv6_address" in matching_data
        ):
            self.logger.debug(
                f"{LOG_PREFIX} Creating trace for detection event (source IP)"
            )
            return "Splunk ES Detection Alert - Source IP"
        elif (
            "target_ipv4_address" in matching_data
            or "target_ipv6_address" in matching_data
        ):
            self.logger.debug(
                f"{LOG_PREFIX} Creating trace for detection event (target IP)"
            )
            return "Splunk ES Detection Alert - Target IP"
        else:
            self.logger.debug(
                f"{LOG_PREFIX} Using generic alert name - no specific IP data type identified"
            )
            return "Splunk ES Detection Alert"

    @staticmethod
    def _rule_name(alert_row: dict[str, Any]) -> str | None:
        """Name the trace after the rule that raised the matched alert.

        Args:
            alert_row: Splunk result row of the matched alert.

        Returns:
            The first non-empty rule name field of the row (the first value
            of a multivalue field), or None when the row has none.

        """
        for field in RULE_NAME_FIELDS:
            value = alert_row.get(field)
            if isinstance(value, list):
                value = next((item for item in value if item), None)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None

    @staticmethod
    def _extend_to_alert(end_date: str | None, alert_row: dict[str, Any]) -> int:
        """Seconds to add to the search end so that the link covers the alert.

        A notable or risk event is written when its rule runs, minutes after
        the inject ended: the collector found it on a retry that extended the
        search end, so the link extends it as far.

        Args:
            end_date: End date of the inject, from its signatures.
            alert_row: Splunk result row of the matched alert.

        Returns:
            The extension, 0 when the alert lies before the end date or when
            either time is unknown. Splunk's latest is exclusive, hence +1.

        """
        end_epoch = to_epoch(end_date)
        alert_epoch = to_epoch_ceil(alert_row.get("_time"))
        if end_epoch is None or alert_epoch is None:
            return 0
        return max(0, alert_epoch + 1 - end_epoch)

    @staticmethod
    def _implant_filter(
        expectation: DetectionExpectation | PreventionExpectation,
        alert_row: dict[str, Any],
    ) -> str:
        """Filter the link on the implant name that matched, when Splunk can.

        Args:
            expectation: The expectation, for its implant name signatures.
            alert_row: Splunk result row of the matched alert.

        Returns:
            A ``| search "<implant name>"`` clause when the row's ``_raw``
            holds an implant name signature, so that Splunk Web shows the
            matched alert only; an empty string otherwise (the term filter
            searches ``_raw``, and a row without it would match nothing).

        """
        raw = alert_row.get("_raw")
        if not isinstance(raw, str):
            return ""
        for sig in expectation.inject_expectation_signatures or []:
            if sig.type.value == "parent_process_name" and sig.value in raw:
                return f" | search {spl_string(sig.value)}"
        return ""

    def _build_trace_url_from_expectation(
        self,
        expectation: DetectionExpectation | PreventionExpectation,
        alert_row: dict[str, Any] | None = None,
    ) -> str:
        """Build trace URL by reusing client_api query building logic.

        Args:
            expectation: The expectation object with signatures.
            alert_row: Splunk result row of the matched alert. When given, the
                search end is extended to cover the alert and the search is
                filtered on the implant name that matched.

        Returns:
            URL string for the trace using the same query as client_api.

        Raises:
            SplunkESDataConversionError: If URL building fails.

        """
        try:
            if not hasattr(self.config, "splunk_es"):
                self.logger.warning(
                    f"{LOG_PREFIX} No Splunk ES config available, returning empty URL"
                )
                return ""

            search_signatures = []
            for sig in expectation.inject_expectation_signatures:
                search_signatures.append({"type": sig.type.value, "value": sig.value})

            alert_row = alert_row or {}
            search_criteria = self.client_api._build_search_criteria(search_signatures)
            spl_query = self.client_api._build_spl_query(
                search_criteria,
                self._extend_to_alert(search_criteria.end_date, alert_row),
            ) + self._implant_filter(expectation, alert_row)

            url = build_search_url(
                str(self.config.splunk_es.base_url),
                spl_query,
                web_base_url=self.config.splunk_es.web_base_url,
            )

            self.logger.debug(f"{LOG_PREFIX} Built trace URL with query: {spl_query}")
            return url

        except Exception as e:
            raise SplunkESDataConversionError(f"Error building trace URL: {e}") from e

    def get_service_info(self) -> dict[str, Any]:
        """Get information about this trace service.

        Returns:
            Dictionary containing service metadata and capabilities.

        """
        info = {
            "service_type": "splunk_es_trace",
            "supported_result_types": ["Splunk ES processing results"],
            "creates_detection_traces": True,
            "creates_prevention_traces": False,
            "description": "Creates traces from Splunk ES expectation processing results",
        }
        self.logger.debug(f"{LOG_PREFIX} Trace service info: {info}")
        return info
