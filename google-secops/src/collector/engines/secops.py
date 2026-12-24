"""The Google SecOps engine: one detection search per batch of expectations.

The template's engine fetches the source's data once, without knowing the expectations. Google SecOps is
searched by what the expectations carry, so this engine gives each batch its own search: the batch's
identifiers, addresses and hosts, from its earliest start minus the margin up to now. A query Google refuses
as too long is split in two, down to one expectation. A search that fails leaves its expectations pending:
a failed look is never a miss. An expectation no detection matches stays pending until its attack ended
longer ago than the wait; only a complete search after that marks it Not Detected. Prevention expectations
are never searched nor answered.

Each cycle runs at most ``GOOGLE_SECOPS_MAX_SEARCHES_PER_CYCLE`` searches, splits included, the oldest attacks
first since they expire first; a search still rate-limited after the retries ends the cycle. The batches
left wait for the next cycle. Before its first cycle, and at each cycle until it succeeds, the engine checks its
access with a one-minute search, outside that budget, and logs the permission or the error that stops it.
"""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from pyoaev.apis.inject_expectation.model import (  # type: ignore[import-untyped]
    DetectionExpectation,
)

from src.collector.engines.basic import BasicCollectorEngine
from src.collector.models.expectations import ExpectationResult
from src.collector.types.collector import ExpectationsList, SourceConfig
from src.source.secops_client import (
    SecOpsBadRequest,
    SecOpsClient,
    SecOpsError,
    SecOpsPermissionDenied,
    SecOpsRateLimited,
)
from src.source.secops_matcher import SecOpsDetection
from src.source.secops_query import (
    BatchTargets,
    build_query,
    signature_date,
    signature_values,
    time_range,
)
from src.source.secops_search import SecOpsSearch

LOG_PREFIX = "[SecOpsCollectorEngine]"

Detection = dict[str, Any]

PROBE_QUERY = 'detection.id != ""'
PROBE_WINDOW = timedelta(minutes=1)


class SecOpsCollectorEngine(BasicCollectorEngine):
    """Answers Detection expectations from Google SecOps detection searches, batch by batch."""

    def __init__(
        self,
        *args: Any,
        search: SecOpsSearch | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.search = search
        self.now = now
        self.searches_left = 0
        self.waiting = 0
        self.probe_ok = False

    def configure_engine(self, config: SourceConfig, batching: bool = True) -> None:
        """Configure with batching always on, and the search of the configured instance."""
        super().configure_engine(config, batching=True)
        self.searches_left = config.max_searches_per_cycle
        if self.search is None:
            self.search = SecOpsSearch(SecOpsClient.from_config(config))

    def fetch_and_filter_expectations(self) -> ExpectationsList:
        """The pending Detection expectations, the oldest attacks first: they expire first."""
        expectations = super().fetch_and_filter_expectations()
        detections = [e for e in expectations if isinstance(e, DetectionExpectation)]
        return sorted(
            detections,
            key=lambda e: signature_date(e, "start_date")
            or datetime.max.replace(tzinfo=UTC),
        )

    def probe(self) -> bool:
        """Check the access with a one-minute search; say what is missing when it fails."""
        now = self.now()
        try:
            assert self.search is not None
            self.search.run(PROBE_QUERY, now - PROBE_WINDOW, now)
        except SecOpsPermissionDenied as error:
            missing = error.permission or "a permission Google SecOps does not name"
            self.logger.error(
                f"{LOG_PREFIX} Google SecOps refused the search: the service account lacks {missing}. "
                f"No result written; checked again next cycle. ({error})"
            )
            return False
        except SecOpsError as error:
            self.logger.error(
                f"{LOG_PREFIX} Google SecOps probe failed, no result written; checked again next cycle: "
                f"{type(error).__name__}: {error}"
            )
            return False
        self.logger.info(
            f"{LOG_PREFIX} Google SecOps reached: {self.search.client.instance}"
        )
        return True

    def run_engine(self) -> None:
        """One cycle, within ``GOOGLE_SECOPS_MAX_SEARCHES_PER_CYCLE`` searches, once the access is checked."""
        if not self.probe_ok:
            self.probe_ok = self.probe()
            if not self.probe_ok:
                return
        self.searches_left = self.config.max_searches_per_cycle
        self.waiting = 0
        try:
            super().run_engine()
        finally:
            if self.waiting:
                self.logger.info(
                    f"{LOG_PREFIX} Search budget of the cycle used up: "
                    f"{self.waiting} expectation(s) wait for the next cycle"
                )

    def _process_batch(self, batch: ExpectationsList) -> list[ExpectationResult]:
        expected = [e for e in batch if isinstance(e, DetectionExpectation)]
        if not expected:
            return []
        results: list[ExpectationResult] = []
        for searched, detections in self._search(expected):
            results.extend(self._results(searched, detections))
        return results

    def _search(
        self, batch: list[DetectionExpectation]
    ) -> list[tuple[list[DetectionExpectation], list[Detection]]]:
        """Each part of the batch that was searched, with the detections found for it."""
        targets = BatchTargets.of(batch)
        if targets.empty:
            self.logger.info(
                f"{LOG_PREFIX} {len(batch)} expectation(s) carry no identifier, address or host: left pending"
            )
            return []
        if self.searches_left <= 0:
            self.waiting += len(batch)
            return []
        self.searches_left -= 1
        start, end = time_range(targets, self.config.time_window, self.now())
        try:
            assert self.search is not None
            return [(batch, self.search.run(build_query(targets), start, end))]
        except SecOpsBadRequest as error:
            if error.code != "INVALID_ARGUMENT" or len(batch) == 1:
                self._left_pending(batch, error)
                return []
            half = len(batch) // 2
            self.logger.info(
                f"{LOG_PREFIX} Query refused ({error}), splitting {len(batch)} expectations in two"
            )
            return self._search(batch[:half]) + self._search(batch[half:])
        except SecOpsRateLimited as error:
            self._left_pending(batch, error)
            self.searches_left = 0
            return []
        except SecOpsError as error:
            self._left_pending(batch, error)
            return []

    def _left_pending(self, batch: list[Any], error: SecOpsError) -> None:
        self.logger.warning(
            f"{LOG_PREFIX} Google SecOps search failed, {len(batch)} expectation(s) left pending: "
            f"{type(error).__name__}: {error}"
        )

    def _results(
        self, batch: list[DetectionExpectation], found: list[Detection]
    ) -> list[ExpectationResult]:
        """A Detected result for each expectation a detection matches."""
        detections = [SecOpsDetection.from_collection(d) for d in found]
        self.logger.info(
            f"{LOG_PREFIX} {len(detections)} detection(s) found for {len(batch)} expectation(s)"
        )
        results = []
        for expectation in batch:
            matched = [
                (detection, how)
                for detection in detections
                if (how := self._match(detection, expectation)) is not None
            ]
            if matched:
                results.append(
                    ExpectationResult(
                        expectation_id=str(expectation.inject_expectation_id),
                        is_valid=True,
                        expectation=expectation,
                        matched_alerts=[
                            self._alert(d, how, expectation) for d, how in matched
                        ],
                    )
                )
            elif self._waited(expectation):
                results.append(
                    ExpectationResult(
                        expectation_id=str(expectation.inject_expectation_id),
                        is_valid=False,
                        expectation=expectation,
                    )
                )
        return results

    def _waited(self, expectation: Any) -> bool:
        """Whether the attack ended longer ago than the wait: only then may a complete miss be final."""
        end = signature_date(expectation, "end_date") or signature_date(
            expectation, "start_date"
        )
        return end is not None and self.now() >= end + self.config.detection_wait

    def _match(self, detection: SecOpsDetection, expectation: Any) -> str | None:
        """How a detection matches an expectation: its identifier first, else an address or host in the window.

        A detection carrying another attack's identifier belongs to that attack alone.
        """
        if detection.carries(expectation):
            return "parent_process_name"
        if detection.foreign_to(expectation):
            return None
        return detection.network_match(expectation, self.config.time_window)

    def _alert(
        self, detection: SecOpsDetection, matched_on: str, expectation: Any
    ) -> dict[str, Any]:
        """The trace of a matching detection: its name, link and own time, and what matched."""
        values = signature_values(expectation, {matched_on})
        return {
            "alert_name": detection.name,
            "alert_link": self._link(detection),
            "alert_date": detection.detection_time.isoformat(),
            "metadata": {
                "matched_on": matched_on,
                "matched_value": values[0] if values else None,
                "detection_id": detection.id,
                "detection_type": detection.type,
            },
        }

    def _link(self, detection: SecOpsDetection) -> str:
        """The alert's page when the detection alerts, else its rule's detections page."""
        console = str(self.config.console_url).rstrip("/")
        if detection.alert_state == "ALERTING" or not detection.rule_id:
            return f"{console}/alert?alertId={quote(detection.id)}"
        return (
            f"{console}/ruleDetections?ruleId={quote(detection.rule_id)}"
            f"&selectedParentDetectionId={quote(detection.id)}"
        )
