import logging
import os

from pyoaev.apis.inject_expectation.model import (  # type: ignore[import-untyped]
    DetectionExpectation,
    PreventionExpectation,
)
from pyoaev.client import OpenAEV  # type: ignore[import-untyped]
from pyoaev.helpers import OpenAEVDetectionHelper  # type: ignore[import-untyped]
from pyoaev.signatures.signature_type import SignatureType
from src.collector.internals.oaev_uploaders import ExpectationUploader, TraceUploader
from src.collector.models.exception import (
    CollectorEngineConfigError,
    CollectorProcessingError,
    ExpectationProcessingError,
)
from src.collector.models.expectations import ExpectationResult, ExpectationSummary
from src.collector.models.source import Source
from src.collector.protocols.data_fetcher import DataFetcherProtocol
from src.collector.protocols.source_handler import SourceHandlerProtocol
from src.collector.types.collector import ExpectationsList, SourceConfig
from src.collector.utils.expectation_utils import detect_correct_date, time_window_over

LOG_PREFIX = "[BasicCollectorEngine]"


class BasicCollectorEngine:
    """
    Collector engine to be attached to a CollectorDaemon-based base collector.
    This collector is use-case agnostic and works with any source provided.
    """

    def __init__(
        self,
        name: str,
        collector_id: str,
        source: Source,
        source_handler: SourceHandlerProtocol,
        oaev_api: OpenAEV,
    ) -> None:
        self.name = name
        self.collector_id = collector_id

        if source and not isinstance(source, Source):
            raise TypeError("Source provided is not of type Source")
        self.source = source

        if source_handler and not isinstance(source_handler, SourceHandlerProtocol):
            raise TypeError(
                "Source handler provided does not follow source handler protocol"
            )
        self.source_handler = source_handler

        if oaev_api and not isinstance(oaev_api, OpenAEV):
            raise TypeError("OAEV API must be of OpenAEV type")
        self.oaev_api = oaev_api

        self.logger = logging.getLogger(__name__)
        self.current_summary = ExpectationSummary()
        self.oaev_detection_helper = OpenAEVDetectionHelper(
            logger=self.logger,
            relevant_signatures_types=self.source.relevant_signatures_types,
        )
        self.expectation_uploader = ExpectationUploader(
            oaev_api=self.oaev_api,
            collector_id=self.collector_id,
        )
        self.trace_uploader = TraceUploader(
            oaev_api=self.oaev_api,
            collector_id=self.collector_id,
            collector_name=self.name,
        )

        self.configured = False

    @property
    def data_fetcher_model(self) -> type[DataFetcherProtocol]:
        return self.source.data_fetcher_model

    @property
    def signatures(self) -> list[SignatureType]:
        return self.source.signatures

    def configure_engine(self, config: SourceConfig) -> None:
        self.logger.info(
            f"{LOG_PREFIX} Supported signatures: {[sig.value for sig in self.source.relevant_signatures_types]}"
        )
        self.config = config
        self._reset_summary()
        self.configured = True

    def _reset_summary(self) -> None:
        self.current_summary = ExpectationSummary(
            received=0,
            supported=0,
            processed=0,
            valid=0,
            total_processing_time=None,
        )

    @staticmethod
    def _filter_supported(expectations: ExpectationsList) -> ExpectationsList:
        return [
            exp
            for exp in expectations
            if isinstance(exp, (DetectionExpectation, PreventionExpectation))
        ]

    def _fetch_expectations(self) -> ExpectationsList:
        """Fetch expectations from OpenAEV.

        Returns:
            List of expectations.

        """
        self.logger.debug(
            f"{LOG_PREFIX} Fetching expectations for collector: {self.collector_id}"
        )
        try:
            expectations = (
                self.oaev_api.inject_expectation.expectations_models_for_source(
                    source_id=self.collector_id
                )
            )
            self.logger.debug(
                f"{LOG_PREFIX} Fetched {len(expectations)} expectations, reversing order..."
            )
            expectations = list(reversed(expectations))
            return expectations
        except Exception as e:
            self.logger.error(f"{LOG_PREFIX} Error fetching expectations: {e}")
            return []

    def fetch_and_filter_expectations(self) -> ExpectationsList:
        """fetch expectations and filter out unsupported ones (wrong expectation types)"""
        self.logger.debug(f"{LOG_PREFIX} Fetching expectations from OpenAEV...")
        expectations = self._fetch_expectations()
        self.current_summary.received = len(expectations)
        expectations = self._filter_supported(expectations)
        self.current_summary.supported = len(expectations)

        self.logger.info(
            f"{LOG_PREFIX} Received {self.current_summary.received} expectations: "
            f"{self.current_summary.supported} supported, "
            f"{self.current_summary.unsupported} skipped"
        )
        if self.current_summary.unsupported:
            self.logger.debug(
                f"{LOG_PREFIX} Skipped {self.current_summary.unsupported} "
                f"unsupported expectation types"
            )
        return expectations

    def _process_batch(
        self,
        batch: ExpectationsList,
    ) -> list[ExpectationResult]:
        """
        Processing a single batch of expectations through the following steps:
        0. per expectation
        1. fetch the data using the data fetcher provided
        2. serialize each data as OAEVData
        3. group the expectation signatures per expectation
        4. transform the OAEVData into alert data usign signature type matching metadata
        5. check for a match between the grouped signatures (3.) with the alert data (4.)
        6. check for a match between the expectation (0.) and the data (1.)
        7. serialize each matched data as TraceData, with the details of the match
        8. create the ExpectationResult using the previous match (6.) and the TraceData (7.)
        then return a list of all the results produced from the batch
        """
        batch_results = []

        # filter out the expectations with neither start_date nor end_date
        batch = [
            expectation for expectation in batch if detect_correct_date(expectation)
        ]
        if not batch:
            return batch_results

        try:
            # (0) ask source handler to build a fetch params hook from the batch
            fetch_params_hook = self.source_handler.build_fetch_params_hook(batch)

            # (1) fetch data
            self.logger.info(
                f"{LOG_PREFIX} Fetching data providing "
                f"data fetcher {self.data_fetcher_model} to source handler"
            )
            data = self.source_handler.get_source_data(
                self.data_fetcher_model(
                    self.source_handler.config,
                    fetch_params_hook=fetch_params_hook,
                )
            )
        except Exception as err:  # per batch
            # A failed fetch says nothing about the expectations: never turn it
            # into a "Not Detected" / "Not Prevented" verdict (collectors#723).
            self.logger.error(
                f"{LOG_PREFIX} Error processing batch during data fetching: {err}"
            )
            for expectation in batch:
                self._log_error_decision(
                    expectation,
                    ExpectationProcessingError(
                        f"Batch processing error during data fetching: {err}"
                    ),
                )
            return batch_results

        error_count = 0
        for expectation in batch:
            self.logger.debug(
                f"{LOG_PREFIX} Handling expectation {expectation} with id {expectation.inject_expectation_id}"
            )
            try:
                matched = False
                traces = []
                for element in data:
                    # (2) serialize data as oaevdata
                    oaev_data = self.source_handler.serialize_as_oaevdata(element)

                    # (3) get the expectation signature groups
                    signature_groups = (
                        self.source_handler.get_expectation_signature_groups(
                            self.signatures, expectation
                        )
                    )

                    # (4) transform the oaev data into alert data
                    alert_data = self.source_handler.get_alert_data_from_oaev_data(
                        self.signatures,
                        oaev_data,
                    )

                    # (5) match expectation signatures (3) with alert data (4)
                    flag = self.source_handler.match_signature_groups_and_alert_data(
                        signature_groups,
                        alert_data,
                        self.oaev_detection_helper,
                    )
                    if flag:
                        self.logger.info(
                            f"{LOG_PREFIX} Match for expectation {expectation.inject_expectation_id}"
                        )
                        # (6) match expectation (0) with sourcedata (1)
                        matchflag, breakflag = (
                            self.source_handler.match_expectation_and_sourcedata(
                                expectation, element
                            )
                        )
                        if matchflag:
                            matched = True
                            # (7) serialize the credited data as tracedata: one
                            # that proves nothing is never the audited source
                            trace = self.source_handler.serialize_as_tracedata(
                                element
                            ).model_dump()
                            trace["metadata"] = self.source_handler.match_metadata(
                                expectation, element
                            )
                            traces.append(trace)
                        if breakflag:
                            break

                # Only a match is written. An expectation without a match stays
                # pending: its alerts can arrive after the retry window (scheduled
                # detection rules), and the platform expiration closes it.
                result = None
                if matched:
                    self.logger.info(
                        f"{LOG_PREFIX} Expectation {expectation.inject_expectation_id}: matched"
                    )
                    # (8) create results from step 6 + tracedata (7)
                    result = ExpectationResult(
                        expectation_id=str(expectation.inject_expectation_id),
                        is_valid=True,
                        expectation=expectation,
                        matched_alerts=traces,
                    )
                else:
                    self.logger.info(
                        f"{LOG_PREFIX} Expectation {expectation.inject_expectation_id}: "
                        f"no match yet, left pending for the next cycle and the platform expiration"
                    )
            except Exception as err:
                # An error is not a miss: no result is produced (collectors#723).
                result = None
                self.logger.error(f"{LOG_PREFIX} Processing batch: {err}")
                self._log_error_decision(
                    expectation, ExpectationProcessingError(f"Processing error: {err}")
                )
                error_count += 1

            if result:
                # result stays None for a pending or failed expectation
                batch_results.append(result)

        self.logger.info(
            f"{LOG_PREFIX} Batch processed: {len(batch_results)} results "
            f"(excluding {error_count} errors and "
            f"{len(batch) - len(batch_results) - error_count} postponed expectations)"
        )

        return batch_results

    def _log_error_decision(
        self,
        expectation: DetectionExpectation | PreventionExpectation,
        error: Exception,
    ) -> None:
        """
        Log what happens to an expectation whose processing failed.
        No result is ever produced for an error: inside the retry window the
        expectation is re-evaluated on the next cycle; past it, nothing is
        uploaded and the platform's own expiration decides (collectors#723).
        """
        if time_window_over(expectation, self.config.retry_window):
            self.logger.info(
                f"{LOG_PREFIX} Expectation {expectation.inject_expectation_id}: "
                f"error past the retry window, no result uploaded "
                f"(left to the platform expiration): {error}"
            )
        else:
            self.logger.info(
                f"{LOG_PREFIX} Expectation {expectation.inject_expectation_id}: "
                f"error inside the retry window, postponed to the next cycle: {error}"
            )

    def run_engine(self) -> None:
        """Process the callback for expectation processing.

        Executes a single processing cycle, handling expectations through the
        expectation manager and logging results. Handles keyboard interrupts
        and system exits gracefully.

        Raises:
            CollectorProcessingError: If processing cycle fails.
        """
        if not self.configured:
            raise CollectorEngineConfigError(
                "The collector engine is being ran before being configured."
                "Please, be sure to call configure_engine before calling run_engine."
            )

        self.logger.info(
            f"{LOG_PREFIX} Current summary reset before the new processing cycle"
        )
        self._reset_summary()

        try:
            self.logger.info(f"{LOG_PREFIX} Starting processing cycle...")

            # (0) fetch and filter expectations
            expectations = self.fetch_and_filter_expectations()

            if not expectations:
                self.logger.warning(f"{LOG_PREFIX} No expectations found to process")
                return

            results = []

            self.logger.info(
                f"{LOG_PREFIX} Processing a batch of expectations of size {len(expectations)}"
            )
            for expectation in expectations:
                self.logger.debug(f"{LOG_PREFIX} {expectation}")
            results.extend(self._process_batch(expectations))

            self.current_summary.processed = len(results)
            self.current_summary.valid = sum(1 for result in results if result.is_valid)

            self.logger.info(
                f"{LOG_PREFIX} New batch processing completed: "
                f"{self.current_summary.valid} valid, "
                f"{self.current_summary.invalid} invalid, "
                f"{self.current_summary.unprocessed} skipped"
            )

            # upload expectations using results
            self.logger.debug(f"{LOG_PREFIX} Updating expectations in OpenAEV...")
            self.expectation_uploader.upload_data(results)

            # upload expectation traces using results
            self.logger.debug(f"{LOG_PREFIX} Creating and submitting traces...")
            self.trace_uploader.upload_data(results)

        except KeyboardInterrupt, SystemExit:  # per batch processing cycle
            self.logger.info(f"{LOG_PREFIX} Collector stopping...")
            self.logger.info(
                f"{LOG_PREFIX} Current summary info: {self.current_summary}"
            )
            os._exit(0)
        except Exception as e:  # per batch processing cycle
            self.logger.error(f"{LOG_PREFIX} Error during processing cycle: {str(e)}")
            self.logger.info(
                f"{LOG_PREFIX} Current summary info: {self.current_summary}"
            )
            raise CollectorProcessingError(f"Processing error: {str(e)}") from e

        self.logger.info(
            f"{LOG_PREFIX} Processing cycle completed: {self.current_summary}"
        )
