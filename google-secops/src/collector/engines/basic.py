import itertools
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
        batching: bool = False,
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

        self.batching = batching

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

    def configure_engine(self, config: SourceConfig, batching: bool = False) -> None:
        self.logger.info(
            f"{LOG_PREFIX} Supported signatures: {[sig.value for sig in self.source.relevant_signatures_types]}"
        )
        self.config = config
        self.batching = batching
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
        4. transform the OAEVData into alert data using signature type matching metadata
        5. check for a match between the grouped signatures (3.) with the alert data (4.)
        6. serialize each data as TraceData
        7. check for a match between the expectation (0.) and the data (1.)
        8. create the ExpectationResult using the previous match (7.) and the TraceData (6.)
        then return a list of all the results produced from the batch
        """
        batch_results = []

        try:
            # (1) fetch data
            self.logger.info(
                f"{LOG_PREFIX} Fetching data providing "
                f"data fetcher {self.data_fetcher_model} to source handler"
            )
            data = self.source_handler.get_source_data(
                self.data_fetcher_model(self.source_handler.config)
            )
        except Exception as err:  # per batch
            # A failed fetch says nothing about the expectations: never turn it
            # into a "Not Detected" / "Not Prevented" verdict (collectors#723).
            # No result is produced, the next cycle re-evaluates them.
            self.logger.error(
                f"{LOG_PREFIX} Error processing batch during data fetching: {err}"
            )
            for expectation in batch:
                self.logger.info(
                    f"{LOG_PREFIX} Expectation {expectation.inject_expectation_id}: "
                    f"data fetch error, no result, postponed to the next cycle"
                )
            return batch_results

        error_count = 0
        for expectation in batch:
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
                        self.logger.debug(
                            f"{LOG_PREFIX} Match for expectation {expectation.inject_expectation_id}"
                        )
                        # (6) serialize data as tracedata
                        trace = self.source_handler.serialize_as_tracedata(element)
                        traces.append(trace.model_dump())

                        # (7) match expectation (0) with sourcedata (1)
                        matchflag, breakflag = (
                            self.source_handler.match_expectation_and_sourcedata(
                                expectation, element
                            )
                        )
                        if matchflag:
                            matched = True
                        if breakflag:
                            break

                # (8) create results from step 7 + tracedata (6)
                result = ExpectationResult(
                    expectation_id=str(expectation.inject_expectation_id),
                    is_valid=matched,
                    expectation=expectation,
                    matched_alerts=traces,
                )
            except Exception as err:
                # An error is not a miss: no result is produced and the next
                # cycle re-evaluates the expectation (collectors#723).
                error = ExpectationProcessingError(f"Processing error: {err}")
                self.logger.error(f"{LOG_PREFIX} Processing batch: {err}")
                self.logger.info(
                    f"{LOG_PREFIX} Expectation {expectation.inject_expectation_id}: "
                    f"no result, postponed to the next cycle: {error}"
                )
                error_count += 1
                continue
            batch_results.append(result)

        self.logger.info(
            f"{LOG_PREFIX} Batch processed: {len(batch_results)} results "
            f"(excluding {error_count} errors)"
        )

        return batch_results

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

            if self.batching:
                batches = itertools.batched(
                    expectations, self.config.expectation_batch_size
                )
            else:
                batches = [
                    expectations,
                ]  # default: single giant batch of expectations

            for batch in batches:
                self.logger.info(
                    f"{LOG_PREFIX} Processing a batch of expectations of size {len(batch)}"
                )
                batch_results = self._process_batch(batch)
                results.extend(batch_results)

            self.current_summary.processed = len(results)
            self.current_summary.valid = sum(1 for result in results if result.is_valid)

            self.logger.info(
                f"{LOG_PREFIX} New batch processing completed: "
                f"{self.current_summary.valid} valid, "
                f"{self.current_summary.invalid} invalid, "
                f"{self.current_summary.unprocessed} skipped"
            )

            # upload expectation traces first: an answered expectation is no longer
            # pending, so a trace lost after its verdict would never be sent again,
            # while a trace sent twice is stored once by the platform
            self.logger.debug(f"{LOG_PREFIX} Creating and submitting traces...")
            self.trace_uploader.upload_data(results)

            # then upload expectations using results
            self.logger.debug(f"{LOG_PREFIX} Updating expectations in OpenAEV...")
            self.expectation_uploader.upload_data(results)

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
