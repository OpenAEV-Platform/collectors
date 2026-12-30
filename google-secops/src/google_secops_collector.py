"""Google SecOps collector: answers OpenAEV Detection expectations from Google SecOps detections."""

import logging
import os
import sys

from src.collector.collector import BaseCollector
from src.collector.engines.secops import SecOpsCollectorEngine
from src.collector.models.source import Source
from src.source import (  # noqa: F401  (installs the injectors' spellings)
    signature_compat,
)
from src.source.secops_data_fetcher import SecOpsDataFetcher
from src.source.secops_signatures import SUPPORTED_SIGNATURES
from src.source.secops_source_data import SecOpsSourceData


def main() -> None:
    """
    defining a source, feeding it into the base collector,
    then starting said collector
    """
    logging.basicConfig(level=logging.ERROR)
    startup_logger = logging.getLogger(__name__)

    try:
        source = Source(
            data_fetcher_model=SecOpsDataFetcher,
            source_data_model=SecOpsSourceData,
            signatures=SUPPORTED_SIGNATURES,
        )
        base_collector = BaseCollector(
            name="Google SecOps",
            source=source,
            engine_model=SecOpsCollectorEngine,
        )
        base_collector.start()
    except KeyboardInterrupt:
        startup_logger.warning("Keyboard interruption, exiting with exit code 0...")
        os._exit(0)
    except Exception as err:
        startup_logger.error(
            f"Exception caught in the main function: {type(err).__name__} - {err}"
        )
        startup_logger.warning("Exiting with exit code 1...")
        sys.exit(1)
