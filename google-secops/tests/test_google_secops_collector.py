import unittest
from unittest.mock import patch

import src.google_secops_collector as module


class TestGoogleSecOpsCollector(unittest.TestCase):
    @patch.object(module, "BaseCollector")
    @patch.object(module, "Source")
    @patch.object(module, "SUPPORTED_SIGNATURES")
    @patch.object(module, "SecOpsSourceData")
    @patch.object(module, "SecOpsDataFetcher")
    def test_google_secops_collector_main(
        self,
        m_datafetcher,
        m_sourcedata,
        m_supportedsignatures,
        m_source,
        m_basecollector,
    ):
        module.main()

        m_source.assert_called_once_with(
            data_fetcher_model=m_datafetcher,
            source_data_model=m_sourcedata,
            signatures=m_supportedsignatures,
        )
        m_basecollector.assert_called_once_with(
            name="Google SecOps",
            source=m_source.return_value,
        )
        m_basecollector.return_value.start.assert_called_once()
