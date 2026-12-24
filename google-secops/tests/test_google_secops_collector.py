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
            engine_model=module.SecOpsCollectorEngine,
        )
        m_basecollector.return_value.start.assert_called_once()


def test_the_signature_compatibility_layer_is_installed_at_import() -> None:
    from pyoaev.signatures.types import SignatureTypes

    assert SignatureTypes("source_ipv4") is SignatureTypes.SIG_TYPE_SOURCE_IPV4_ADDRESS
    assert SignatureTypes("start_time") is SignatureTypes.SIG_TYPE_START_DATE


def test_the_collector_reads_identifiers_addresses_hosts_and_dates() -> None:
    from src.source.secops_query import ADDRESS_TYPES, HOST_TYPES, IDENTIFIER_TYPES

    read = {signature.label.value for signature in module.SUPPORTED_SIGNATURES}
    assert read == IDENTIFIER_TYPES | ADDRESS_TYPES | HOST_TYPES | {
        "start_date",
        "end_date",
    }
