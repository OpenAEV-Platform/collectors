"""Functional fixtures for Defender Antivirus blocked hunting answers (collectors#754)."""

import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import orjson
import src.source.data_fetcher as data_fetcher_module
from pydantic import HttpUrl
from pyoaev.apis.inject_expectation.model.expectation import PreventionExpectation
from pyoaev.signatures.types import SignatureTypes
from src.source.models.evidences import processEvidence
from src.source.source_handler import DefenderSourceHandler

IMPLANT = "oaev-implant-3f2a.exe"
ALERT_FIXTURE = Path("./tests/functional/source/alert_sample_antivirus_detected.json")
BLOCKED_IMPLANT_FIXTURE = Path(
    "./tests/functional/source/hunting_alert_evidence_blocked_implant.json"
)
DETECTED_ONLY_FIXTURE = Path(
    "./tests/functional/source/hunting_alert_evidence_detected_only.json"
)
BLOCKED_UNRELATED_FIXTURE = Path(
    "./tests/functional/source/hunting_alert_evidence_blocked_unrelated.json"
)


def _config():
    config = MagicMock()
    config.base_url = HttpUrl("https://graph.microsoft.com/v1.0")
    config.filter_service_source = "microsoftDefenderForEndpoint"
    config.max_fetch_retries = 5
    return config


def _expected_prevention():
    return MagicMock(
        spec=PreventionExpectation,
        inject_expectation_signatures=[
            MagicMock(type=SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME, value=IMPLANT)
        ],
    )


class TestBlockedHuntingFixture(unittest.TestCase):
    """Run the canned Graph alert and hunting answers through the real fetch path."""

    @patch.object(data_fetcher_module, "MSGraphAuthClient")
    @patch.object(data_fetcher_module, "Session")
    def _fetch_with_fixture(
        self, hunting_fixture, mock_session_class, mock_auth_client
    ):
        alert_data = orjson.loads(ALERT_FIXTURE.read_bytes())
        hunting_data = orjson.loads(hunting_fixture.read_bytes())

        mock_session = MagicMock()
        alert_response = MagicMock()
        alert_response.status_code = 200
        alert_response.raise_for_status.return_value = None
        alert_response.json.return_value = {"value": [alert_data]}
        mock_session.get.return_value = alert_response

        hunting_response = MagicMock()
        hunting_response.status_code = 200
        hunting_response.raise_for_status.return_value = None
        hunting_response.json.return_value = hunting_data
        mock_session.post.return_value = hunting_response
        mock_session_class.return_value = mock_session

        mock_auth = MagicMock()
        mock_auth.get_access_token.return_value = "test-token"
        mock_auth_client.return_value = mock_auth

        fetcher = data_fetcher_module.DefenderDataFetcher(_config())
        alerts = fetcher.fetch_data()
        self.assertEqual(len(alerts), 1)
        return alerts[0], mock_session

    def test_canned_blocked_implant_hunting_row_prevents(self):
        """Graph evidence is detected/active; canned hunting blocked row prevents."""
        alert, session = self._fetch_with_fixture(BLOCKED_IMPLANT_FIXTURE)

        session.post.assert_called_once()
        self.assertTrue(
            session.post.call_args.args[0].endswith("/security/runHuntingQuery")
        )
        self.assertIn(
            'AlertId in ("da637000000000000000_1")',
            session.post.call_args.kwargs["json"]["Query"],
        )
        self.assertEqual(len(alert.hunting_blocked_evidences), 1)
        self.assertIsInstance(alert.hunting_blocked_evidences[0], processEvidence)
        result = DefenderSourceHandler.match_expectation_and_sourcedata(
            _expected_prevention(), alert
        )
        self.assertEqual(result, (True, True))

    def test_canned_detected_only_hunting_answer_does_not_prevent(self):
        """The KQL drops non-blocked rows, so a Detected-only answer is empty."""
        alert, session = self._fetch_with_fixture(DETECTED_ONLY_FIXTURE)

        session.post.assert_called_once()
        self.assertEqual(alert.hunting_blocked_evidences, [])
        result = DefenderSourceHandler.match_expectation_and_sourcedata(
            _expected_prevention(), alert
        )
        self.assertEqual(result, (False, False))

    def test_canned_unrelated_blocked_hunting_row_does_not_prevent(self):
        """A canned blocked row for another process never validates prevention."""
        alert, session = self._fetch_with_fixture(BLOCKED_UNRELATED_FIXTURE)

        session.post.assert_called_once()
        self.assertEqual(len(alert.hunting_blocked_evidences), 1)
        self.assertIsInstance(alert.hunting_blocked_evidences[0], processEvidence)
        result = DefenderSourceHandler.match_expectation_and_sourcedata(
            _expected_prevention(), alert
        )
        self.assertEqual(result, (False, False))
