"""Collectors#754: a Defender Antivirus block read back through hunting."""

import unittest
from unittest.mock import MagicMock, patch

import src.source.source_data as source_data
from pyoaev.apis.inject_expectation.model.expectation import PreventionExpectation
from pyoaev.signatures.types import SignatureTypes
from src.source.data_fetcher import DefenderDataFetcher
from src.source.models.evidences import processEvidence
from src.source.source_handler import DefenderSourceHandler

IMPLANT = "oaev-implant-3f2a.exe"
CHILD = "cmd.exe"


def _alert(
    detection_source="antivirus",
    evidence=None,
    alert_id="3c1f4a52-0b7e-4f14-9f0e-1c0d8b6e7a11",
):
    return source_data.Alert(
        **{
            "id": alert_id,
            "title": "An active 'implant' malware in a command line was prevented",
            "status": "resolved",
            "serviceSource": "microsoftDefenderForEndpoint",
            "detectionSource": detection_source,
            "alertWebUrl": "http://endpoint.tld/alert",
            "lastActivityDateTime": "2026-12-12T08:07:38Z",
            "lastUpdateDateTime": "2026-12-12T08:07:38Z",
            "evidence": evidence or [],
        }
    )


def _process(status, name=CHILD, command_line=None, **extra):
    return {
        "@odata.type": "#microsoft.graph.security.processEvidence",
        "detectionStatus": status,
        "remediationStatus": "active",
        "imageFile": {"fileName": name},
        "processCommandLine": command_line or f"C:\\Windows\\{name} /c whoami",
        **extra,
    }


def _blocked_row(file_name=IMPLANT, command_line=None):
    return processEvidence(
        **{
            "@odata.type": "#microsoft.graph.security.processEvidence",
            "detectionStatus": "blocked",
            "imageFile": {"fileName": file_name},
            "processCommandLine": command_line or f"C:\\Temp\\{file_name} -d",
        }
    )


class TestBlockedHuntingEvidence(unittest.TestCase):
    """collectors#754: a block Graph served as detected is read from hunting."""

    def test_the_graph_copy_alone_proves_no_prevention(self):
        """A detected copy of the block proves no prevention."""
        alert = _alert(evidence=[_process("detected")])

        self.assertEqual(alert.prevented_evidences_data(), [])
        self.assertTrue(DefenderDataFetcher.needs_blocked_drilldown(alert))

    def test_a_blocked_hunting_row_proves_the_prevention(self):
        """The hunting row does prove it, on its own."""
        alert = _alert(evidence=[_process("detected")])
        alert.hunting_blocked_evidences = [_blocked_row()]

        prevented = alert.prevented_evidences_oaev_data()

        self.assertEqual(len(prevented), 1)
        dumped = prevented[0].model_dump()
        self.assertIn(IMPLANT, dumped["process_name"])

    def test_an_alert_already_proving_prevention_costs_no_lookup(self):
        """No lookup when an evidence already says blocked."""
        alert = _alert(evidence=[_process("blocked")])

        self.assertFalse(DefenderDataFetcher.needs_blocked_drilldown(alert))

    def test_a_non_antivirus_source_is_not_read(self):
        """Only antivirus alerts are read."""
        alert = _alert(
            detection_source="microsoftDefenderForIdentity",
            evidence=[_process("detected")],
        )

        self.assertFalse(DefenderDataFetcher.needs_blocked_drilldown(alert))

    def test_the_query_reads_only_blocked_rows_of_the_alert(self):
        """The KQL names the alert and keeps blocked rows."""
        alert = _alert(evidence=[_process("detected")])

        query = DefenderDataFetcher.build_blocked_hunting_query(alert)

        self.assertIn('AlertId == "3c1f4a52-0b7e-4f14-9f0e-1c0d8b6e7a11"', query)
        self.assertIn("DetectionStatus in~", query)
        self.assertIn("ProcessCommandLine", query)
        self.assertIsNone(
            DefenderDataFetcher.build_blocked_hunting_query(
                _alert().model_copy(update={"id": 'x" or 1 == 1 //'})
            )
        )


def _expected_prevention(implant=IMPLANT):
    signature = MagicMock(
        type=SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME, value=implant
    )
    return MagicMock(
        spec=PreventionExpectation, inject_expectation_signatures=[signature]
    )


def _run_drilldown(alert, blocked_rows):
    fetcher = DefenderDataFetcher.__new__(DefenderDataFetcher)
    fetcher._drilldown_available = True
    queries = []

    def fake(query):
        queries.append(query)
        if "AlertEvidence" in query:
            return blocked_rows
        return []

    with patch.object(DefenderDataFetcher, "_run_hunting_query", side_effect=fake):
        fetcher.drill_down([alert])
    return queries


class TestBlockedHuntingEndToEnd(unittest.TestCase):
    """collectors#754: drill-down and prevention matching together."""

    def _alert_with_child_tool(self):
        return _alert(
            evidence=[
                _process(
                    "detected",
                    processId=4100,
                    mdeDeviceId="device-1",
                    processCreationDateTime="2026-12-12T08:07:38Z",
                )
            ]
        )

    def test_a_defender_alert_id_with_an_underscore_is_read(self):
        """Real Defender alert ids carry underscores and sometimes a minus."""
        for alert_id in (
            "da637000000000000000_1",
            "da637551227677560813_-961444813",
        ):
            alert = _alert(alert_id=alert_id, evidence=[_process("detected")])
            query = DefenderDataFetcher.build_blocked_hunting_query(alert)
            self.assertIsNotNone(query, alert_id)
            self.assertIn(f'AlertId == "{alert_id}"', query)

    def test_child_tool_evidence_still_reads_the_block(self):
        """An ancestry drill-down does not skip the blocked lookup."""
        alert = self._alert_with_child_tool()
        self.assertTrue(DefenderDataFetcher.needs_drilldown(alert))
        self.assertTrue(DefenderDataFetcher.needs_blocked_drilldown(alert))
        queries = _run_drilldown(
            alert,
            [{"FileName": IMPLANT, "ProcessCommandLine": f"C:\\Temp\\{IMPLANT} -d"}],
        )
        self.assertTrue(any("AlertEvidence" in q for q in queries))
        self.assertTrue(any("DeviceProcessEvents" in q for q in queries))
        self.assertEqual(len(alert.hunting_blocked_evidences), 1)

    def test_end_to_end_blocked_implant_row_is_prevented(self):
        """A canned blocked row naming the implant validates prevention."""
        alert = self._alert_with_child_tool()
        _run_drilldown(
            alert,
            [{"FileName": IMPLANT, "ProcessCommandLine": f"C:\\Temp\\{IMPLANT} -d"}],
        )
        result = DefenderSourceHandler.match_expectation_and_sourcedata(
            _expected_prevention(), alert
        )
        self.assertEqual(result, (True, True))

    def test_end_to_end_only_detected_rows_are_not_prevented(self):
        """An answer without blocked rows does not validate prevention."""
        alert = self._alert_with_child_tool()
        # The KQL keeps only Blocked/Prevented rows, so a detected-only answer
        # reaches the fetcher as an empty result.
        _run_drilldown(alert, [])
        result = DefenderSourceHandler.match_expectation_and_sourcedata(
            _expected_prevention(), alert
        )
        self.assertEqual(result, (False, False))

    def test_end_to_end_blocked_unrelated_row_is_not_prevented(self):
        """A blocked row for another process does not validate prevention."""
        alert = self._alert_with_child_tool()
        _run_drilldown(
            alert,
            [{"FileName": "unrelated.exe", "ProcessCommandLine": "C:\\unrelated.exe"}],
        )
        result = DefenderSourceHandler.match_expectation_and_sourcedata(
            _expected_prevention(), alert
        )
        self.assertEqual(result, (False, False))
