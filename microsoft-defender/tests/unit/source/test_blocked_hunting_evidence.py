"""Collectors#754: a Defender Antivirus block read back through hunting."""

import unittest

import src.source.source_data as source_data
from src.source.data_fetcher import DefenderDataFetcher
from src.source.models.evidences import processEvidence

IMPLANT = "oaev-implant-3f2a.exe"
CHILD = "cmd.exe"


def _alert(detection_source="antivirus", evidence=None):
    return source_data.Alert(
        **{
            "id": "3c1f4a52-0b7e-4f14-9f0e-1c0d8b6e7a11",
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


def _process(status, name=CHILD, command_line=None):
    return {
        "@odata.type": "#microsoft.graph.security.processEvidence",
        "detectionStatus": status,
        "remediationStatus": "active",
        "imageFile": {"fileName": name},
        "processCommandLine": command_line or f"C:\\Windows\\{name} /c whoami",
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
