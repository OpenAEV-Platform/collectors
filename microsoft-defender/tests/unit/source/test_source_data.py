import unittest

import src.source.source_data as module
from src.source.models.evidences import processEvidence


class TestAlert(unittest.TestCase):
    def test_alert_init_minimal(self):
        data = {
            "id": "my-id",
            "title": "this is a title",
            "status": "inProgress",
            "serviceSource": "microsoftDefenderForEndpoint",
            "alertWebUrl": "http://endpoint.tld",
            "lastActivityDateTime": "1987-06-05T04:02:55.1",
            "lastUpdateDateTime": "1987-06-05T04:03:02.1",
            "evidence": [],
        }

        alert = module.Alert(**data)

        self.assertEqual(alert.id, "my-id")
        self.assertEqual(alert.title, "this is a title")
        self.assertEqual(alert.status, "inProgress")
        self.assertEqual(alert.service_source, "microsoftDefenderForEndpoint")
        self.assertEqual(str(alert.alert_web_url), "http://endpoint.tld/")
        self.assertEqual(
            alert.last_activity_date_time.isoformat(), "1987-06-05T04:02:55.100000"
        )
        self.assertEqual(
            alert.last_update_date_time.isoformat(), "1987-06-05T04:03:02.100000"
        )
        self.assertEqual(alert.evidence, [])
        self.assertEqual(alert.raw, data)

    def test_alert_extract_evidences(self):
        data = {
            "id": "my-id",
            "title": "this is a title",
            "status": "inProgress",
            "serviceSource": "microsoftDefenderForEndpoint",
            "alertWebUrl": "http://endpoint.tld",
            "lastActivityDateTime": "1987-06-05T04:02:55.1",
            "lastUpdateDateTime": "1987-06-05T04:03:02.1",
            "evidence": [
                {
                    "@odata.type": "#microsoft.graph.security.processEvidence",
                    "createdDateTime": "1987-06-05T04:02:31.6",
                    "detectionStatus": "blocked",
                    "remediationStatus": "blocked",
                    "imageFile": {"fileName": "cuckoo_agent.exe"},
                },
            ],
        }

        alert = module.Alert(**data)

        self.assertIsInstance(alert.evidence[0], processEvidence)

        evidences = alert._extract_evidences()

        self.assertIn(module.SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME, evidences)
        self.assertEqual(
            evidences[module.SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME],
            set(["cuckoo_agent.exe"]),
        )

    def test_alert_to_oaev_data(self):
        data = {
            "id": "my-id",
            "title": "this is a title",
            "status": "inProgress",
            "serviceSource": "microsoftDefenderForEndpoint",
            "alertWebUrl": "http://endpoint.tld",
            "lastActivityDateTime": "1987-06-05T04:02:55.1",
            "lastUpdateDateTime": "1987-06-05T04:03:02.1",
            "evidence": [
                {
                    "@odata.type": "#microsoft.graph.security.processEvidence",
                    "createdDateTime": "1987-06-05T04:02:31.6",
                    "detectionStatus": "blocked",
                    "remediationStatus": "blocked",
                    "imageFile": {"fileName": "cuckoo_agent.exe"},
                },
            ],
        }

        alert = module.Alert(**data)

        oaev_data = alert.to_oaev_data()

        self.assertIsInstance(oaev_data, module.OAEVData)
        self.assertEqual(oaev_data.parent_process_name, ["cuckoo_agent.exe"])

    def test_alert_to_traces_data(self):
        data = {
            "id": "my-id",
            "title": "this is a title",
            "status": "inProgress",
            "serviceSource": "microsoftDefenderForEndpoint",
            "alertWebUrl": "http://endpoint.tld",
            "lastActivityDateTime": "1987-06-05T04:02:55.1",
            "lastUpdateDateTime": "1987-06-05T04:03:02.1",
            "evidence": [
                {
                    "@odata.type": "#microsoft.graph.security.processEvidence",
                    "createdDateTime": "1987-06-05T04:02:31.6",
                    "detectionStatus": "blocked",
                    "remediationStatus": "blocked",
                    "imageFile": {"fileName": "cuckoo_agent.exe"},
                },
            ],
        }

        alert = module.Alert(**data)

        traces_data = alert.to_traces_data()

        self.assertIsInstance(traces_data, module.TraceData)
        self.assertEqual(traces_data.alert_name, data["title"])
        self.assertEqual(str(traces_data.alert_link), "http://endpoint.tld/")
        self.assertEqual(str(traces_data.alert_date), "1987-06-05 04:02:55.100000")

    def test_alert_is_prevented_detected(self):
        data = {
            "id": "my-id",
            "title": "this is a title",
            "status": "inProgress",
            "serviceSource": "microsoftDefenderForEndpoint",
            "alertWebUrl": "http://endpoint.tld",
            "lastActivityDateTime": "1987-06-05T04:02:55.1",
            "lastUpdateDateTime": "1987-06-05T04:03:02.1",
            "evidence": [
                {
                    "@odata.type": "#microsoft.graph.security.processEvidence",
                    "createdDateTime": "1987-06-05T04:02:31.6",
                    "detectionStatus": "detected",
                    "remediationStatus": "none",
                    "imageFile": {"fileName": "cuckoo_agent.exe"},
                },
            ],
        }

        alert = module.Alert(**data)

        self.assertTrue(alert.is_detected())

        # the triage status never makes an alert prevented (collectors#730)
        for status in [
            "unknown",
            "new",
            "inProgress",
            "resolved",
            "unknownFutureValue",
        ]:
            alert.status = status
            self.assertFalse(alert.is_prevented())
            self.assertEqual(alert.prevented_evidences_data(), [])

        # a blocked evidence alone never makes the whole alert prevented: it is
        # correlated with the expectation first (prevented_evidences_data)
        alert.status = "unknown"
        for remediation_status in ["prevented", "blocked", "remediated"]:
            alert.evidence[0].remediation_status = remediation_status
            self.assertFalse(alert.is_prevented())
            prevented = alert.prevented_evidences_data()
            self.assertEqual(len(prevented), 1)
            self.assertEqual(
                prevented[0][module.SignatureTypes.SIG_TYPE_PROCESS_NAME],
                {"cuckoo_agent.exe"},
            )

        for remediation_status in [
            "none",
            "notFound",
            "unknownFutureValue",
            "active",
            "pendingApproval",
            "declined",
            "unremediated",
            "running",
            "partiallyRemediated",
        ]:
            alert.evidence[0].remediation_status = remediation_status
            self.assertFalse(alert.is_prevented())
            self.assertEqual(alert.prevented_evidences_data(), [])

    def test_prevented_evidence_carries_its_chain(self):
        """A blocked child tool carries the implant that started its chain."""
        alert = module.Alert(
            **{
                "id": "my-id",
                "title": "this is a title",
                "status": "new",
                "serviceSource": "microsoftDefenderForEndpoint",
                "alertWebUrl": "http://endpoint.tld",
                "lastActivityDateTime": "1987-06-05T04:02:55.1",
                "lastUpdateDateTime": "1987-06-05T04:03:02.1",
                "evidence": [
                    {
                        "@odata.type": "#microsoft.graph.security.processEvidence",
                        "processId": 10,
                        "mdeDeviceId": "dev",
                        "detectionStatus": "detected",
                        "remediationStatus": "active",
                        "imageFile": {"fileName": "oaev-implant-1.exe"},
                    },
                    {
                        "@odata.type": "#microsoft.graph.security.processEvidence",
                        "processId": 11,
                        "parentProcessId": 10,
                        "mdeDeviceId": "dev",
                        "detectionStatus": "blocked",
                        "imageFile": {"fileName": "reg.exe"},
                    },
                ],
            }
        )

        prevented = alert.prevented_evidences_data()

        self.assertEqual(len(prevented), 1)
        self.assertEqual(
            prevented[0][module.SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME],
            {"reg.exe", "oaev-implant-1.exe"},
        )
