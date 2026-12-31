"""A Defender tenant in memory: the answers Graph gives to the collector.

The process events, the evidence rows and the antivirus rows have the columns
and the formats read on real ones. The queries are not interpreted: every row of
the table asked for is returned, so the collector must check each row itself.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from unittest.mock import MagicMock, patch

import src.source.data_fetcher as fetcher_module
from pydantic import HttpUrl
from pyoaev.apis.inject_expectation.model.expectation import (
    DetectionExpectation,
    PreventionExpectation,
)
from pyoaev.client import OpenAEV
from pyoaev.signatures.types import SignatureTypes
from src.collector.engines.basic import BasicCollectorEngine
from src.collector.models.source import Source
from src.source.signatures import SUPPORTED_SIGNATURES
from src.source.source_data import Alert
from src.source.source_handler import DefenderSourceHandler

DEVICE = "a1b2c3d4e5f6"
DEVICE_IPS = ("192.0.2.10", "2001:db8::10")


def at(clock: str) -> datetime:
    """A time of the simulation day, such as 11:55:00.123456."""
    return datetime.fromisoformat(f"2026-11-25T{clock}+00:00")


def graph_time(value: datetime | None) -> str | None:
    """Defender writes seven decimals, one more than a Python datetime holds."""
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f7Z") if value else None


@dataclass
class Process:
    """A process of the device, with the process that started it."""

    name: str
    pid: int
    created: datetime
    parent: "Process | None" = None
    command_line: str = ""
    device: str = DEVICE

    @property
    def time(self) -> datetime:
        """The event is recorded some milliseconds after the creation."""
        return self.created + timedelta(milliseconds=50)

    def started(self, name: str, pid: int, command_line: str = "") -> "Process":
        """A child created one second later."""
        created = self.created + timedelta(seconds=1)
        return Process(name, pid, created, self, command_line, self.device)

    def as_initiator(self) -> dict[str, Any]:
        """The columns naming this process and its parent on an event it caused."""
        return {
            "InitiatingProcessFileName": self.name,
            "InitiatingProcessId": self.pid,
            "InitiatingProcessCreationTime": graph_time(self.created),
            "InitiatingProcessParentFileName": self.parent.name if self.parent else "",
            "InitiatingProcessParentId": self.parent.pid if self.parent else 0,
            "InitiatingProcessParentCreationTime": (
                graph_time(self.parent.created) if self.parent else None
            ),
        }

    def row(self) -> dict[str, Any]:
        """The DeviceProcessEvents row of its creation."""
        initiator = (
            self.parent.as_initiator()
            if self.parent
            else {
                "InitiatingProcessFileName": "",
                "InitiatingProcessId": 0,
                "InitiatingProcessCreationTime": None,
                "InitiatingProcessParentFileName": "",
                "InitiatingProcessParentId": 0,
                "InitiatingProcessParentCreationTime": None,
            }
        )
        return {
            "DeviceId": self.device,
            "Timestamp": graph_time(self.time),
            "FileName": self.name,
            "ProcessId": self.pid,
            "ProcessCreationTime": graph_time(self.created),
            "ProcessCommandLine": self.command_line or self.name,
            **initiator,
        }

    def evidence(self, status: str = "detected") -> dict[str, Any]:
        """The process evidence of a Graph alert."""
        return {
            "@odata.type": "#microsoft.graph.security.processEvidence",
            "detectionStatus": status,
            "processId": self.pid,
            "processCreationDateTime": graph_time(self.created),
            "processCommandLine": self.command_line or self.name,
            "imageFile": {"fileName": self.name},
            "parentProcessId": self.parent.pid if self.parent else None,
            "parentProcessCreationDateTime": (
                graph_time(self.parent.created) if self.parent else None
            ),
            "parentProcessImageFile": {
                "fileName": self.parent.name if self.parent else None
            },
            "mdeDeviceId": self.device,
        }


def device_evidence() -> dict[str, Any]:
    return {
        "@odata.type": "#microsoft.graph.security.deviceEvidence",
        "mdeDeviceId": DEVICE,
        "hostName": "station-name-012",
        "lastIpAddress": DEVICE_IPS[0],
        "ipInterfaces": list(DEVICE_IPS),
    }


def registry_evidence(key: str) -> dict[str, Any]:
    return {
        "@odata.type": "#microsoft.graph.security.registryValueEvidence",
        "registryKey": key,
        "registryHive": "HKEY_LOCAL_MACHINE",
        "registryValueName": "ImagePath",
    }


def alert(
    alert_id: str,
    evidence: list[dict[str, Any]],
    last: datetime,
    first: datetime | None = None,
    **fields: Any,
) -> dict[str, Any]:
    """A Graph alert."""
    return {
        "id": alert_id,
        "title": f"Alert {alert_id}",
        "status": "new",
        "serviceSource": "microsoftDefenderForEndpoint",
        "detectionSource": "microsoftDefenderForEndpoint",
        "alertWebUrl": f"https://security.microsoft.com/alerts/{alert_id}",
        "firstActivityDateTime": graph_time(first or last),
        "lastActivityDateTime": graph_time(last),
        "lastUpdateDateTime": graph_time(last + timedelta(minutes=10)),
        "evidence": evidence,
        **fields,
    }


def evidence_row(
    alert_id: str,
    time: datetime,
    table: str = "",
    initiator: Process | None = None,
    **columns: Any,
) -> dict[str, Any]:
    """A device row of an alert with the event of the same time, if ingested."""
    return {
        "AlertId": alert_id,
        "DeviceId": DEVICE,
        "Timestamp": graph_time(time),
        "EventTable": table,
        "FileName": "",
        **(initiator.as_initiator() if initiator else {}),
        **columns,
    }


def created_row(alert_id: str, process: Process) -> dict[str, Any]:
    """The evidence row of a rule that matched the creation of a process."""
    return {**evidence_row(alert_id, process.time), **process.row()} | {
        "EventTable": "DeviceProcessEvents"
    }


@dataclass
class FakeDefender:
    """What the tenant holds, and the hunting queries it received."""

    alerts: list[dict[str, Any]] = field(default_factory=list)
    processes: list[Process] = field(default_factory=list)
    evidence_rows: list[dict[str, Any]] = field(default_factory=list)
    blocked_rows: list[dict[str, Any]] = field(default_factory=list)
    # answers served before the real ones: (status, headers)
    refusals: list[tuple[int, dict[str, str]]] = field(default_factory=list)
    queries: list[str] = field(default_factory=list)

    def get(self, url: str, **_: Any) -> MagicMock:
        return self._response({"value": self.alerts})

    def post(self, url: str, json: dict[str, str], **_: Any) -> MagicMock:
        query = json["Query"]
        self.queries.append(query)
        if self.refusals:
            status, headers = self.refusals.pop(0)
            response = MagicMock(status_code=status, headers=headers, text="refused")
            response.raise_for_status.side_effect = fetcher_module_error(status)
            return response
        if "DetectionStatus in~" in query:
            return self._response({"results": self.blocked_rows})
        if "EventTable" in query:
            return self._response({"results": self.evidence_rows})
        return self._response({"results": [row.row() for row in self.processes]})

    @staticmethod
    def _response(content: dict[str, Any]) -> MagicMock:
        response = MagicMock(status_code=200, headers={})
        response.json.return_value = content
        return response


def fetcher_module_error(status: int) -> Exception:
    from requests import HTTPError

    return HTTPError(f"{status} Error")


class Collector:
    """The real engine, handler and fetcher, on a tenant in memory."""

    def __init__(self, defender: FakeDefender) -> None:
        self.defender = defender
        config = MagicMock()
        config.base_url = HttpUrl("https://graph.microsoft.com/v1.0")
        config.filter_service_source = "microsoftDefenderForEndpoint"
        config.max_fetch_retries = 5
        with patch.object(fetcher_module, "MSGraphAuthClient"):
            self.engine = BasicCollectorEngine(
                name="Microsoft Defender",
                collector_id="collector-id",
                source=Source(
                    data_fetcher_model=fetcher_module.DefenderDataFetcher,
                    source_data_model=Alert,
                    signatures=SUPPORTED_SIGNATURES,
                ),
                source_handler=DefenderSourceHandler(config),
                oaev_api=MagicMock(spec_set=OpenAEV),
            )
        self.engine.configure_engine(MagicMock(retry_window=timedelta(minutes=20)))

    def results(self, expectations: list[MagicMock]) -> dict[str, dict[str, Any]]:
        """One cycle: the trace of each credited expectation, by its id."""
        with (
            patch.object(fetcher_module, "MSGraphAuthClient"),
            patch.object(fetcher_module, "Session", return_value=self.defender),
            patch.object(self.defender, "mount", create=True),
            patch("src.source.hunting.time.sleep"),
        ):
            results = self.engine._process_batch(expectations)
        assert all(result.is_valid for result in results)
        return {result.expectation_id: result.matched_alerts[0] for result in results}

    def credited(self, kind: type, implants: list[str]) -> set[str]:
        """One cycle: the implants whose expectation of this kind is credited."""
        return set(self.results([expectation(kind, name) for name in implants]))


def expectation(kind: type, implant: str) -> MagicMock:
    """An expectation as OpenAEV sends it: the implant name and the device IPs."""
    values = [
        (
            SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME,
            implant.removesuffix(".exe"),
        ),
        (SignatureTypes.SIG_TYPE_SOURCE_IPV4_ADDRESS, DEVICE_IPS[0]),
        (SignatureTypes.SIG_TYPE_SOURCE_IPV6_ADDRESS, DEVICE_IPS[1]),
        (SignatureTypes.SIG_TYPE_TARGET_IPV4_ADDRESS, DEVICE_IPS[0]),
        (SignatureTypes.SIG_TYPE_TARGET_IPV6_ADDRESS, DEVICE_IPS[1]),
        (SignatureTypes.SIG_TYPE_START_DATE, at("10:00:00").isoformat()),
        (SignatureTypes.SIG_TYPE_END_DATE, at("10:05:00").isoformat()),
    ]
    return MagicMock(
        spec=kind,
        inject_expectation_id=implant,
        inject_expectation_signatures=[
            MagicMock(type=signature_type, value=value)
            for signature_type, value in values
        ],
    )


DETECTION = DetectionExpectation
PREVENTION = PreventionExpectation
