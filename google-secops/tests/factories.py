"""Test data builders for the Google SecOps collector.

Detections start from the redacted real shapes in ``fixtures/secops/detections`` and are varied from there
(identifier removed, addresses and hosts changed, times moved); expectations are pyoaev models, or raw dicts
in the injectors' spelling.
"""

import copy
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from polyfactory import Use
from polyfactory.factories.pydantic_factory import ModelFactory
from pyoaev.apis.inject_expectation.model import (  # type: ignore[import-untyped]
    DetectionExpectation,
    PreventionExpectation,
)

from src.models.settings.source_configs import _ConfigLoaderSource

FIXTURES = Path(__file__).parent / "fixtures" / "secops"
CONSTANTS: dict[str, str] = json.loads((FIXTURES / "constants.json").read_text())
MARKER = CONSTANTS["marker"]
INSTANCE = CONSTANTS["instance"]
CONSOLE_URL = CONSTANTS["console_url"]
ATTACK_START = datetime(2026, 12, 7, 14, 46, 50, tzinfo=timezone.utc)
ATTACK_END = datetime(2026, 12, 7, 14, 48, 0, tzinfo=timezone.utc)


def load(name: str) -> Any:
    """Load a fixture file, e.g. ``load("operation_done.json")`` or ``load("errors/403_permission_denied.json")``."""
    return json.loads((FIXTURES / name).read_text())


def stamp(moment: datetime) -> str:
    """RFC 3339 time as Google SecOps writes it."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def marker(inject: str | None = None, agent: str | None = None) -> str:
    """The implant name OpenAEV runs an agent attack under."""
    return f"oaev-implant-{inject or uuid.uuid4()}-agent-{agent or uuid.uuid4()}"


# ---- configuration ------------------------------------------------------------------------------------------


class SourceConfigFactory(ModelFactory[_ConfigLoaderSource]):
    """Deterministic Google SecOps settings for tests."""

    __check_model__ = False

    project_id = Use(lambda: "424430341464")
    customer_id = Use(lambda: "239a4b6a-a8f6-4819-95d7-5a94557b0cd4")
    region = Use(lambda: "us")
    service_account_key = Use(lambda: None)
    impersonate_service_account = Use(lambda: None)
    console_url = Use(lambda: CONSOLE_URL)
    time_window = Use(lambda: timedelta(hours=1))
    detection_wait = Use(lambda: timedelta(hours=2))
    expectation_batch_size = Use(lambda: 50)
    max_searches_per_cycle = Use(lambda: 20)

    @classmethod
    def build(cls, **kwargs: Any) -> _ConfigLoaderSource:
        """Build with the required variables also in the environment, as the loader reads them."""
        os.environ.setdefault("GOOGLE_SECOPS_PROJECT_ID", "424430341464")
        os.environ.setdefault(
            "GOOGLE_SECOPS_CUSTOMER_ID", "239a4b6a-a8f6-4819-95d7-5a94557b0cd4"
        )
        os.environ.setdefault("GOOGLE_SECOPS_CONSOLE_URL", CONSOLE_URL)
        return super().build(**kwargs)


# ---- detections ---------------------------------------------------------------------------------------------


def detection(name: str = "rule_detection_alerting") -> dict[str, Any]:
    """A fresh copy of a detection fixture."""
    return copy.deepcopy(load(f"detections/{name}.json"))


def events(det: dict[str, Any]) -> list[dict[str, Any]]:
    """The UDM events embedded in a detection."""
    return [
        ref["event"]
        for element in det.get("collectionElements", [])
        for ref in element.get("references", [])
    ]


def without_identifier(det: dict[str, Any]) -> dict[str, Any]:
    """The same detection with every process path and command line free of any OpenAEV identifier."""
    for event in events(det):
        for side in ("principal", "target"):
            process = event.get(side, {}).get("process")
            if process:
                process.get("file", {})[
                    "fullPath"
                ] = "C:\\Windows\\System32\\rundll32.exe"
                process.pop("commandLine", None)
    return det


def with_identifier(det: dict[str, Any], identifier: str) -> dict[str, Any]:
    """The same detection whose implant event carries another identifier."""
    events(det)[0]["principal"]["process"]["file"][
        "fullPath"
    ] = f"C:\\agent\\{identifier}.exe"
    return det


def with_network(
    det: dict[str, Any],
    *,
    principal_ip: list[str] | None = None,
    target_ip: list[str] | None = None,
    principal_host: str | None = None,
    target_host: str | None = None,
    at: datetime | None = None,
) -> dict[str, Any]:
    """Set the addresses, hosts and time of every embedded event."""
    for event in events(det):
        principal = event.setdefault("principal", {})
        target = event.setdefault("target", {})
        if principal_ip is not None:
            principal["ip"] = principal_ip
        if target_ip is not None:
            target["ip"] = target_ip
        if principal_host is not None:
            principal["hostname"] = principal_host
            principal.setdefault("asset", {})["hostname"] = principal_host
        if target_host is not None:
            target["hostname"] = target_host
            target.setdefault("asset", {})["hostname"] = target_host
        if at is not None:
            event["metadata"]["eventTimestamp"] = stamp(at)
    return det


def results_page(
    dets: list[dict[str, Any]], total: int | None = None, next_token: str | None = None
) -> dict[str, Any]:
    """A ``searchedResults`` page holding these detections."""
    page: dict[str, Any] = {
        "searchedResults": [
            {"resultRow": {"detectionRecord": {"collection": d}}} for d in dets
        ],
        "totalSize": str(len(dets) if total is None else total),
    }
    if next_token:
        page["nextPageToken"] = next_token
    return page


# ---- OpenAEV expectations -----------------------------------------------------------------------------------


def _signatures(
    identifier: str | None,
    source_ip: str | None,
    target_ip: str | None,
    target_host: str | None,
    start: datetime,
    end: datetime,
) -> list[dict[str, str]]:
    signatures = []
    if identifier:
        signatures.append({"type": "parent_process_name", "value": identifier})
    if source_ip:
        kind = "source_ipv6_address" if ":" in source_ip else "source_ipv4_address"
        signatures.append({"type": kind, "value": source_ip})
    if target_ip:
        kind = "target_ipv6_address" if ":" in target_ip else "target_ipv4_address"
        signatures.append({"type": kind, "value": target_ip})
    if target_host:
        signatures.append({"type": "target_hostname_address", "value": target_host})
    signatures.append({"type": "start_date", "value": stamp(start)})
    signatures.append({"type": "end_date", "value": stamp(end)})
    return signatures


def agent_expectation(
    identifier: str = MARKER,
    *,
    source_ip: str | None = None,
    target_ip: str | None = "10.10.20.31",
    target_host: str | None = "win-target-01",
    start: datetime = ATTACK_START,
    end: datetime = ATTACK_END,
) -> DetectionExpectation:
    """A pending Detection expectation of an agent attack: identifier, addresses, host and dates."""
    return DetectionExpectation(
        api_client=None,
        inject_expectation_id=uuid.uuid4(),
        inject_expectation_signatures=_signatures(
            identifier, source_ip, target_ip, target_host, start, end
        ),
    )


def injector_expectation(
    *,
    source_ip: str = "10.10.5.4",
    target_ip: str = "10.10.20.31",
    start: datetime = ATTACK_START,
    end: datetime = ATTACK_END,
) -> dict[str, Any]:
    """A pending Detection expectation of a NetExec or Nmap attack, in the injectors' spelling.

    It stays a raw dict: pyoaev's strict enum rejects ``source_ipv4`` and ``start_time`` until the collector's
    signature compatibility layer (C4) reads them.
    """
    return {
        "inject_expectation_id": str(uuid.uuid4()),
        "inject_expectation_type": "DETECTION",
        "inject_expectation_signatures": [
            {"type": "source_ipv4", "value": source_ip},
            {"type": "target_ipv4", "value": target_ip},
            {"type": "start_time", "value": stamp(start)},
            {"type": "end_time", "value": stamp(end)},
        ],
    }


def prevention_expectation(identifier: str = MARKER) -> PreventionExpectation:
    """A Prevention expectation, which the collector never answers."""
    return PreventionExpectation(
        api_client=None,
        inject_expectation_id=uuid.uuid4(),
        inject_expectation_signatures=_signatures(
            identifier, None, None, None, ATTACK_START, ATTACK_END
        ),
    )


def expired_expectation() -> DetectionExpectation:
    """An attack from three days ago, past any expiry."""
    start = ATTACK_START - timedelta(days=3)
    return agent_expectation(marker(), start=start, end=start + timedelta(minutes=1))


def waited_expectation(wait: timedelta = timedelta(hours=2)) -> DetectionExpectation:
    """An attack whose end plus the wait is already past."""
    end = datetime.now(timezone.utc) - wait - timedelta(minutes=5)
    return agent_expectation(marker(), start=end - timedelta(minutes=1), end=end)


def same_endpoint_pair() -> tuple[DetectionExpectation, DetectionExpectation]:
    """Two agent attacks on one endpoint at the same time."""
    return agent_expectation(marker()), agent_expectation(marker())
