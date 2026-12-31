"""KQL of the advanced hunting lookups.

Every query answers for a group of targets. The rows carry the keys that lead
back to a target, and the caller checks each row against its target again.
"""

import re
from datetime import datetime, timedelta
from typing import NamedTuple

# Name every OpenAEV implant executable carries.
IMPLANT_NAME_MARKER = "oaev-implant-"

DEVICE_ID_PATTERN = re.compile(r"^[A-Za-z0-9-]{1,128}$")
# Defender alert ids hold letters, digits, an underscore and a minus sign.
ALERT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
# No quote, backslash or line break: the name is written in a KQL string.
SERVICE_NAME_PATTERN = re.compile(r"^[\w .$@()+\-]{1,256}$")

# Half-width of the window around the creation of a process looked up.
PROCESS_WINDOW = timedelta(minutes=2)
# Longest activity of one alert read back from its latest activity.
MAX_ALERT_WINDOW = timedelta(hours=6)
ALERT_WINDOW_MARGIN = timedelta(minutes=2)
# A service is registered milliseconds after the command that creates it.
SERVICE_WINDOW_BEFORE = timedelta(seconds=30)
# Implants that ran shortly before an event no process is recorded for.
NEIGHBOUR_WINDOW_BEFORE = timedelta(minutes=2)
WINDOW_AFTER = timedelta(seconds=1)

INITIATING_COLUMNS = (
    "InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCreationTime,"
    " InitiatingProcessParentFileName, InitiatingProcessParentId,"
    " InitiatingProcessParentCreationTime"
)
# Tables an evidence row can come from, with the columns each adds.
EVENT_TABLES = {
    "DeviceProcessEvents": "FileName, ProcessId, ProcessCreationTime",
    "DeviceFileEvents": "FileName",
    "DeviceImageLoadEvents": "FileName",
    "DeviceRegistryEvents": "RegistryKey",
    "DeviceNetworkEvents": "",
    "DeviceLogonEvents": "",
    "DeviceEvents": (
        "FileName, RegistryKey,"
        " ServiceName = tostring(parse_json(AdditionalFields).ServiceName)"
    ),
}


class ProcessRef(NamedTuple):
    """One process: its id is reused, so the creation time is part of the key."""

    device_id: str
    process_id: int
    created: datetime


class AlertRef(NamedTuple):
    """The activity of one alert; an evidence appended later changes the key."""

    alert_id: str
    start: datetime
    end: datetime


class ServiceRef(NamedTuple):
    """One service registered on a device at a given time."""

    device_id: str
    service_name: str
    time: datetime


class EventRef(NamedTuple):
    """One event of a device."""

    device_id: str
    time: datetime


def _datetime(value: datetime) -> str:
    return f"datetime({value.isoformat()})"


def _between(start: datetime, end: datetime) -> str:
    return f"Timestamp between ({_datetime(start)} .. {_datetime(end)})"


def _strings(values: list[str]) -> str:
    return ", ".join(f'"{value}"' for value in values)


def _process_events(conditions: list[tuple[str, datetime, datetime]]) -> str:
    """DeviceProcessEvents rows matching any condition, each in its own window."""
    start = min(condition[1] for condition in conditions)
    end = max(condition[2] for condition in conditions)
    clauses = " or ".join(
        f"({clause} and {_between(clause_start, clause_end)})"
        for clause, clause_start, clause_end in conditions
    )
    return f"DeviceProcessEvents | where {_between(start, end)} | where {clauses}"


def build_process_query(processes: list[ProcessRef]) -> str:
    """The parent and the grandparent of each process."""
    source = _process_events(
        [
            (
                f'DeviceId == "{process.device_id}"'
                f" and ProcessId == {process.process_id}",
                process.created - PROCESS_WINDOW,
                process.created + PROCESS_WINDOW,
            )
            for process in processes
        ]
    )
    return (
        f"{source} | project DeviceId, ProcessId, ProcessCreationTime,"
        f" {INITIATING_COLUMNS}"
    )


def build_alert_events_query(alerts: list[AlertRef]) -> str:
    """The event behind each device evidence row of the alerts.

    A device row carries the exact time of the event that raised it, and an
    alert that keeps growing has one row per append, which Graph does not show.
    A row whose event is not ingested yet comes back with an empty EventTable.
    """
    window = _between(
        min(alert.start for alert in alerts), max(alert.end for alert in alerts)
    )
    alert_ids = _strings([alert.alert_id for alert in alerts])
    tables = ", ".join(
        f"({table} | where {window}"
        " | where DeviceId in (Devices) and Timestamp in (Times)"
        f' | project DeviceId, Timestamp, EventTable = "{table}",'
        f" {INITIATING_COLUMNS}{', ' + columns if columns else ''})"
        for table, columns in EVENT_TABLES.items()
    )
    return (
        f"let Evidence = materialize(AlertEvidence | where {window}"
        f" | where AlertId in ({alert_ids}) | where isnotempty(DeviceId)"
        " | distinct AlertId, DeviceId, Timestamp);"
        " let Devices = Evidence | distinct DeviceId;"
        " let Times = Evidence | distinct Timestamp;"
        f" Evidence | join kind=leftouter (union {tables}) on DeviceId, Timestamp"
        " | project AlertId, DeviceId, Timestamp, EventTable, FileName, ProcessId,"
        f" ProcessCreationTime, RegistryKey, ServiceName, {INITIATING_COLUMNS}"
    )


def build_service_query(services: list[ServiceRef]) -> str:
    """The processes whose command line names each service, around its creation."""
    source = _process_events(
        [
            (
                f'DeviceId == "{service.device_id}"'
                f' and ProcessCommandLine contains "{service.service_name}"',
                service.time - SERVICE_WINDOW_BEFORE,
                service.time + WINDOW_AFTER,
            )
            for service in services
        ]
    )
    return (
        f"{source} | project DeviceId, Timestamp, FileName, ProcessCommandLine,"
        f" {INITIATING_COLUMNS}"
    )


def build_neighbour_query(events: list[EventRef]) -> str:
    """The implants whose processes ran on the device just before each event."""
    source = _process_events(
        [
            (
                f'DeviceId == "{event.device_id}"',
                event.time - NEIGHBOUR_WINDOW_BEFORE,
                event.time + WINDOW_AFTER,
            )
            for event in events
        ]
    )
    return (
        f'{source} | where FileName startswith "{IMPLANT_NAME_MARKER}"'
        f' or InitiatingProcessFileName startswith "{IMPLANT_NAME_MARKER}"'
        f' or InitiatingProcessParentFileName startswith "{IMPLANT_NAME_MARKER}"'
        " | project DeviceId, Timestamp, FileName, InitiatingProcessFileName,"
        " InitiatingProcessParentFileName"
    )


def build_blocked_query(alert_ids: list[str]) -> str:
    """The process and file rows Defender blocked in the alerts (collectors#754)."""
    return (
        f"AlertEvidence | where AlertId in ({_strings(alert_ids)})"
        ' | where EntityType in ("Process", "File")'
        " | extend Fields = parse_json(AdditionalFields)"
        " | extend DetectionStatus = tostring(Fields.DetectionStatus)"
        ' | where DetectionStatus in~ ("Blocked", "Prevented")'
        " | project AlertId, EntityType, FileName, ProcessCommandLine,"
        " ProcessId = tolong(Fields.ProcessId),"
        " ProcessCreationTime = todatetime(Fields.CreationTimeUtc)"
    )
