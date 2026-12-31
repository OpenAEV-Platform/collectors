"""Ties each alert to the implants whose process tree raised it.

One rule for every alert (collectors#753, #756): an implant is attributed when
its process tree produced an evidence of the alert, never because it ran on the
same device during the activity of the alert. The decision is taken for each
evidence row, so one alert can credit several injects, and an evidence added to
an old or resolved alert is judged on its own.
"""

import logging
import re
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import TypeAdapter, ValidationError
from src.source.hunting import HuntingClient, Row
from src.source.hunting_queries import (
    ALERT_ID_PATTERN,
    ALERT_WINDOW_MARGIN,
    DEVICE_ID_PATTERN,
    IMPLANT_NAME_MARKER,
    MAX_ALERT_WINDOW,
    NEIGHBOUR_WINDOW_BEFORE,
    SERVICE_NAME_PATTERN,
    SERVICE_WINDOW_BEFORE,
    WINDOW_AFTER,
    AlertRef,
    EventRef,
    ProcessRef,
    ServiceRef,
    build_alert_events_query,
    build_blocked_query,
    build_neighbour_query,
    build_process_query,
    build_service_query,
)
from src.source.models.evidences import (
    fileEvidence,
    processEvidence,
    service_name_of_registry_key,
)
from src.source.source_data import Alert, Attribution

LOG_PREFIX = "[DefenderAttribution]"
logger = logging.getLogger(__name__)

# detectionSource of an alert raised by Defender Antivirus (collectors#754).
ANTIVIRUS_DETECTION_SOURCE = "antivirus"
# Lookups up one process tree; each one reads two more generations.
MAX_CLIMBS = 4
# An implant lives for minutes: a parent created long before its child (a session
# shell, services.exe) leads to no implant and is not looked up.
MAX_PARENT_AGE = timedelta(hours=24)
# A command that creates or reconfigures a service, as opposed to one that
# starts, stops or deletes it.
SERVICE_CREATION_PATTERN = re.compile(r"create|config|new-service|set-service", re.I)
# Two commands this close to each other are both candidates for one service.
SERVICE_TIE = timedelta(seconds=1)
# Latest activity of the implant credited for an event no process links to it.
NEIGHBOUR_MAX_AGE = timedelta(seconds=5)
# WMI runs a command on behalf of its caller: the chain stops at this process.
WMI_HOST = "wmiprvse.exe"

_DATETIME = TypeAdapter(datetime)

REASON_PROCESS_TREE = "the implant started the process of an alert evidence"
REASON_EVENT = "the implant's process tree produced the event behind the alert"
REASON_SERVICE = "the implant's command created the service named by the alert"
REASON_NEIGHBOUR = "no process links to the event and only this implant was running"


def _time(value: Any) -> datetime | None:
    """A hunting time, cut to the microsecond as the Graph evidence times are."""
    try:
        time = _DATETIME.validate_python(value)
    except ValidationError:
        return None
    return time if time.tzinfo else time.replace(tzinfo=UTC)


def _is_implant(name: Any) -> bool:
    return isinstance(name, str) and IMPLANT_NAME_MARKER in name.lower()


def _implants(row: Row, *columns: str) -> set[str]:
    return {row[column].lower() for column in columns if _is_implant(row.get(column))}


def _process_ref(device_id: Any, process_id: Any, created: Any) -> ProcessRef | None:
    time = _time(created)
    if (
        not isinstance(device_id, str)
        or not DEVICE_ID_PATTERN.match(device_id)
        or not isinstance(process_id, int)
        or process_id <= 0
        or time is None
    ):
        return None
    return ProcessRef(device_id, process_id, time)


def _next_ancestor(row: Row, since: datetime | None) -> ProcessRef | None:
    """The oldest process a row identifies, whose own parents it does not name."""
    device_id = row.get("DeviceId")
    ancestor = _process_ref(
        device_id,
        row.get("InitiatingProcessParentId"),
        row.get("InitiatingProcessParentCreationTime"),
    ) or _process_ref(
        device_id,
        row.get("InitiatingProcessId"),
        row.get("InitiatingProcessCreationTime"),
    )
    if ancestor and since and since - ancestor.created > MAX_PARENT_AGE:
        return None
    return ancestor


_ACTORS = ("InitiatingProcessFileName", "InitiatingProcessParentFileName")


def needs_blocked_lookup(alert: Alert) -> bool:
    """Whether the block of an antivirus alert must be read through hunting.

    Graph can serve the process and file evidences of a Defender Antivirus block
    as detected only (collectors#754). An alert that already proves the
    prevention costs no lookup.
    """
    return (
        alert.detection_source == ANTIVIRUS_DETECTION_SOURCE
        and bool(alert.evidence)
        and not alert.has_prevented_evidence()
        and ALERT_ID_PATTERN.match(alert.id) is not None
    )


def needs_events_lookup(alert: Alert) -> bool:
    """Whether the events behind the alert's device rows must be read.

    An alert whose process evidences all lead to an implant is already
    explained. Any other one is, whatever its age or triage status.
    """
    if not alert.device_ids() or not ALERT_ID_PATTERN.match(alert.id):
        return False
    return not alert.process_evidences() or bool(alert.unexplained_roots())


def alert_ref(alert: Alert) -> AlertRef:
    """The activity of the alert to read, at most its latest hours."""
    end = alert.last_activity_date_time
    start = min(alert.first_activity_date_time or end, end)
    return AlertRef(
        alert.id,
        max(start, end - MAX_ALERT_WINDOW) - ALERT_WINDOW_MARGIN,
        end + ALERT_WINDOW_MARGIN,
    )


class AlertAttributor:
    """Attributes the alerts of one fetch, with as few hunting queries as possible."""

    def __init__(self, client: HuntingClient) -> None:
        self._client = client
        # alerts a lookup gave no answer for: their expectations stay pending
        self._unanswered: set[str] = set()

    def attribute(self, alerts: list[Alert]) -> None:
        """Complete the alerts in place.

        The most recent activity is read first, so a cap or a throttling leaves
        out the oldest alerts.
        """
        alerts = sorted(
            alerts, key=lambda alert: alert.last_activity_date_time, reverse=True
        )
        self._read_blocked_evidences(alerts)
        self._explain_processes(alerts)
        self._explain_events(alerts)
        counts = self._client.counts
        logger.info(
            f"{LOG_PREFIX} Hunting summary: {counts['queries']} queries run, "
            f"{counts['from memory']} answers from memory, "
            f"{counts['throttled']} throttled, "
            f"{len(self._unanswered)} alerts without a complete answer"
        )
        if self._unanswered:
            logger.warning(
                f"{LOG_PREFIX} Alerts left for the next cycle, their expectations "
                f"stay pending: {sorted(self._unanswered)}"
            )

    # Antivirus blocks -----------------------------------------------------

    def _read_blocked_evidences(self, alerts: list[Alert]) -> None:
        by_key: dict[tuple[str, datetime], list[Alert]] = defaultdict(list)
        for alert in alerts:
            if needs_blocked_lookup(alert):
                by_key[(alert.id, alert.last_update_date_time)].append(alert)

        def read(key: tuple[str, datetime], rows: list[Row]) -> tuple[Any, bool]:
            found = [row for row in rows if row.get("AlertId") == key[0]]
            return found, bool(found)

        answers = self._client.lookup(
            "blocked",
            list(by_key),
            lambda keys: build_blocked_query([key[0] for key in keys]),
            read,
        )
        for key, same_alerts in by_key.items():
            if key not in answers:
                self._unanswered.add(key[0])
                continue
            for alert in same_alerts:
                devices = alert.device_ids()
                # the process rows of AlertEvidence carry no device id
                device_id = devices[0] if len(devices) == 1 else None
                alert.hunting_blocked_evidences = [
                    evidence
                    for row in answers[key]
                    if (evidence := self._blocked_evidence(row, device_id))
                ]

    @staticmethod
    def _blocked_evidence(
        row: Row, device_id: str | None
    ) -> processEvidence | fileEvidence | None:
        file_name = row.get("FileName") or None
        if str(row.get("EntityType", "")).lower() == "file":
            if file_name is None:
                return None
            return fileEvidence.model_validate(
                {
                    "@odata.type": "#microsoft.graph.security.fileEvidence",
                    "detectionStatus": "blocked",
                    "fileDetails": {"fileName": file_name},
                }
            )
        command_line = row.get("ProcessCommandLine") or None
        # Defender can leave both names empty: the process id then leads to them
        if file_name is None and command_line is None and not row.get("ProcessId"):
            return None
        return processEvidence.model_validate(
            {
                "@odata.type": "#microsoft.graph.security.processEvidence",
                "detectionStatus": "blocked",
                "imageFile": {"fileName": file_name},
                "processCommandLine": command_line,
                "processId": row.get("ProcessId"),
                "processCreationDateTime": row.get("ProcessCreationTime"),
                "mdeDeviceId": device_id,
            }
        )

    # Process trees --------------------------------------------------------

    def _explain_processes(self, alerts: list[Alert]) -> None:
        """Climb from each process chain of an alert, not from the alert."""
        starts: dict[ProcessRef, list[Alert]] = defaultdict(list)
        for alert in alerts:
            for process in alert.unexplained_roots():
                ref = process.ref
                if (
                    ref
                    and DEVICE_ID_PATTERN.match(ref.device_id)
                    and alert_ref(alert).start - ref.created <= MAX_PARENT_AGE
                ):
                    starts[ref].append(alert)
        implants, unanswered = self._climb(list(starts))
        for process, process_alerts in starts.items():
            for alert in process_alerts:
                if process in unanswered:
                    self._unanswered.add(alert.id)
                for implant in implants.get(process, set()):
                    self._attribute(
                        alert,
                        Attribution(implant, REASON_PROCESS_TREE, process.created),
                        process,
                    )

    def _climb(
        self, starts: list[ProcessRef]
    ) -> tuple[dict[ProcessRef, set[str]], set[ProcessRef]]:
        """The implant above each process, and the processes left unanswered."""
        implants: dict[ProcessRef, set[str]] = {}
        unanswered: set[ProcessRef] = set()
        current = {start: start for start in starts}
        for _ in range(MAX_CLIMBS):
            if not current:
                break
            rows = self._client.lookup(
                "process", list(current.values()), build_process_query, self._read_row
            )
            following: dict[ProcessRef, ProcessRef] = {}
            for start, process in current.items():
                if process not in rows:
                    unanswered.add(start)
                    continue
                row = rows[process]
                if row is None:
                    continue
                if found := _implants(row, *_ACTORS):
                    implants[start] = found
                elif (
                    ancestor := _next_ancestor(row, process.created)
                ) and ancestor != process:
                    following[start] = ancestor
            current = following
        return implants, unanswered

    @staticmethod
    def _read_row(process: ProcessRef, rows: list[Row]) -> tuple[Row | None, bool]:
        for row in rows:
            found = _process_ref(
                row.get("DeviceId"),
                row.get("ProcessId"),
                row.get("ProcessCreationTime"),
            )
            if found == process:
                return row, True
        return None, False

    # Events ---------------------------------------------------------------

    def _explain_events(self, alerts: list[Alert]) -> None:
        by_ref: dict[AlertRef, list[Alert]] = defaultdict(list)
        for alert in alerts:
            if needs_events_lookup(alert):
                by_ref[alert_ref(alert)].append(alert)

        def read(ref: AlertRef, rows: list[Row]) -> tuple[list[Row], bool]:
            found = [row for row in rows if row.get("AlertId") == ref.alert_id]
            complete = bool(found) and all(row.get("EventTable") for row in found)
            return found, complete

        answers = self._client.lookup(
            "events", list(by_ref), build_alert_events_query, read
        )
        events: list[tuple[Alert, Row]] = []
        for ref, same_alerts in by_ref.items():
            if ref not in answers:
                self._unanswered.add(ref.alert_id)
                continue
            events += [(alert, row) for alert in same_alerts for row in answers[ref]]

        events = self._explain_by_process(events)
        events = self._explain_by_service(events)
        self._explain_by_neighbour(events)

    def _implants_of_rows(self, rows: list[Row]) -> tuple[list[set[str]], set[int]]:
        """The implants above each row, and the positions left unanswered."""
        found = [_implants(row, "FileName", *_ACTORS) for row in rows]
        ancestors = {
            index: ancestor
            for index, row in enumerate(rows)
            if not found[index]
            and (ancestor := _next_ancestor(row, _time(row.get("Timestamp"))))
        }
        climbed, unanswered = self._climb(list(ancestors.values()))
        for index, ancestor in ancestors.items():
            found[index] = climbed.get(ancestor, set())
        return found, {
            index for index, ancestor in ancestors.items() if ancestor in unanswered
        }

    def _explain_by_process(
        self, events: list[tuple[Alert, Row]]
    ) -> list[tuple[Alert, Row]]:
        """Attribute the events of an implant's process tree; return the others."""
        implants, unanswered = self._implants_of_rows([row for _, row in events])
        others = []
        for index, (alert, row) in enumerate(events):
            if index in unanswered:
                self._unanswered.add(alert.id)
            for implant in implants[index]:
                self._attribute(
                    alert,
                    Attribution(implant, REASON_EVENT, _time(row.get("Timestamp"))),
                )
            if not implants[index]:
                others.append((alert, row))
        return others

    def _explain_by_service(
        self, events: list[tuple[Alert, Row]]
    ) -> list[tuple[Alert, Row]]:
        """Attribute a service to the command that created it (collectors#753).

        services.exe registers a service on behalf of its caller, so no process
        links the two. The service name in the command line does.
        """
        services: dict[ServiceRef, list[Alert]] = defaultdict(list)
        others = []
        for alert, row in events:
            names = alert.service_names()
            names.add(service_name_of_registry_key(row.get("RegistryKey")))
            names.add(row.get("ServiceName"))
            device_id, time = row.get("DeviceId"), _time(row.get("Timestamp"))
            refs = [
                ServiceRef(device_id, name, time)
                for name in names
                if name
                and SERVICE_NAME_PATTERN.match(name)
                and time
                and DEVICE_ID_PATTERN.match(str(device_id))
            ]
            for ref in refs:
                services[ref].append(alert)
            if not refs:
                others.append((alert, row))

        answers = self._client.lookup(
            "service", list(services), build_service_query, self._read_creations
        )
        creations = [(service, row) for service in answers for row in answers[service]]
        implants, unanswered = self._implants_of_rows([row for _, row in creations])
        creators: dict[ServiceRef, list[set[str]]] = defaultdict(list)
        incomplete = set(services) - set(answers)
        for index, (service, _) in enumerate(creations):
            creators[service].append(implants[index])
            if index in unanswered:
                incomplete.add(service)
        for service, service_alerts in services.items():
            if service in incomplete:
                self._unanswered.update(alert.id for alert in service_alerts)
                continue
            found = creators[service]
            names = set().union(*found)
            # every command that can have created the service must be of one implant
            if len(names) != 1 or not all(found):
                continue
            for alert in service_alerts:
                self._attribute(
                    alert, Attribution(min(names), REASON_SERVICE, service.time)
                )
        return others

    @staticmethod
    def _read_creations(service: ServiceRef, rows: list[Row]) -> tuple[list[Row], bool]:
        """The commands that can have created the service: the closest in time."""
        name = re.compile(
            rf"(?<![\w-]){re.escape(service.service_name)}(?![\w-])", re.I
        )
        candidates: list[tuple[timedelta, Row]] = []
        for row in rows:
            time = _time(row.get("Timestamp"))
            command_line = str(row.get("ProcessCommandLine") or "")
            if (
                row.get("DeviceId") == service.device_id
                and time
                and service.time - SERVICE_WINDOW_BEFORE <= time
                and time <= service.time + WINDOW_AFTER
                and name.search(command_line)
                and SERVICE_CREATION_PATTERN.search(name.sub("", command_line))
            ):
                candidates.append((abs(service.time - time), row))
        if not candidates:
            return [], False
        closest = min(gap for gap, _ in candidates)
        return [row for gap, row in candidates if gap - closest <= SERVICE_TIE], True

    def _explain_by_neighbour(self, events: list[tuple[Alert, Row]]) -> None:
        """Attribute an event no process links to its cause to a lone implant.

        Some events (a local account changed) name no process at all, and WMI
        starts a process on behalf of its caller. The time and the device are
        then the only link: it holds when one single implant ran just before the
        event, and credits nobody when several did.
        """
        orphans: dict[EventRef, list[Alert]] = defaultdict(list)
        for alert, row in events:
            time = _time(row.get("Timestamp"))
            no_process = not any(row.get(name) for name in ("FileName", *_ACTORS))
            through_wmi = WMI_HOST in {str(row.get(name)).lower() for name in _ACTORS}
            if (
                row.get("EventTable")
                and time
                and DEVICE_ID_PATTERN.match(str(row.get("DeviceId")))
                and (no_process or through_wmi)
            ):
                orphans[EventRef(row["DeviceId"], time)].append(alert)

        answers = self._client.lookup(
            "neighbour", list(orphans), build_neighbour_query, self._read_neighbours
        )
        for event, event_alerts in orphans.items():
            if event not in answers:
                self._unanswered.update(alert.id for alert in event_alerts)
                continue
            last_seen = answers[event]
            if len(last_seen) != 1:
                continue
            [(implant, time)] = last_seen.items()
            if event.time - time <= NEIGHBOUR_MAX_AGE:
                for alert in event_alerts:
                    self._attribute(
                        alert, Attribution(implant, REASON_NEIGHBOUR, event.time)
                    )

    @staticmethod
    def _read_neighbours(
        event: EventRef, rows: list[Row]
    ) -> tuple[dict[str, datetime], bool]:
        last_seen: dict[str, datetime] = {}
        for row in rows:
            time = _time(row.get("Timestamp"))
            if (
                row.get("DeviceId") != event.device_id
                or time is None
                or not event.time - NEIGHBOUR_WINDOW_BEFORE
                <= time
                <= event.time + WINDOW_AFTER
            ):
                continue
            for implant in _implants(row, "FileName", *_ACTORS):
                last_seen[implant] = max(time, last_seen.get(implant, time))
        return last_seen, bool(last_seen)

    @staticmethod
    def _attribute(
        alert: Alert, attribution: Attribution, process: ProcessRef | None = None
    ) -> None:
        alert.add_attribution(attribution, process)
        logger.info(
            f"{LOG_PREFIX} Alert id={alert.id} attributed to {attribution.implant}: "
            f"{attribution.reason}"
        )
