"""DefenderDataFetcher: fetches alerts from Microsoft Graph Security API v2.

Implements DataFetcherProtocol with pagination, rate limiting, auth recovery,
and structured logging. Uses requests.Session with urllib3.Retry for
transient error handling.
"""

import logging
import re
from datetime import timedelta
from typing import Any
from urllib.parse import urljoin, urlsplit

from pydantic import HttpUrl, ValidationError
from pyoaev.signatures.types import SignatureTypes
from requests import RequestException, Session
from requests.adapters import HTTPAdapter
from src.auth.ms_graph_auth_client import MSGraphAuthClient
from src.collector.protocols.data_fetcher import FetchParamsHook
from src.collector.types.collector import SourceConfig
from src.source.models.evidences import fileEvidence, processEvidence
from src.source.source_data import Alert
from urllib3.util import Retry

LOG_PREFIX = "[DefenderDataFetcher]"
logger = logging.getLogger(__name__)

# Name every OpenAEV implant executable carries: an alert whose evidences already
# name it needs no drill-down (collectors#611).
IMPLANT_NAME_MARKER = "oaev-implant-"
# Bounds of the hunting drill-down: half-width of the time window around the
# creation of the process looked up, and number of lookups per fetch.
DRILLDOWN_HALF_WINDOW = timedelta(minutes=2)
MAX_DRILLDOWNS_PER_FETCH = 50
# Bounds of the drill-down by device and time (collectors#737): longest activity
# window read before the margin, and implant names kept per lookup. The query
# returns one row per implant name, most recently active first (collectors#740),
# so the cap counts inject runs on the device, never process triples.
MAX_DEVICE_DRILLDOWN_WINDOW = timedelta(hours=6)
MAX_DEVICE_DRILLDOWN_ROWS = 500
DEVICE_DRILLDOWN_COLUMN = "ImplantName"
DEVICE_ID_PATTERN = re.compile(r"^[A-Za-z0-9-]{1,128}$")
# Alert ids are GUIDs in Graph; anything else never reaches a hunting query.
ALERT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
# detectionSource of an alert raised by Defender Antivirus (collectors#754).
ANTIVIRUS_DETECTION_SOURCE = "antivirus"
BLOCKED_ROW_COLUMNS = ("EntityType", "FileName", "ProcessCommandLine")


class DrilldownError(Exception):
    """A hunting drill-down failed: the fetch says nothing about the alerts."""


class DefenderDataFetcher:
    """Implements DataFetcherProtocol for Microsoft Defender alerts.

    Fetches alerts from the Microsoft Graph Security API v2, handles
    pagination and auth recovery (HTTP 401).
    """

    def __init__(
        self,
        config: SourceConfig,
        fetch_params_hook: FetchParamsHook | None = None,
    ) -> None:
        """Initialize the data fetcher.

        Args:
            config: Source configuration containing authentication and
                connection parameters.
            fetch_params_hook: Optional callable that receives the filter params
                dict before the first request and returns the (possibly
                modified) params dict. Use this to inject custom filters
                such as a since_datetime clause without mutating fetcher
                state.
        """
        self.config = config
        self.auth_client = MSGraphAuthClient(config)
        self._fetch_params_hook = fetch_params_hook
        self._drilldown_available = True
        self._build_session()

    def _build_session(self) -> None:
        """Build requests.Session with urllib3 Retry adapter."""
        self.session = Session()
        retries = Retry(
            total=self.config.max_fetch_retries,
            allowed_methods=["GET"],
            status_forcelist=[500, 502, 503, 504],
            backoff_factor=0.5,
            backoff_jitter=0.2,
            respect_retry_after_header=True,
        )
        adapter = HTTPAdapter(max_retries=retries)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)

    def close(self) -> None:
        """Close the underlying requests.Session connection pool."""
        self.session.close()

    def _build_url(self, path: str) -> str:
        """Build a full URL from the configured base_url and a path.

        Uses directory semantics: ensures trailing slash on base, strips
        leading slash from path, so urljoin preserves the base path segment
        (e.g. /v1.0) rather than replacing it.

        Args:
            path: The API path to append to the base URL.

        Returns:
            The full URL string.

        Raises:
            ValueError: If the path contains a scheme or netloc.
        """
        reference = urlsplit(path)

        if reference.scheme or reference.netloc:
            raise ValueError("URL reference must not replace the base origin")

        base = self.config.base_url.encoded_string().rstrip("/") + "/"
        relative_path = path.lstrip("/")

        return HttpUrl(urljoin(base, relative_path)).encoded_string()

    def _build_filter_params(self) -> dict[str, str]:
        """Build OData filter parameters from config.

        Combines serviceSource filter. Always orders results by lastUpdateDateTime
        descending (most recent first).

        Returns:
            Dict with $filter and $orderby parameters.
        """
        return {
            "$filter": f"serviceSource eq '{self.config.filter_service_source}'",
            "$orderby": "lastUpdateDateTime desc",
        }

    def fetch_data(self) -> list[Alert]:
        """Retrieve all Defender alerts from the Graph Security API.

        Follows @odata.nextLink pagination until no next page exists.
        Handles HTTP 401 (token refresh + single retry).
        Returns one Alert (SourceDataProtocol-valid) per alert,
        all pages merged. Results are ordered by lastUpdateDateTime
        descending (most recent first).

        Returns:
            A list of Alert instances.
        """
        url = self._build_url("security/alerts_v2")
        params = self._build_filter_params()

        if self._fetch_params_hook:
            params = self._fetch_params_hook(params)

        logger.info(f"{LOG_PREFIX} Query url built, url: {url}, params: {params}")

        all_alerts: list[Alert] = []
        page_count = 0

        while url:
            request_attempt = 0
            token = self.auth_client.get_access_token()

            while request_attempt < self.config.max_fetch_retries:
                request_attempt += 1

                response = self.session.get(
                    url,
                    headers={"Authorization": f"Bearer {token}"},
                    params=params,
                )

                logger.info(
                    f"Requesting with url {response.url}, reponse with status code {response.status_code}"
                )

                # Handle token expiry
                if response.status_code == 401:
                    logger.info(
                        f"{LOG_PREFIX} Token expired (attempt {request_attempt}), refreshing"
                    )
                    # force refresh implicitly handled by msal
                    token = self.auth_client.get_access_token()
                    continue

                response.raise_for_status()
                break

            response.raise_for_status()
            data = response.json()

            if not isinstance(data, dict):
                raise ValueError("Graph response must be a JSON object")

            value = data.get("value")
            if not isinstance(value, list):
                raise ValueError("Graph response 'value' must be a list")

            # Validate and filter each alert
            for raw_alert in value:
                try:
                    alert = Alert(**raw_alert)
                except ValidationError as exc:
                    alert_id = (
                        raw_alert.get("id", "unknown")
                        if isinstance(raw_alert, dict)
                        else "unknown"
                    )
                    logger.info(
                        f"{LOG_PREFIX} Skipping malformed alert id={alert_id}: {exc}"
                    )
                    continue
                all_alerts.append(alert)

            # Follow pagination
            next_link = data.get("@odata.nextLink")
            if next_link is not None and not isinstance(next_link, str):
                raise ValueError("Graph '@odata.nextLink' must be a string")

            url = next_link
            params = None  # nextLink carries its own params

            page_count += 1
            logger.info(f"{LOG_PREFIX} Page {page_count}: fetched {len(value)} alerts")

        logger.info(
            f"{LOG_PREFIX} Total: {len(all_alerts)} alerts across {page_count} pages"
        )

        self.drill_down(all_alerts)

        return all_alerts

    @staticmethod
    def needs_drilldown(alert: Alert) -> bool:
        """Whether the alert carries process evidence but no name of an implant.

        Such an alert holds only child-tool evidence (reg.exe, cmd.exe): the
        ancestry missing from its evidences is read through advanced hunting.
        """
        if not alert.process_evidences():
            return False
        return not DefenderDataFetcher._names_an_implant(alert)

    @staticmethod
    def _names_an_implant(alert: Alert) -> bool:
        names = (
            alert.to_oaev_data()
            .model_dump()
            .get(SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME.value, [])
        )
        return any(IMPLANT_NAME_MARKER in str(name).lower() for name in names)

    @classmethod
    def needs_device_drilldown(cls, alert: Alert) -> bool:
        """Whether the alert carries device evidence only (collectors#737).

        A custom detection rule maps device, user or mailbox entities only, so
        its alerts hold no process evidence: the processes of the device in the
        alert's activity window are read through advanced hunting instead.
        """
        if alert.process_evidences() or not alert.device_ids():
            return False
        return not cls._names_an_implant(alert)

    @staticmethod
    def build_device_hunting_query(alert: Alert, device_id: str) -> str | None:
        """KQL reading the implant names active on one device in the alert's window.

        Only names of OpenAEV implants are returned, so the host and the time
        alone never attribute the alert. The three process columns are reduced
        to one implant name per row before the cap, ordered by the name's latest
        activity (collectors#740): the implant behind the alert's latest
        activity is always kept, whatever else ran on the device. Returns None
        for an unexpected device id.
        """
        if not DEVICE_ID_PATTERN.match(device_id):
            return None
        last = alert.last_activity_date_time
        first = alert.first_activity_date_time or last
        if first > last:
            first, last = last, first
        if last - first > MAX_DEVICE_DRILLDOWN_WINDOW:
            first = last - MAX_DEVICE_DRILLDOWN_WINDOW
        start = first - DRILLDOWN_HALF_WINDOW
        end = last + DRILLDOWN_HALF_WINDOW
        return (
            "DeviceProcessEvents"
            f" | where Timestamp between (datetime({start.isoformat()})"
            f" .. datetime({end.isoformat()}))"
            f' | where DeviceId == "{device_id}"'
            f' | where FileName startswith "{IMPLANT_NAME_MARKER}"'
            f' or InitiatingProcessFileName startswith "{IMPLANT_NAME_MARKER}"'
            " or InitiatingProcessParentFileName startswith"
            f' "{IMPLANT_NAME_MARKER}"'
            " | project Timestamp, Names = pack_array(FileName,"
            " InitiatingProcessFileName, InitiatingProcessParentFileName)"
            f" | mv-expand {DEVICE_DRILLDOWN_COLUMN} = Names to typeof(string)"
            f' | where {DEVICE_DRILLDOWN_COLUMN} startswith "{IMPLANT_NAME_MARKER}"'
            f" | summarize LastSeen = max(Timestamp) by {DEVICE_DRILLDOWN_COLUMN}"
            " | order by LastSeen desc"
            f" | take {MAX_DEVICE_DRILLDOWN_ROWS}"
        )

    @classmethod
    def needs_blocked_drilldown(cls, alert: Alert) -> bool:
        """Whether the alert needs its blocked evidences read through hunting.

        Defender Antivirus raises an alert whose Graph process and file evidences
        can carry only the detected copy of the block: the blocked row stays in
        the hunting tables (collectors#754). Only such an alert is read, and only
        while none of its own evidences says it was prevented, so an alert that
        already proves the prevention costs no lookup.
        """
        if alert.detection_source != ANTIVIRUS_DETECTION_SOURCE:
            return False
        if not alert.evidence or alert.has_prevented_evidence():
            return False
        return True

    @staticmethod
    def build_blocked_hunting_query(alert: Alert) -> str | None:
        """KQL reading the blocked process and file rows of one alert.

        Returns None for an alert id that is not a plain Graph id, so a foreign
        value never reaches the query.
        """
        if not ALERT_ID_PATTERN.match(alert.id):
            return None
        return (
            "AlertEvidence"
            f' | where AlertId == "{alert.id}"'
            ' | where EntityType in ("Process", "File")'
            " | extend DetectionStatus ="
            " tostring(parse_json(AdditionalFields).DetectionStatus)"
            ' | where DetectionStatus in~ ("Blocked", "Prevented")'
            f" | project {' , '.join(BLOCKED_ROW_COLUMNS)}"
        )

    @staticmethod
    def build_hunting_query(process: processEvidence) -> str | None:
        """KQL reading the ancestry of one process on its device, in a bounded window.

        Returns None when the evidence lacks the device, the process id or the
        creation time that bound the query.
        """
        if (
            process.mde_device_id is None
            or process.process_id is None
            or process.process_creation_date_time is None
            or not DEVICE_ID_PATTERN.match(process.mde_device_id)
        ):
            return None
        start = process.process_creation_date_time - DRILLDOWN_HALF_WINDOW
        end = process.process_creation_date_time + DRILLDOWN_HALF_WINDOW
        return (
            "DeviceProcessEvents"
            f" | where Timestamp between (datetime({start.isoformat()})"
            f" .. datetime({end.isoformat()}))"
            f' | where DeviceId == "{process.mde_device_id}"'
            f" and ProcessId == {int(process.process_id)}"
            " | project FileName, InitiatingProcessFileName,"
            " InitiatingProcessParentFileName"
            " | take 20"
        )

    def drill_down(self, alerts: list[Alert]) -> None:
        """Add to each alert with only child-tool evidence its ancestors' names.

        Runs /security/runHuntingQuery on DeviceProcessEvents for the root of
        each process chain of the alert, or, for an alert with device evidence
        only (custom detections, collectors#737), for the implant processes of
        its device in its activity window. Identical queries run once per fetch
        and count once against the lookup cap. A missing permission (HTTP 403) turns
        the drill-down off for this fetch and keeps today's matching; any other
        failure raises DrilldownError, so the batch is postponed and never
        scored "Not Detected" (collectors#723).
        """
        cache: dict[str, list[dict[str, Any]]] = {}
        for alert in alerts:
            if not self._drilldown_available:
                return
            if self.needs_blocked_drilldown(alert):
                # antivirus alerts whose Graph copy lost the block (collectors#754);
                # run independently of the ancestry drill-down below so an alert
                # whose evidence names a child tool still gets its block read
                query = self.build_blocked_hunting_query(alert)
                if query is not None:
                    blocked_rows = cache.get(query)
                    if blocked_rows is None:
                        if len(cache) >= MAX_DRILLDOWNS_PER_FETCH:
                            logger.info(
                                f"{LOG_PREFIX} Drill-down cap of "
                                f"{MAX_DRILLDOWNS_PER_FETCH} lookups reached for this fetch"
                            )
                            return
                        blocked_rows = self._run_hunting_query(query)
                        if blocked_rows is None:
                            return
                        cache[query] = blocked_rows
                    blocked: list[processEvidence | fileEvidence] = []
                    for row in blocked_rows:
                        file_name = row.get("FileName")
                        command_line = row.get("ProcessCommandLine")
                        if not (
                            (isinstance(file_name, str) and file_name)
                            or (isinstance(command_line, str) and command_line)
                        ):
                            continue
                        if (
                            str(row.get("EntityType", "")).lower() == "file"
                            and isinstance(file_name, str)
                            and file_name
                        ):
                            blocked.append(
                                fileEvidence(
                                    **{
                                        "@odata.type": (
                                            "#microsoft.graph.security.fileEvidence"
                                        ),
                                        "detectionStatus": "blocked",
                                        "fileDetails": {"fileName": file_name},
                                    }
                                )
                            )
                            continue
                        blocked.append(
                            processEvidence(
                                **{
                                    "@odata.type": (
                                        "#microsoft.graph.security.processEvidence"
                                    ),
                                    "detectionStatus": "blocked",
                                    **(
                                        {"processCommandLine": command_line}
                                        if isinstance(command_line, str)
                                        and command_line
                                        else {}
                                    ),
                                    **(
                                        {"imageFile": {"fileName": file_name}}
                                        if isinstance(file_name, str) and file_name
                                        else {}
                                    ),
                                }
                            )
                        )
                    if blocked:
                        alert.hunting_blocked_evidences = blocked
                        logger.info(
                            f"{LOG_PREFIX} Blocked drill-down on alert id={alert.id}: "
                            f"{len(blocked)} blocked evidence(s) read from hunting"
                        )
            if self.needs_drilldown(alert):
                queries = [
                    self.build_hunting_query(root) for root in alert.chain_roots()
                ]
                columns: tuple[str, ...] = (
                    "InitiatingProcessFileName",
                    "InitiatingProcessParentFileName",
                )
                implants_only = False
            elif self.needs_device_drilldown(alert):
                # custom-detection alerts: device evidence only (collectors#737)
                queries = [
                    self.build_device_hunting_query(alert, device_id)
                    for device_id in alert.device_ids()
                ]
                columns = (DEVICE_DRILLDOWN_COLUMN,)
                implants_only = True
            else:
                continue
            names: set[str] = set()
            for query in queries:
                if query is None:
                    continue
                rows = cache.get(query)
                if rows is None:
                    if len(cache) >= MAX_DRILLDOWNS_PER_FETCH:
                        logger.info(
                            f"{LOG_PREFIX} Drill-down cap of "
                            f"{MAX_DRILLDOWNS_PER_FETCH} lookups reached for this fetch"
                        )
                        return
                    rows = self._run_hunting_query(query)
                    if rows is None:
                        return
                    cache[query] = rows
                    if implants_only and len(rows) >= MAX_DEVICE_DRILLDOWN_ROWS:
                        logger.info(
                            f"{LOG_PREFIX} Device drill-down cap of "
                            f"{MAX_DEVICE_DRILLDOWN_ROWS} implant names reached on "
                            f"alert id={alert.id}: the least recently active "
                            "implants of the window are not read"
                        )
                for row in rows:
                    for column in columns:
                        value = row.get(column)
                        if not isinstance(value, str) or not value:
                            continue
                        if implants_only and IMPLANT_NAME_MARKER not in value.lower():
                            continue
                        names.add(value)
            if names:
                alert.drilldown_process_names = sorted(names)
                logger.info(
                    f"{LOG_PREFIX} Drill-down on alert id={alert.id}: "
                    f"ancestors {alert.drilldown_process_names}"
                )

    def _run_hunting_query(self, query: str) -> list[dict[str, Any]] | None:
        """Run one advanced hunting query; None when the permission is missing."""
        url = self._build_url("security/runHuntingQuery")
        token = self.auth_client.get_access_token()
        try:
            response = self.session.post(
                url,
                headers={"Authorization": f"Bearer {token}"},
                json={"Query": query},
            )
            if response.status_code == 401:
                token = self.auth_client.get_access_token()
                response = self.session.post(
                    url,
                    headers={"Authorization": f"Bearer {token}"},
                    json={"Query": query},
                )
            if response.status_code == 403:
                logger.warning(
                    f"{LOG_PREFIX} Drill-down skipped: the application lacks the "
                    "ThreatHunting.Read.All permission"
                )
                self._drilldown_available = False
                return None
            response.raise_for_status()
            data = response.json()
        except (RequestException, ValueError) as err:
            raise DrilldownError(f"Hunting drill-down failed: {err}") from err

        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list):
            raise DrilldownError("Hunting response 'results' must be a list")
        return [row for row in results if isinstance(row, dict)]
