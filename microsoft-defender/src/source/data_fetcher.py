"""DefenderDataFetcher: fetches alerts from Microsoft Graph Security API v2.

Implements DataFetcherProtocol with pagination, rate limiting, auth recovery,
and structured logging. Uses requests.Session with urllib3.Retry for
transient error handling.
"""

import logging
from urllib.parse import urljoin, urlsplit

from pydantic import HttpUrl, ValidationError
from requests import Session
from requests.adapters import HTTPAdapter
from src.auth.ms_graph_auth_client import MSGraphAuthClient
from src.collector.protocols.data_fetcher import FetchParamsHook
from src.collector.types.collector import SourceConfig
from src.source.attribution import AlertAttributor
from src.source.hunting import HuntingClient, HuntingMemory
from src.source.source_data import Alert
from urllib3.util import Retry

LOG_PREFIX = "[DefenderDataFetcher]"
logger = logging.getLogger(__name__)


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
        # replaced by the source handler, whose memory outlives this fetcher
        self.hunting_memory = HuntingMemory()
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

    def drill_down(self, alerts: list[Alert]) -> None:
        """Tie the alerts to the implants behind them through advanced hunting.

        A lookup without an answer (permission, throttling, failure, cap) never
        discards the alerts already fetched: the ones it was for keep what their
        own evidences say, and their expectations stay pending (collectors#757).
        """
        client = HuntingClient(
            self._build_url("security/runHuntingQuery"),
            self.session,
            self.auth_client,
            self.hunting_memory,
        )
        AlertAttributor(client).attribute(alerts)
