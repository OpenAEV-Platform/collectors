"""A Google SecOps detection search, run to the end.

The v1 search is asynchronous: ``POST {instance}:search`` starts an operation, ``GET {operation}`` is polled
until it is done, then ``GET {instance}/{session}/searchedResults`` is read page by page. A search returns
every detection or raises: a failed or timed-out operation, a page that fails, or fewer rows than Google
SecOps announced never yield a partial list, so an empty list always means a complete search found nothing.
"""

import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from src.source.secops_client import SecOpsClient, SecOpsError

LOGGER = logging.getLogger(__name__)


class SecOpsSearchFailed(SecOpsError):
    """The search operation ended with an error."""


class SecOpsSearchTimeout(SecOpsError):
    """The search operation was still running when the collector stopped waiting."""


class SecOpsIncompleteResult(SecOpsError):
    """The pages held fewer detections than the search announced."""


def _utc(moment: datetime) -> str:
    """RFC 3339 in UTC, as the search's time range takes it."""
    if moment.tzinfo is None:
        raise ValueError("Search dates need a time zone")
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class SecOpsSearch:
    """Runs detection searches on one Google SecOps instance."""

    def __init__(
        self,
        client: SecOpsClient,
        *,
        poll_interval: float = 2.0,
        poll_timeout: float = 300.0,
        page_size: int = 1000,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.client = client
        self.poll_interval = poll_interval
        self.poll_timeout = poll_timeout
        self.page_size = page_size
        self.clock = clock
        self.sleep = sleep

    def run(self, query: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        """Every detection the query finds between ``start`` and ``end``, as their ``collection`` objects."""
        body = {
            "query": query,
            "timeRange": {"startTime": _utc(start), "endTime": _utc(end)},
        }
        operation = self.client.post(f"{self.client.instance}:search", body)
        session = self._wait(operation)
        detections = self._read(session)
        LOGGER.info(
            "Google SecOps search done: %d detection(s) from %s to %s",
            len(detections),
            body["timeRange"]["startTime"],
            body["timeRange"]["endTime"],
        )
        return detections

    def _wait(self, operation: dict[str, Any]) -> str:
        """Poll the operation until it is done; the name of its search session."""
        name = operation["name"]
        deadline = self.clock() + self.poll_timeout
        while not operation.get("done"):
            if self.clock() + self.poll_interval > deadline:
                raise SecOpsSearchTimeout(
                    f"Google SecOps search {name.rsplit('/', 1)[-1]} still running after {self.poll_timeout:.0f}s"
                )
            self.sleep(self.poll_interval)
            operation = self.client.get(name)
        if "error" in operation:
            error = operation["error"]
            raise SecOpsSearchFailed(
                f"Google SecOps search failed (code {error.get('code')}): {error.get('message', '')}"
            )
        return str(operation["response"]["name"])

    def _read(self, session: str) -> list[dict[str, Any]]:
        """Every row of the session, page by page, checked against the announced total."""
        # Google SecOps names the session in full (projects/.../searchSessions/...); accept a short name too
        if not session.startswith("projects/"):
            session = f"{self.client.instance}/{session}"
        resource = f"{session}/searchedResults"
        detections: list[dict[str, Any]] = []
        total = 0
        token: str | None = None
        while True:
            params: dict[str, Any] = {"pageSize": self.page_size}
            if token:
                params["pageToken"] = token
            page = self.client.get(resource, params)
            total = int(page.get("totalSize", 0))
            detections.extend(
                row["resultRow"]["detectionRecord"]["collection"]
                for row in page.get("searchedResults", [])
            )
            token = page.get("nextPageToken")
            if not token:
                break
        if len(detections) != total:
            raise SecOpsIncompleteResult(
                f"Google SecOps search returned {len(detections)} of {total} detection(s)"
            )
        return detections
