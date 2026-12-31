"""Advanced hunting client: one budget per fetch, throttling, results kept.

Microsoft Graph limits advanced hunting per tenant. The client groups many
targets in one query, stops asking for the rest of the fetch when Graph refuses,
and never raises: a target without an answer stays unanswered, so the alerts
already fetched are scored and only the ones that needed it wait
(collectors#757).
"""

import logging
import time
from collections import Counter
from collections.abc import Callable, Hashable, Iterator
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from requests import RequestException, Response, Session
from src.auth.ms_graph_auth_client import MSGraphAuthClient

LOG_PREFIX = "[DefenderHunting]"
logger = logging.getLogger(__name__)

Row = dict[str, Any]

# Hunting queries run in one fetch, and targets grouped in one query.
MAX_QUERIES_PER_FETCH = 20
MAX_TARGETS_PER_QUERY = 50
# An answer about past activity does not change; a missing one can be ingestion
# delay, so it is asked again soon.
ANSWER_TTL_SECONDS = 30 * 60
NO_ANSWER_TTL_SECONDS = 4 * 60
# Longest Retry-After waited for inside a fetch. A longer one is respected by
# the next cycles, which send no hunting query until it is over.
MAX_RETRY_AFTER_WAIT_SECONDS = 30
DEFAULT_RETRY_AFTER_SECONDS = 60
# Graph stops a hunting query after three minutes.
REQUEST_TIMEOUT_SECONDS = (10, 200)

MISSING = object()


class HuntingMemory:
    """Hunting answers and throttling state kept from one cycle to the next.

    The data fetcher is rebuilt on every cycle: the source handler owns this.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._entries: dict[Hashable, tuple[float, Any]] = {}
        self._throttled_until: float | None = None

    def get(self, key: Hashable) -> Any:
        """The answer stored under the key, or MISSING."""
        expires_at, value = self._entries.get(key, (None, MISSING))
        if expires_at is None or expires_at <= self._clock():
            return MISSING
        return value

    def put(self, key: Hashable, value: Any, answered: bool = True) -> None:
        """Store an answer; one that can still change is kept for less time."""
        ttl = ANSWER_TTL_SECONDS if answered else NO_ANSWER_TTL_SECONDS
        self._entries[key] = (self._clock() + ttl, value)

    def purge(self) -> None:
        """Drop the expired answers."""
        now = self._clock()
        self._entries = {
            key: entry for key, entry in self._entries.items() if entry[0] > now
        }

    def throttle(self, seconds: float) -> None:
        """Remember that Graph asked to wait."""
        self._throttled_until = self._clock() + seconds

    def throttled_for(self) -> float:
        """Seconds left before hunting may be asked again."""
        if self._throttled_until is None:
            return 0
        return max(0, self._throttled_until - self._clock())


def retry_after_seconds(response: Response) -> float:
    """The wait Graph asks for, as a number of seconds or an HTTP date."""
    value = response.headers.get("Retry-After")
    if not isinstance(value, str) or not value.strip():
        return DEFAULT_RETRY_AFTER_SECONDS
    try:
        return max(0, float(value))
    except ValueError:
        pass
    try:
        date = parsedate_to_datetime(value)
    except ValueError:
        return DEFAULT_RETRY_AFTER_SECONDS
    if date.tzinfo is None:
        date = date.replace(tzinfo=UTC)
    return max(0, (date - datetime.now(UTC)).total_seconds())


class HuntingClient:
    """Runs the hunting queries of one fetch."""

    def __init__(
        self,
        url: str,
        session: Session,
        auth_client: MSGraphAuthClient,
        memory: HuntingMemory,
    ) -> None:
        self._url = url
        self._session = session
        self._auth_client = auth_client
        self.memory = memory
        self.stopped: str | None = None
        self._waited = False
        self.counts: Counter[str] = Counter()
        memory.purge()
        remaining = memory.throttled_for()
        if remaining:
            self._stop(f"throttled by Microsoft Graph for {remaining:.0f} more seconds")

    def _stop(self, reason: str) -> None:
        self.stopped = reason
        logger.warning(f"{LOG_PREFIX} No more hunting query in this fetch: {reason}")

    def _post(self, query: str) -> Response:
        token = self._auth_client.get_access_token()
        return self._session.post(
            self._url,
            headers={"Authorization": f"Bearer {token}"},
            json={"Query": query},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )

    def _send(self, query: str) -> Response:
        response = self._post(query)
        if response.status_code == 401:
            response = self._post(query)
        if response.status_code == 429:
            self.counts["throttled"] += 1
            delay = retry_after_seconds(response)
            if not self._waited and delay <= MAX_RETRY_AFTER_WAIT_SECONDS:
                self._waited = True
                logger.info(f"{LOG_PREFIX} Throttled, waiting {delay:.0f} seconds once")
                time.sleep(delay)
                response = self._post(query)
                if response.status_code == 429:
                    self.counts["throttled"] += 1
        return response

    def _run(self, query: str) -> list[Row] | None:
        """The rows of one query, or None when it has no answer.

        Sets `stopped` when no other query can succeed in this fetch. A query
        Graph rejects (HTTP 400) leaves it unset: the caller can ask for less.
        """
        if self.stopped:
            return None
        if self.counts["queries"] >= MAX_QUERIES_PER_FETCH:
            self._stop(f"cap of {MAX_QUERIES_PER_FETCH} queries reached")
            return None
        self.counts["queries"] += 1
        try:
            response = self._send(query)
            if response.status_code == 400:
                logger.warning(f"{LOG_PREFIX} Query rejected: {response.text}")
                return None
            if response.status_code == 403:
                self._stop(
                    "the application lacks the ThreatHunting.Read.All permission"
                )
                return None
            if response.status_code == 429:
                delay = retry_after_seconds(response)
                self.memory.throttle(delay)
                self._stop(f"throttled by Microsoft Graph for {delay:.0f} seconds")
                return None
            response.raise_for_status()
            data = response.json()
        except (RequestException, ValueError) as err:
            self._stop(f"query failed: {err}")
            return None

        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list):
            self._stop("the response holds no list of results")
            return None
        return [row for row in results if isinstance(row, dict)]

    def run_batches[T](
        self, targets: list[T], build_query: Callable[[list[T]], str]
    ) -> Iterator[tuple[list[T], list[Row]]]:
        """Run one query per group of targets and yield each answered group.

        A group Graph rejects is split in two, so one costly target never costs
        the others their answer. Groups without an answer are not yielded.
        """
        pending = [
            targets[start : start + MAX_TARGETS_PER_QUERY]
            for start in range(0, len(targets), MAX_TARGETS_PER_QUERY)
        ]
        while pending and not self.stopped:
            group = pending.pop(0)
            rows = self._run(build_query(group))
            if rows is not None:
                yield group, rows
            elif not self.stopped and len(group) > 1:
                middle = len(group) // 2
                pending += [group[:middle], group[middle:]]

    def lookup[T: Hashable](
        self,
        kind: str,
        targets: list[T],
        build_query: Callable[[list[T]], str],
        read_answer: Callable[[T, list[Row]], tuple[Any, bool]],
    ) -> dict[T, Any]:
        """The answer of each target, from the memory or from a grouped query.

        `read_answer` returns the answer of one target among the rows of its
        group, and whether that answer is final. A target missing from the
        result has no answer in this fetch.
        """
        answers: dict[T, Any] = {}
        to_ask: list[T] = []
        for target in dict.fromkeys(targets):
            known = self.memory.get((kind, target))
            if known is MISSING:
                to_ask.append(target)
            else:
                self.counts["from memory"] += 1
                answers[target] = known
        for group, rows in self.run_batches(to_ask, build_query):
            for target in group:
                answer, final = read_answer(target, rows)
                self.memory.put((kind, target), answer, answered=final)
                answers[target] = answer
        return answers
