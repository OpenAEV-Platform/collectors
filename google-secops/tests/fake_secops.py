"""A fake Google SecOps served at the HTTP transport layer.

Mounted on a ``requests.Session``, it answers the three calls of a detection search - submit
(``POST v1/{instance}:search``), poll (``GET v1/{operation}``) and page
(``GET v1/{instance}/{session}/searchedResults``) - from the fixtures, so a full cycle runs with no network.
Each call is recorded, and any step can be made to fail with an error fixture or a refused connection.
"""

import json
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

import requests
from requests.adapters import BaseAdapter
from requests.structures import CaseInsensitiveDict

from tests.factories import INSTANCE, load

BASE_URL = "https://us-chronicle.googleapis.com"


@dataclass
class Call:
    """One request the fake answered."""

    method: str
    path: str
    query: dict[str, list[str]]
    body: Any


@dataclass
class Failure:
    """Make one step fail: with an HTTP status and its error fixture, or with a refused connection."""

    status: int | None = None
    fixture: str | None = None
    refuse: bool = False
    times: int | None = None
    """How many calls fail before the step answers again; ``None`` fails every call."""

    def strikes(self) -> bool:
        """Whether this call fails, counting it down when the failure is transient."""
        if self.times is None:
            return True
        if self.times == 0:
            return False
        self.times -= 1
        return True


@dataclass
class FakeSecOps(BaseAdapter):
    """Serves submit, poll and page from fixtures; records every call."""

    polls: deque[dict[str, Any]] = field(default_factory=deque)
    pages: dict[str | None, dict[str, Any]] = field(default_factory=dict)
    failures: dict[str, Failure] = field(default_factory=dict)
    calls: list[Call] = field(default_factory=list)
    max_query_length: int | None = None
    """Refuse longer queries with 400 ``INVALID_ARGUMENT``, as Google refuses a query too long."""

    def __post_init__(self) -> None:
        super().__init__()
        if not self.polls:
            self.polls.extend(
                [load("operation_running.json"), load("operation_done.json")]
            )
        if not self.pages:
            self.pages = {None: load("searched_results_one.json")}

    # ---- scripting ---------------------------------------------------------------------------------------

    def serve_pages(self, *pages: dict[str, Any]) -> "FakeSecOps":
        """Serve these pages in order: the first without a token, the next ones by their ``nextPageToken``."""
        self.pages = {None: pages[0]}
        for previous, page in zip(pages, pages[1:]):
            self.pages[previous["nextPageToken"]] = page
        return self

    def fail(self, step: str, failure: Failure) -> "FakeSecOps":
        """Fail a step: ``submit``, ``poll`` or ``page``."""
        self.failures[step] = failure
        return self

    def queries(self) -> list[str]:
        """The queries submitted, in order."""
        return [c.body["query"] for c in self.calls if c.path.endswith(":search")]

    # ---- transport ---------------------------------------------------------------------------------------

    def send(
        self, request: requests.PreparedRequest, **kwargs: Any
    ) -> requests.Response:  # noqa: D102
        url = urlparse(request.url or "")
        body = json.loads(request.body) if request.body else None
        self.calls.append(
            Call(request.method or "", url.path, parse_qs(url.query), body)
        )
        step = self._step(request.method or "", url.path)
        failure = self.failures.get(step)
        if failure and not failure.strikes():
            failure = None
        if failure and failure.refuse:
            raise requests.ConnectionError(f"Connection refused: {url.netloc}")
        if failure and failure.status:
            return self._response(request, failure.status, load(failure.fixture or ""))
        if step == "submit":
            if self.max_query_length and len(body["query"]) > self.max_query_length:
                return self._response(
                    request, 400, load("errors/400_invalid_argument.json")
                )
            return self._response(request, 200, load("search_submit.json"))
        if step == "poll":
            operation = self.polls.popleft() if len(self.polls) > 1 else self.polls[0]
            return self._response(request, 200, operation)
        if step == "page":
            token = parse_qs(url.query).get("pageToken", [None])[0]
            if token not in self.pages:
                return self._response(
                    request, 404, load("errors/404_session_expired.json")
                )
            return self._response(request, 200, self.pages[token])
        return self._response(request, 404, load("errors/404_session_expired.json"))

    def close(self) -> None:  # noqa: D102
        pass

    @staticmethod
    def _step(method: str, path: str) -> str:
        if method == "POST" and path == f"/v1/{INSTANCE}:search":
            return "submit"
        if method == "GET" and re.fullmatch(
            rf"/v1/{re.escape(INSTANCE)}/operations/[^/]+", path
        ):
            return "poll"
        if method == "GET" and path.endswith("/searchedResults"):
            return "page"
        return "unknown"

    @staticmethod
    def _response(
        request: requests.PreparedRequest, status: int, payload: Any
    ) -> requests.Response:
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(payload).encode()
        response.headers = CaseInsensitiveDict({"Content-Type": "application/json"})
        response.url = request.url or ""
        response.request = request
        return response


def session_with(fake: FakeSecOps) -> requests.Session:
    """A session whose calls to Google SecOps go to the fake."""
    session = requests.Session()
    session.mount(BASE_URL, fake)
    return session
