"""HTTP client for the Google SecOps (Chronicle) API v1.

It signs in with a service account key or by impersonating a service account, reaches the instance at its
regional endpoint, retries the transient failures (429, 5xx, no connection) with exponential backoff, and
turns every other failure into a typed error that says what went wrong without the credentials.
"""

import json
import logging
import time
from collections.abc import Callable
from typing import Any

import google.auth
import google.auth.credentials
import requests
from google.auth import impersonated_credentials
from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import AuthorizedSession
from google.oauth2 import service_account
from pydantic import SecretStr

from src.models.settings.source_configs import _ConfigLoaderSource

LOGGER = logging.getLogger(__name__)

SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]
API_VERSION = "v1"


class SecOpsError(Exception):
    """A call to Google SecOps that failed.

    ``status`` is the HTTP status, ``None`` without an answer; ``code`` is Google's status, such as
    ``INVALID_ARGUMENT``, when the answer gives one.
    """

    def __init__(
        self, message: str, status: int | None = None, code: str | None = None
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class SecOpsUnreachable(SecOpsError):
    """No answer: the connection failed or timed out."""


class SecOpsBadRequest(SecOpsError):
    """The request was refused as invalid (400, or another 4xx with no type of its own)."""


class SecOpsUnauthenticated(SecOpsError):
    """The credentials were refused (401), or no token could be obtained."""


class SecOpsPermissionDenied(SecOpsError):
    """The service account lacks a permission (403); ``permission`` names it when Google SecOps does."""

    def __init__(
        self,
        message: str,
        status: int | None = 403,
        permission: str | None = None,
        code: str | None = None,
    ) -> None:
        super().__init__(message, status, code)
        self.permission = permission


class SecOpsNotFound(SecOpsError):
    """The resource does not exist (404), such as an expired search session."""


class SecOpsRateLimited(SecOpsError):
    """The quota is used up (429)."""


class SecOpsServerError(SecOpsError):
    """Google SecOps failed (5xx)."""


def build_credentials(
    config: _ConfigLoaderSource,
) -> google.auth.credentials.Credentials:
    """Credentials from the service account key, else by impersonating the configured service account."""
    key = config.service_account_key
    if isinstance(key, SecretStr):
        key = key.get_secret_value()
    if key:
        try:
            info = json.loads(key)
            return service_account.Credentials.from_service_account_info(
                info, scopes=SCOPES
            )
        except (ValueError, KeyError, TypeError) as error:
            raise ValueError(
                "GOOGLE_SECOPS_SERVICE_ACCOUNT_KEY is not a valid service account key (JSON): "
                f"{type(error).__name__}"
            ) from None
    if config.impersonate_service_account:
        source, _ = google.auth.default(scopes=SCOPES)
        return impersonated_credentials.Credentials(
            source_credentials=source,
            target_principal=config.impersonate_service_account,
            target_scopes=SCOPES,
        )
    raise ValueError(
        "Set GOOGLE_SECOPS_SERVICE_ACCOUNT_KEY or GOOGLE_SECOPS_IMPERSONATE_SERVICE_ACCOUNT"
    )


class SecOpsClient:
    """Calls the v1 API of one Google SecOps instance."""

    RETRIED = (429, 500, 502, 503, 504)

    def __init__(
        self,
        session: requests.Session,
        *,
        project_id: str,
        region: str,
        customer_id: str,
        timeout: float = 60.0,
        retries: int = 3,
        backoff: float = 1.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.session = session
        self.base_url = f"https://{region}-chronicle.googleapis.com"
        self.instance = (
            f"projects/{project_id}/locations/{region}/instances/{customer_id}"
        )
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.sleep = sleep

    @classmethod
    def from_config(cls, config: _ConfigLoaderSource) -> "SecOpsClient":
        """A client for the configured instance, signed in as the configured service account."""
        return cls(
            AuthorizedSession(build_credentials(config)),
            project_id=config.project_id,
            region=config.region,
            customer_id=config.customer_id,
        )

    def get(self, resource: str, params: dict[str, Any] | None = None) -> Any:
        """GET a v1 resource, such as an operation or a page of results."""
        return self._request("GET", resource, params=params)

    def post(self, resource: str, body: dict[str, Any]) -> Any:
        """POST to a v1 resource or method, such as ``{instance}:search``."""
        return self._request("POST", resource, json=body)

    def _request(self, method: str, resource: str, **kwargs: Any) -> Any:
        url = f"{self.base_url}/{API_VERSION}/{resource}"
        for attempt in range(self.retries + 1):
            try:
                response = self.session.request(
                    method, url, timeout=self.timeout, **kwargs
                )
            except GoogleAuthError as error:
                raise SecOpsUnauthenticated(
                    f"No Google token: {type(error).__name__}"
                ) from None
            except (requests.ConnectionError, requests.Timeout) as error:
                failure: SecOpsError = SecOpsUnreachable(
                    f"Google SecOps unreachable at {self.base_url}: {type(error).__name__}"
                )
            else:
                if response.ok:
                    return response.json()
                failure = _error(response)
                if response.status_code not in self.RETRIED:
                    raise failure
            if attempt == self.retries:
                raise failure
            wait = self.backoff * 2**attempt
            LOGGER.warning(
                "Google SecOps %s %s failed (%s), retry in %.0fs",
                method,
                resource,
                failure,
                wait,
            )
            self.sleep(wait)
        raise AssertionError("unreachable")  # pragma: no cover


def _error(response: requests.Response) -> SecOpsError:
    """The typed error of a refused call, with Google's message and, for a 403, the missing permission."""
    status = response.status_code
    try:
        error = response.json().get("error", {})
    except ValueError:
        error = {}
    message = f"HTTP {status} {error.get('status', response.reason or '')}: {error.get('message', '')}".strip()
    if status == 403:
        permission = next(
            (
                detail.get("metadata", {}).get("permission")
                for detail in error.get("details", [])
                if detail.get("metadata", {}).get("permission")
            ),
            None,
        )
        if permission:
            message = f"{message} (missing permission: {permission})"
        return SecOpsPermissionDenied(message, status, permission, error.get("status"))
    kind: type[SecOpsError] = {
        401: SecOpsUnauthenticated,
        404: SecOpsNotFound,
        429: SecOpsRateLimited,
    }.get(status, SecOpsServerError if status >= 500 else SecOpsBadRequest)
    return kind(message, status, error.get("status"))
