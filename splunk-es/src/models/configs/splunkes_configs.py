"""Configuration for SplunkES integration."""

import logging
from datetime import timedelta
from typing import Optional
from urllib.parse import urlparse

from pydantic import (
    Field,
    SecretStr,
    ValidationError,
    ValidationInfo,
    ValidatorFunctionWrapHandler,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticUseDefault
from src.models.configs import ConfigBaseSettings

LOG_PREFIX = "[SplunkESConfig]"

MAX_LOGGING_INTERVAL = timedelta(hours=1)
MAX_LOGGING_TRACES = 1000


class _ConfigLoaderSplunkES(ConfigBaseSettings):
    """SplunkES API configuration settings.

    Contains connection details, timing parameters, and retry settings
    for SplunkES API integration.
    """

    model_config = {"frozen": False}

    base_url: str = Field(
        alias="SPLUNKES_BASE_URL",
        description="Base URL for the Splunk ES instance (e.g., https://splunk.company.com:8089).",
    )
    web_base_url: Optional[str] = Field(
        alias="SPLUNKES_WEB_BASE_URL",
        default=None,
        description="Splunk Web base URL used in the trace links (e.g. "
        "https://splunk.company.com or https://proxy.company.com/splunk). "
        "Leave empty to use SPLUNKES_BASE_URL with port 8089 replaced by 8000.",
    )
    token: Optional[SecretStr] = Field(
        alias="SPLUNKES_TOKEN",
        default=None,
        description="Splunk authentication token (preferred), sent as a Bearer "
        "token. When set, the username and password are ignored.",
    )
    username: Optional[str] = Field(
        alias="SPLUNKES_USERNAME",
        default=None,
        description="Username for Splunk ES basic authentication (used when no "
        "token is set).",
    )
    password: Optional[SecretStr] = Field(
        alias="SPLUNKES_PASSWORD",
        default=None,
        description="Password for Splunk ES basic authentication (used when no "
        "token is set).",
    )
    alerts_index: Optional[str] = Field(
        alias="SPLUNKES_ALERTS_INDEX",
        default="notable",
        description="Index to search for alerts (default: notable, the Splunk ES "
        "notable index).",
    )
    time_window: Optional[timedelta] = Field(
        alias="SPLUNKES_TIME_WINDOW",
        default=timedelta(hours=1),
        description="Time window for searches when no dates provided.",
    )
    max_retry: int = Field(
        alias="SPLUNKES_MAX_RETRY",
        default=5,
        description="Maximum number of retry attempts for API calls. Combined "
        "with offset, this defines how long the collector keeps looking for a "
        "notable after an inject (default 5 x 120s covers ~10 min of detection "
        "latency: SIEM ingestion + correlation-search schedule).",
    )
    offset: timedelta = Field(
        alias="SPLUNKES_OFFSET",
        default=timedelta(seconds=120),
        description="Time waited between retry attempts, also used to extend the "
        "search window forward on each retry.",
    )
    retry_window: timedelta = Field(
        alias="SPLUNKES_RETRY_WINDOW",
        default=timedelta(minutes=20),
        description="How long after the recorded end date an unmatched detection "
        "expectation is re-attempted on every collector cycle, before one final "
        "attempt emits the verdict (ISO 8601 format). If the end date is not "
        "available, the start date is used with a factor 1.5 on the retry window. "
        "Expectations with neither date are left to the platform.",
    )
    query_template: Optional[str] = Field(
        alias="SPLUNKES_QUERY_TEMPLATE",
        default=None,
        description="SPL query template with placeholders: {alerts_index}, {source_ips}, "
        "{target_ips}, {hostnames}, {start_date}, {end_date}. "
        "Must include '| table _time' for proper alert parsing. "
        "Leave empty to use the default query.",
    )
    logging_enabled: bool = Field(
        alias="SPLUNKES_LOGGING_ENABLED",
        default=True,
        description="Search raw-event indexes to answer LOGGING expectations. "
        "Requires SPLUNKES_LOGGING_INDEXES.",
    )
    logging_indexes: Optional[str] = Field(
        alias="SPLUNKES_LOGGING_INDEXES",
        default=None,
        description="Comma-separated raw-event indexes or patterns searched for "
        "LOGGING expectations (e.g. sysmon,wineventlog). No default: required "
        "when SPLUNKES_LOGGING_ENABLED is true.",
    )
    logging_query_template: Optional[str] = Field(
        alias="SPLUNKES_LOGGING_QUERY_TEMPLATE",
        default=None,
        description="SPL template of the Logging search, to adapt it to your "
        "data (sourcetypes, data models, field names). Placeholders: {indexes}, "
        "{earliest}, {latest}, {terms}, {source_ips}, {target_ips}. Must "
        "include '| table _time, index, _raw' (add _cd to link each trace to "
        "its event). Leave empty to use the built-in "
        "search.",
    )
    logging_max_interval: timedelta = Field(
        alias="SPLUNKES_LOGGING_MAX_INTERVAL",
        default=timedelta(minutes=15),
        description="Longest time between two Logging searches of the same "
        "expectation (ISO 8601, at most PT1H). Searches start every collector "
        "period and their interval doubles while nothing is found; a value "
        "below the collector period means the period.",
    )
    logging_max_traces: int = Field(
        alias="SPLUNKES_LOGGING_MAX_TRACES",
        default=50,
        gt=0,
        le=MAX_LOGGING_TRACES,
        description="Most traces sent for one LOGGING expectation (1 to "
        f"{MAX_LOGGING_TRACES}). Every matching event becomes a trace, the "
        "strongest first (marker, then source IP, then target IP); the "
        "events beyond this number are not sent.",
    )

    @field_validator(
        "web_base_url",
        "token",
        "username",
        "password",
        "alerts_index",
        "time_window",
        "retry_window",
        "query_template",
        "logging_enabled",
        "logging_indexes",
        "logging_query_template",
        mode="before",
    )
    @classmethod
    def _empty_str_to_default(cls, value: object) -> object:
        """Treat an explicitly empty/whitespace value as unset (field default).

        The platform passes an optional setting left blank in the catalog form as
        an empty env var, which ``str_min_length=1`` would reject, crash-looping
        the collector. Clearing the prefilled ``SPLUNKES_QUERY_TEMPLATE`` is the
        natural way back to the built-in query, so an empty value must mean
        "unset": ``SPLUNKES_QUERY_TEMPLATE=`` uses the built-in query,
        ``SPLUNKES_ALERTS_INDEX=`` the ``notable`` index and
        ``SPLUNKES_TIME_WINDOW=`` the one-hour window. The credentials of the
        unused authentication method are sent blank too: a blank token means
        username/password authentication, and vice versa.
        """
        if isinstance(value, str) and not value.strip():
            raise PydanticUseDefault()
        return value

    @field_validator("web_base_url")
    @classmethod
    def _check_web_base_url(cls, value: Optional[str]) -> Optional[str]:
        """Require a plain http(s) URL with a host, so the trace links open in a browser.

        Raises:
            ValueError: If the URL has no http(s) scheme or no host, carries
                credentials, or contains a query or fragment delimiter.

        """
        if value is None:
            return value
        url = value.strip()
        parsed = urlparse(url)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or "@" in parsed.netloc
            or "?" in url
            or "#" in url
        ):
            raise ValueError(
                "SPLUNKES_WEB_BASE_URL must be an http(s) URL with a host and "
                "without credentials, query or fragment, e.g. "
                "https://splunk.company.com"
            )
        return url

    @field_validator("logging_max_interval")
    @classmethod
    def _check_logging_max_interval(cls, value: timedelta) -> timedelta:
        """Keep the Logging search interval positive and at most one hour."""
        if not timedelta(0) < value <= MAX_LOGGING_INTERVAL:
            raise ValueError(
                "SPLUNKES_LOGGING_MAX_INTERVAL must be a positive duration of at "
                f"most PT1H, got {value}"
            )
        return value

    @model_validator(mode="after")
    def _require_credentials(self) -> "_ConfigLoaderSplunkES":
        """Require a token, or both a username and a password.

        Raises:
            ValueError: If neither credential is complete.

        """
        if not self.token and not (self.username and self.password):
            raise ValueError(
                "Splunk authentication requires either SPLUNKES_TOKEN (a Splunk "
                "authentication token, preferred) or both SPLUNKES_USERNAME and "
                "SPLUNKES_PASSWORD"
            )
        return self

    @model_validator(mode="before")
    @classmethod
    def _drop_blank_logging_flag(cls, data: object) -> object:
        """Remove a blank Logging flag, so it does not count as an opt-in.

        The platform sends a setting left blank in the catalog form as an empty
        value, and Logging is only required to be usable when explicitly set.
        """
        if not isinstance(data, dict):
            return data
        keys = ("logging_enabled", "SPLUNKES_LOGGING_ENABLED")
        return {
            key: value
            for key, value in data.items()
            if key not in keys or str(value or "").strip() or value is False
        }

    @model_validator(mode="after")
    def _require_logging_indexes(self) -> "_ConfigLoaderSplunkES":
        """Require at least one index when Logging is enabled.

        Logging is on by default: without any index and with the Logging flag
        not set, Logging is turned off so that Detection keeps running.

        There is no default index on purpose: searching the wrong one would
        turn every LOGGING expectation into "Not Logged".

        Raises:
            ValueError: If Logging is explicitly enabled without any index.

        """
        if self.logging_enabled and not (self.logging_indexes or "").strip(", "):
            if "logging_enabled" not in self.model_fields_set:
                logging.getLogger(__name__).info(
                    f"{LOG_PREFIX} Logging is off: set SPLUNKES_LOGGING_INDEXES "
                    "to the raw-event indexes to search"
                )
                self.logging_enabled = False
                return self
            raise ValueError(
                "SPLUNKES_LOGGING_ENABLED is true but SPLUNKES_LOGGING_INDEXES "
                "is empty: set the raw-event indexes to search, e.g. "
                "SPLUNKES_LOGGING_INDEXES=sysmon,wineventlog"
            )
        return self

    # Defined last on purpose: it wraps the other validators of these fields.
    @field_validator("logging_max_interval", "logging_max_traces", mode="wrap")
    @classmethod
    def _ignore_invalid_logging_setting_when_disabled(
        cls, value: object, handler: ValidatorFunctionWrapHandler, info: ValidationInfo
    ) -> object:
        """Fail on an invalid Logging setting only when Logging is enabled.

        Enabled, an invalid setting stops the collector at startup, like an
        invalid Detection setting: the mistake is seen at once. Disabled, it
        must not stop Detection: it is ignored with a warning and its default
        is used. A blank value or a YAML key without a value means unset.

        Raises:
            ValidationError: If the setting is invalid and Logging is enabled,
                or the Logging flag itself is invalid.

        """
        field = cls.model_fields[info.field_name]  # type: ignore[index]
        # Blank, or a YAML key without a value: unset. Handled here, since
        # pydantic does not apply PydanticUseDefault through a wrap validator.
        if value is None or (isinstance(value, str) and not value.strip()):
            return field.get_default(call_default_factory=True)
        try:
            return handler(value)
        except ValidationError as e:
            # Missing: the flag itself is invalid and already fails the config.
            if info.data.get("logging_enabled", True) is not False:
                raise
            logging.getLogger(__name__).warning(
                f"{LOG_PREFIX} {field.alias} is invalid but SPLUNKES_LOGGING_ENABLED "
                f"is not true: it is ignored ({e.errors()[0]['msg']})"
            )
            return field.get_default(call_default_factory=True)
