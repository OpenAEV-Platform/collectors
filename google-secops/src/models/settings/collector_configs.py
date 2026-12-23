"""Base class for global config models."""

from datetime import timedelta
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, HttpUrl, PlainSerializer, field_validator

from src.models.settings import ConfigBaseSettings

LogLevel = Literal["debug", "info", "warning", "error", "critical"]

HttpUrlToString = Annotated[HttpUrl, PlainSerializer(str, return_type=str)]
TimedeltaInSeconds = Annotated[
    timedelta, PlainSerializer(lambda v: int(v.total_seconds()), return_type=int)
]


class _ConfigLoaderOAEV(ConfigBaseSettings):
    """OpenAEV/OpenAEV platform configuration settings.

    Contains URL and authentication token for connecting to the OpenAEV platform.
    """

    url: HttpUrlToString = Field(
        alias="OPENAEV_URL",
        description="The OpenAEV platform URL.",
    )
    token: str = Field(
        alias="OPENAEV_TOKEN",
        description="The token for the OpenAEV platform.",
    )
    tenant_id: UUID | None = Field(
        default=None,
        alias="OPENAEV_TENANT_ID",
        description="Identifier of the tenant within the OpenAEV platform. Used in multi-tenant environments to scope "
        "API requests and ensure data isolation between different tenants.",
    )


class _ConfigLoaderCollector(ConfigBaseSettings):
    """Base collector configuration settings.

    Contains common collector settings including identification, logging,
    scheduling, and platform information.
    """

    id: str
    name: str

    platform: str | None = Field(
        alias="COLLECTOR_PLATFORM",
        default="SIEM",
        description="Platform type for the collector (e.g., EDR, SIEM, etc.).",
    )
    platform_description: str | None = Field(
        alias="COLLECTOR_PLATFORM_DESCRIPTION",
        default=None,
        description="Description applied to the security platform auto-created by the "
        "collector, so its read-only card is not empty in the platform UI. Set it to a "
        "short description of the security product this collector integrates with.",
    )
    platform_tags: list[str] | None = Field(
        alias="COLLECTOR_PLATFORM_TAGS",
        default=None,
        description="Tag names applied to the security platform auto-created by the "
        "collector (e.g. ['edr', 'vendor-name']).",
    )
    log_level: LogLevel | None = Field(
        alias="COLLECTOR_LOG_LEVEL",
        default="error",
        description="Determines the verbosity of the logs.",
    )
    period: timedelta | None = Field(
        alias="COLLECTOR_PERIOD",
        default=timedelta(minutes=2),
        description="Duration between two scheduled runs of the collector (ISO 8601 format).",
    )
    icon_filepath: str | None = Field(
        alias="COLLECTOR_ICON_FILEPATH",
        default="src/img/google-secops-logo.png",
        description="Path to the icon file of the collector.",
    )

    @field_validator("log_level", mode="before")
    @classmethod
    def to_lower(cls, value: str) -> str:
        try:
            return value.lower()
        except AttributeError:
            return value
