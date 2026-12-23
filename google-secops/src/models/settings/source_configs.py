"""Google SecOps source configuration."""

from datetime import timedelta
from typing import Annotated

from pydantic import Field, HttpUrl, PlainSerializer, SecretStr

from src.models.settings import ConfigBaseSettings

HttpUrlToString = Annotated[HttpUrl, PlainSerializer(str, return_type=str)]


class _ConfigLoaderSource(ConfigBaseSettings):
    """Google SecOps settings: the instance to read, how to sign in, and the search budget."""

    project_id: str = Field(
        alias="GOOGLE_SECOPS_PROJECT_ID",
        description="Google Cloud project (number or id) that holds the Google SecOps instance.",
    )
    customer_id: str = Field(
        alias="GOOGLE_SECOPS_CUSTOMER_ID",
        description="Google SecOps instance id (customer id).",
    )
    region: str = Field(
        alias="GOOGLE_SECOPS_REGION",
        default="us",
        description="Google SecOps region of the instance, e.g. us, europe, asia-southeast1.",
    )
    service_account_key: SecretStr | None = Field(
        alias="GOOGLE_SECOPS_SERVICE_ACCOUNT_KEY",
        default=None,
        description="Service account key (JSON). Never logged. Leave empty to use impersonation.",
    )
    impersonate_service_account: str | None = Field(
        alias="GOOGLE_SECOPS_IMPERSONATE_SERVICE_ACCOUNT",
        default=None,
        description="Service account to impersonate with the ambient Google credentials, instead of a key.",
    )
    console_url: HttpUrlToString = Field(
        alias="GOOGLE_SECOPS_CONSOLE_URL",
        description="Base URL of the Google SecOps console, used for the links back to detections.",
    )
    time_window: timedelta = Field(
        alias="GOOGLE_SECOPS_TIME_WINDOW",
        default=timedelta(hours=1),
        description="Margin around an attack's start and end dates when matching on IP address or host (ISO 8601).",
    )
    detection_wait: timedelta = Field(
        alias="GOOGLE_SECOPS_DETECTION_WAIT",
        default=timedelta(hours=2),
        description="Wait after an attack before an expectation with no matching detection is marked Not Detected (ISO 8601).",
    )
    expectation_batch_size: int = Field(
        alias="GOOGLE_SECOPS_EXPECTATION_BATCH_SIZE",
        default=50,
        ge=1,
        description="Number of expectations searched together in one Google SecOps search.",
    )
    max_searches_per_cycle: int = Field(
        alias="GOOGLE_SECOPS_MAX_SEARCHES_PER_CYCLE",
        default=20,
        ge=1,
        description="Maximum number of Google SecOps searches in one collector cycle.",
    )
