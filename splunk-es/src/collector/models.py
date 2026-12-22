"""Pydantic models for collector data structures."""

from typing import Any

from pydantic import BaseModel, Field, field_validator
from pyoaev.apis.inject_expectation_trace import (  # type: ignore[import-untyped]
    TraceMatchType,
)


class ExpectationTrace(BaseModel):
    """Pydantic model for expectation trace data.

    This model represents the structure of trace data that gets sent to the
    OpenAEV API for expectation tracking and validation.
    """

    inject_expectation_trace_expectation: str = Field(
        description="The expectation ID this trace is associated with"
    )
    inject_expectation_trace_source_id: str = Field(
        description="The collector/source ID that generated this trace"
    )
    inject_expectation_trace_alert_name: str = Field(
        description="Name of the alert that was matched"
    )
    inject_expectation_trace_alert_link: str = Field(
        description="Link to the alert in the source system"
    )
    inject_expectation_trace_date: str = Field(
        description="Date when the trace was created (ISO format string)"
    )
    inject_expectation_trace_match_type: TraceMatchType | None = Field(
        default=None,
        description=(
            "Signal that matched a LOGGING expectation (marker, source_ip or "
            "target_ip); unset for the other expectation types"
        ),
    )
    inject_expectation_trace_metadata: dict[str, str] | None = Field(
        default=None,
        description=(
            "Details about the event behind the trace, such as its event_id, "
            "so the platform does not read them from the link"
        ),
    )

    @field_validator("inject_expectation_trace_expectation")
    @classmethod
    def expectation_must_not_be_empty(cls, v: str) -> str:
        """Validate that expectation ID is not empty.

        Args:
            v: The expectation ID value to validate.

        Returns:
            The trimmed expectation ID.

        Raises:
            ValueError: If the expectation ID is empty or whitespace only.

        """
        if not v or not v.strip():
            raise ValueError("Expectation ID cannot be empty")
        return v.strip()

    @field_validator("inject_expectation_trace_source_id")
    @classmethod
    def source_id_must_not_be_empty(cls, v: str) -> str:
        """Validate that source ID is not empty.

        Args:
            v: The source ID value to validate.

        Returns:
            The trimmed source ID.

        Raises:
            ValueError: If the source ID is empty or whitespace only.

        """
        if not v or not v.strip():
            raise ValueError("Source ID cannot be empty")
        return v.strip()

    @field_validator("inject_expectation_trace_alert_name")
    @classmethod
    def alert_name_must_not_be_empty(cls, v: str) -> str:
        """Validate that alert name is not empty.

        Args:
            v: The alert name value to validate.

        Returns:
            The trimmed alert name.

        Raises:
            ValueError: If the alert name is empty or whitespace only.

        """
        if not v or not v.strip():
            raise ValueError("Alert name cannot be empty")
        return v.strip()

    @field_validator("inject_expectation_trace_alert_link")
    @classmethod
    def alert_link_must_not_be_empty(cls, v: str) -> str:
        """Validate that alert link is not empty.

        Args:
            v: The alert link value to validate.

        Returns:
            The trimmed alert link.

        Raises:
            ValueError: If the alert link is empty or whitespace only.

        """
        if not v or not v.strip():
            raise ValueError("Alert link cannot be empty")
        return v.strip()

    @field_validator("inject_expectation_trace_date")
    @classmethod
    def date_must_not_be_empty(cls, v: str) -> str:
        """Validate that date is not empty.

        Args:
            v: The date value to validate.

        Returns:
            The trimmed date string.

        Raises:
            ValueError: If the date is empty or whitespace only.

        """
        if not v or not v.strip():
            raise ValueError("Trace date cannot be empty")
        return v.strip()

    def to_api_dict(self) -> dict[str, str | dict[str, str]]:
        """Convert the model to a dictionary suitable for API submission.

        This method ensures all values are strings as expected by the API,
        replacing the manual sanitization logic in the expectation manager.

        Returns:
            Dict with all values converted to strings, except the metadata,
            which stays a dict. The match type and the metadata are only
            included when set, so traces of the other expectation types keep
            their payload.

        """
        # JSON mode sends the match type as its value ("marker"), not as the
        # enum's str() ("TraceMatchType.MARKER").
        data = self.model_dump(mode="json")
        if data["inject_expectation_trace_match_type"] is None:
            del data["inject_expectation_trace_match_type"]
        metadata = data.pop("inject_expectation_trace_metadata")
        api_dict: dict[str, str | dict[str, str]] = {
            key: str(value) if value is not None else "" for key, value in data.items()
        }
        if metadata:
            api_dict["inject_expectation_trace_metadata"] = metadata
        return api_dict


class ExpectationResult(BaseModel):
    """Model for expectation processing results."""

    expectation_id: str = Field(..., description="ID of the processed expectation")
    is_valid: bool = Field(..., description="Whether the expectation was validated")
    expectation: Any | None = Field(None, description="The original expectation object")
    matched_alerts: list[dict[str, Any]] | None = Field(
        None, description="List of alerts that matched this expectation"
    )
    matched_alert_row: dict[str, Any] | None = Field(
        None,
        description="Splunk search result row of the alert that matched, used to "
        "name the trace after its rule and to link to it",
    )
    error_message: str | None = Field(
        None, description="Error message if processing failed"
    )
    processing_time: float | None = Field(
        None, description="Time taken to process this expectation in seconds"
    )


class ProcessingSummary(BaseModel):
    """Model for expectation processing summary."""

    processed: int = Field(..., description="Total number of expectations processed")
    valid: int = Field(..., description="Number of valid expectations")
    invalid: int = Field(..., description="Number of invalid expectations")
    skipped: int = Field(..., description="Number of skipped expectations")
    total_processing_time: float | None = Field(
        None, description="Total processing time in seconds"
    )
