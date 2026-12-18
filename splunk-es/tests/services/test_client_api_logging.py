"""Tests for the Splunk ES Logging fetch."""

from unittest.mock import Mock, patch

import pytest
from requests.exceptions import ConnectionError, Timeout
from src.services.client_api import (
    LOGGING_SEARCH_TIMEOUT_SECONDS,
    SplunkESClientAPI,
)
from src.services.exception import SplunkESValidationError
from src.services.logging_fetch import (
    LoggingApiError,
    LoggingAuthError,
    LoggingEmpty,
    LoggingIndexCheck,
    LoggingMalformed,
    LoggingRows,
)
from src.services.logging_query import LOGGING_QUERY_TEMPLATE, LoggingQuery
from src.services.models import LoggingEvent
from tests.services.fixtures.factories import create_test_config

QUERY = LoggingQuery(
    spl='search index IN (sysmon) earliest=1 latest=3 ("10.0.0.1")',
    marker_values=[],
    source_ips=["10.0.0.1"],
    target_ips=[],
    earliest=1,
    latest=2,
)

SYSMON_ROW = {
    "_time": "2026-11-03T14:05:02.000+00:00",
    "index": "sysmon",
    "host": "WIN-LAB01",
    "sourcetype": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
    "_cd": "12:3456",
    "_raw": "<Event>... ParentImage C:\\oaev-implant-x.exe ...</Event>",
}


def _response(status_code: int = 200, json_data=None, text: str = "") -> Mock:
    """Build a mocked HTTP response."""
    response = Mock()
    response.status_code = status_code
    response.text = text
    if isinstance(json_data, Exception):
        response.json.side_effect = json_data
    else:
        response.json.return_value = json_data
    return response


@pytest.fixture
def client() -> SplunkESClientAPI:
    """Build a client."""
    return SplunkESClientAPI(config=create_test_config())


@patch("time.sleep")
@patch("requests.Session.post")
def test_rows_become_events(mock_post, mock_sleep, client):
    """Rows are returned as events, with one search and no sleep."""
    # Arrange
    mock_post.return_value = _response(json_data={"results": [SYSMON_ROW]})

    # Act
    result = client.fetch_logging_events(QUERY)

    # Assert
    assert result == LoggingRows(  # noqa: S101
        events=[
            LoggingEvent(
                event_epoch=1793714702.0,
                index="sysmon",
                host="WIN-LAB01",
                sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
                cd="12:3456",
                raw=SYSMON_ROW["_raw"],
            )
        ]
    )
    mock_post.assert_called_once()
    mock_sleep.assert_not_called()


@patch("requests.Session.post")
def test_request_uses_the_query_and_no_row_cap(mock_post, client):
    """The search is sent as is, oneshot, in JSON, for every row."""
    # Arrange
    mock_post.return_value = _response(json_data={"results": []})

    # Act
    client.fetch_logging_events(QUERY)

    # Assert
    url = mock_post.call_args.args[0]
    params = mock_post.call_args.kwargs["data"]
    assert url.endswith("/services/search/jobs")  # noqa: S101
    assert params == {  # noqa: S101
        "search": QUERY.spl,
        "exec_mode": "oneshot",
        "output_mode": "json",
        "count": "0",
    }


@patch("requests.Session.post")
def test_no_results_is_empty(mock_post, client):
    """A search without results is Empty."""
    # Arrange
    mock_post.return_value = _response(json_data={"results": []})

    # Act / Assert
    assert client.fetch_logging_events(QUERY) == LoggingEmpty()  # noqa: S101


@pytest.mark.parametrize("status_code", [401, 403])
@patch("requests.Session.post")
def test_auth_errors(mock_post, client, status_code):
    """401 and 403 are an AuthError, never Empty."""
    # Arrange
    mock_post.return_value = _response(status_code, text="Unauthorized")

    # Act
    result = client.fetch_logging_events(QUERY)

    # Assert
    assert isinstance(result, LoggingAuthError)  # noqa: S101
    assert result.status_code == status_code  # noqa: S101


@pytest.mark.parametrize("status_code", [400, 500, 503])
@patch("requests.Session.post")
def test_other_http_errors(mock_post, client, status_code):
    """Other HTTP errors are an ApiError with a short message."""
    # Arrange
    mock_post.return_value = _response(status_code, text="x" * 1000)

    # Act
    result = client.fetch_logging_events(QUERY)

    # Assert
    assert isinstance(result, LoggingApiError)  # noqa: S101
    assert result.status_code == status_code  # noqa: S101
    assert len(result.message) <= 203  # noqa: S101


@pytest.mark.parametrize(
    "error",
    [Timeout("timed out"), ConnectionError("refused")],
    ids=["timeout", "network"],
)
@patch("requests.Session.post")
def test_request_failures_are_api_errors(mock_post, client, error):
    """A timeout or a network error is an ApiError, not an exception."""
    # Arrange
    mock_post.side_effect = error

    # Act
    result = client.fetch_logging_events(QUERY)

    # Assert
    assert isinstance(result, LoggingApiError)  # noqa: S101
    assert result.status_code is None  # noqa: S101


@pytest.mark.parametrize(
    "json_data",
    [
        ValueError("Expecting value"),
        ["not", "a", "dict"],
        {"messages": []},
        {"results": "nope"},
        {"results": [{"index": "sysmon"}, "garbage"]},
    ],
    ids=["not-json", "list", "no-results", "results-not-list", "no-readable-row"],
)
@patch("requests.Session.post")
def test_malformed_answers(mock_post, client, json_data):
    """An answer that is not the expected JSON is Malformed, never Empty."""
    # Arrange
    mock_post.return_value = _response(json_data=json_data)

    # Act / Assert
    assert isinstance(  # noqa: S101
        client.fetch_logging_events(QUERY), LoggingMalformed
    )


@patch("requests.Session.post")
def test_malformed_rows_are_skipped_and_counted(mock_post, client):
    """Bad rows are skipped, the good ones are kept."""
    # Arrange
    rows = [
        SYSMON_ROW,
        {**SYSMON_ROW, "_time": "not a date"},
        {**SYSMON_ROW, "_time": None},
        {**SYSMON_ROW, "_raw": ""},
        {**SYSMON_ROW, "index": None},
        "garbage",
    ]
    mock_post.return_value = _response(json_data={"results": rows})

    # Act
    result = client.fetch_logging_events(QUERY)

    # Assert
    assert isinstance(result, LoggingRows)  # noqa: S101
    assert len(result.events) == 1  # noqa: S101
    assert result.skipped == 5  # noqa: S101


@patch("requests.Session.post")
def test_optional_fields_and_multivalue_host(mock_post, client):
    """Keep host and sourcetype optional; a multivalue host keeps its first value."""
    # Arrange
    row = {
        "_time": "1970-01-01T00:00:12.500+00:00",
        "index": "network",
        "host": ["fw01", "fw02"],
        "_raw": "Built outbound TCP connection",
    }
    mock_post.return_value = _response(json_data={"results": [row]})

    # Act
    result = client.fetch_logging_events(QUERY)

    # Assert
    assert result == LoggingRows(  # noqa: S101
        events=[
            LoggingEvent(
                event_epoch=12.5,
                index="network",
                host="fw01",
                sourcetype=None,
                raw="Built outbound TCP connection",
            )
        ]
    )


@patch("requests.Session.post")
def test_detection_query_request_is_unchanged(mock_post, client):
    """The Detection search still sends an uncapped oneshot search."""
    # Arrange
    mock_post.return_value = _response(json_data={"results": []})
    criteria = Mock(
        source_ips=["10.0.0.1"],
        target_ips=["10.0.0.2"],
        hostnames=[],
        start_date=None,
        end_date=None,
    )

    # Act
    client._execute_splunk_query(criteria)

    # Assert
    params = mock_post.call_args.kwargs["data"]
    assert params["search"].startswith("search index=_notable ")  # noqa: S101
    assert params["exec_mode"] == "oneshot"  # noqa: S101
    assert params["output_mode"] == "json"  # noqa: S101
    assert params["count"] == "0"  # noqa: S101
    assert mock_post.call_args.kwargs["timeout"] == 30  # noqa: S101


@patch("requests.Session.post")
def test_index_check_finds_existing_and_missing_indexes(mock_post, client):
    """Indexes absent from eventcount are reported missing, empty ones are found."""
    # Arrange
    mock_post.return_value = _response(
        json_data={"results": [{"index": "sysmon"}, {"index": "main"}]}
    )

    # Act
    result = client.check_logging_indexes("sysmon, main,sysmom")

    # Assert
    assert result == LoggingIndexCheck(  # noqa: S101
        found=["sysmon", "main"], missing=["sysmom"]
    )
    params = mock_post.call_args.kwargs["data"]
    assert params["search"] == (  # noqa: S101
        "| eventcount summarize=false index=sysmon index=main index=sysmom"
        " | dedup index | table index"
    )
    assert params["count"] == "0"  # noqa: S101


@patch("requests.Session.post")
def test_index_check_matches_wildcards_case_insensitively(mock_post, client):
    """A wildcard is found when it matches an index; names ignore case."""
    # Arrange
    mock_post.return_value = _response(
        json_data={"results": [{"index": "wineventlog"}]}
    )

    # Act
    result = client.check_logging_indexes("win*,Wineventlog,zz*")

    # Assert
    assert result == LoggingIndexCheck(  # noqa: S101
        found=["win*", "Wineventlog"], missing=["zz*"]
    )


@patch("requests.Session.post")
def test_index_check_with_no_readable_index(mock_post, client):
    """When nothing is readable, every index is missing and an error is logged."""
    # Arrange
    mock_post.return_value = _response(json_data={"results": []})

    # Act
    with patch.object(client.logger, "error") as mock_error:
        result = client.check_logging_indexes("sysmon")

    # Assert
    assert result == LoggingIndexCheck(found=[], missing=["sysmon"])  # noqa: S101
    assert "not found or not readable" in mock_error.call_args.args[0]  # noqa: S101


@pytest.mark.parametrize(
    "response, expected_type",
    [
        (_response(401, text="Unauthorized"), LoggingAuthError),
        (_response(500, text="boom"), LoggingApiError),
        (_response(json_data=ValueError("bad json")), LoggingMalformed),
    ],
    ids=["auth", "api", "malformed"],
)
@patch("requests.Session.post")
def test_index_check_errors(mock_post, client, response, expected_type):
    """A failed check returns the error state, never a list of missing indexes."""
    # Arrange
    mock_post.return_value = response

    # Act / Assert
    assert isinstance(  # noqa: S101
        client.check_logging_indexes("sysmon"), expected_type
    )


@pytest.mark.parametrize(
    "message_type, text",
    [
        ("FATAL", "Invalid value \"2026-11-03T10:00:00Z\" for time term 'earliest'"),
        ("ERROR", "Error in 'EvalCommand': The expression is malformed."),
        ("fatal", "lowercase type"),
    ],
    ids=["fatal-bad-time", "error-bad-spl", "lowercase-type"],
)
@patch("requests.Session.post")
def test_search_error_in_messages_is_api_error(mock_post, client, message_type, text):
    """A 200 answer with an error message is an ApiError, never Empty."""
    # Arrange
    mock_post.return_value = _response(
        json_data={"messages": [{"type": message_type, "text": text}], "results": []}
    )

    # Act
    with patch.object(client.logger, "error") as mock_error:
        result = client.fetch_logging_events(QUERY)

    # Assert
    assert result == LoggingApiError(message=text, status_code=200)  # noqa: S101
    mock_error.assert_called_once()


@patch("requests.Session.post")
def test_search_error_without_results_is_api_error(mock_post, client):
    """An error message wins over a missing results list."""
    # Arrange
    mock_post.return_value = _response(
        json_data={"messages": [{"type": "FATAL", "text": "Unknown search command"}]}
    )

    # Act / Assert
    assert client.fetch_logging_events(QUERY) == LoggingApiError(  # noqa: S101
        message="Unknown search command", status_code=200
    )


@patch("requests.Session.post")
def test_info_and_warn_messages_are_ignored(mock_post, client):
    """INFO and WARN messages do not hide the rows."""
    # Arrange
    messages = [
        {"type": "INFO", "text": "Your timerange was substituted"},
        {"type": "WARN", "text": "Search results may be incomplete"},
    ]
    mock_post.return_value = _response(
        json_data={"messages": messages, "results": [SYSMON_ROW]}
    )

    # Act
    result = client.fetch_logging_events(QUERY)

    # Assert
    assert isinstance(result, LoggingRows)  # noqa: S101
    assert len(result.events) == 1  # noqa: S101


@patch("requests.Session.post")
def test_index_check_search_error_is_api_error(mock_post, client):
    """The index check reports a search error, not every index as missing."""
    # Arrange
    mock_post.return_value = _response(
        json_data={"messages": [{"type": "ERROR", "text": "boom"}], "results": []}
    )

    # Act / Assert
    assert client.check_logging_indexes("sysmon") == LoggingApiError(  # noqa: S101
        message="boom", status_code=200
    )


@pytest.mark.parametrize(
    "rows",
    [
        [{"unexpected": "sysmon"}],
        [{"index": "sysmon"}, {"index": ""}],
        [{"index": "sysmon"}, "garbage"],
    ],
    ids=["no-index-field", "empty-name", "not-a-dict"],
)
@patch("requests.Session.post")
def test_index_check_unexpected_rows_are_malformed(mock_post, client, rows):
    """A row without an index name is reported as malformed, not as missing."""
    # Arrange
    mock_post.return_value = _response(json_data={"results": rows})

    # Act / Assert
    assert isinstance(  # noqa: S101
        client.check_logging_indexes("sysmon"), LoggingMalformed
    )


@patch("requests.Session.post")
def test_logging_search_waits_longer_than_detection(mock_post, client):
    """Raw-event searches get their own, longer timeout."""
    # Arrange
    mock_post.return_value = _response(json_data={"results": []})

    # Act
    client.fetch_logging_events(QUERY)

    # Assert
    timeout = mock_post.call_args.kwargs["timeout"]
    assert timeout == LOGGING_SEARCH_TIMEOUT_SECONDS > 30  # noqa: S101


@pytest.mark.parametrize(
    "template",
    [
        "index IN ({indexes}) ({hostnames}) | table _time, index, _raw",
        "index IN ({indexes}) ({terms.__class__}) | table _time, index, _raw",
    ],
    ids=["unknown-placeholder", "attribute-access"],
)
def test_logging_template_with_unknown_placeholder_stops_the_client(template):
    """An unknown placeholder in the Logging template fails at startup."""
    # Arrange
    config = create_test_config()
    config.splunk_es.logging_query_template = template

    # Act / Assert
    with pytest.raises(SplunkESValidationError, match="Unknown placeholders"):
        SplunkESClientAPI(config=config)


def test_logging_template_defaults_to_the_built_in_search(client):
    """Without SPLUNKES_LOGGING_QUERY_TEMPLATE, the built-in search is used."""
    # Assert
    assert client.logging_template == LOGGING_QUERY_TEMPLATE  # noqa: S101


def test_custom_logging_template_is_kept():
    """A valid custom Logging template is used as configured."""
    # Arrange
    config = create_test_config()
    template = "index IN ({indexes}) earliest={earliest} latest={latest} ({terms})"
    config.splunk_es.logging_query_template = template

    # Act
    client = SplunkESClientAPI(config=config)

    # Assert
    assert client.logging_template == template  # noqa: S101


@pytest.mark.parametrize(
    ("template", "expected"),
    [
        (None, "No Logging search template configured, using the built-in"),
        (LOGGING_QUERY_TEMPLATE, "Using the built-in Logging search template"),
        (
            LOGGING_QUERY_TEMPLATE.replace(" | ", "\n  | "),
            "Using the built-in Logging search template",
        ),
        (
            "index IN ({indexes}) earliest={earliest} latest={latest} ({terms})",
            "Using a custom Logging search template",
        ),
    ],
    ids=["unset", "built-in", "built-in-reflowed", "custom"],
)
def test_logging_template_choice_is_logged(template, expected):
    """The log says whether the built-in Logging search or a custom one runs.

    The catalog prefills the built-in search, so a configured template equal to
    it (whitespace aside) must not be reported as custom.
    """
    # Arrange
    config = create_test_config()
    config.splunk_es.logging_query_template = template

    # Act
    client = SplunkESClientAPI(config=config)

    # Assert
    messages = [str(c.args[0]) for c in client.logger.info.call_args_list]
    assert any(expected in m for m in messages)  # noqa: S101


def test_former_built_in_logging_template_runs_the_built_in_search():
    """A former built-in search stored on an instance runs the current one.

    Instances created from the catalog keep the search it prefilled; once the
    built-in search changes, that copy must not run, even with a placeholder
    this version rejects.
    """
    # Arrange
    former = "search index IN ({indexes}) ({hostnames}) | table _time, index, _raw"
    config = create_test_config()
    config.splunk_es.logging_query_template = "  " + former.replace(" | ", "\n | ")

    # Act
    with patch("src.services.client_api.LEGACY_LOGGING_QUERY_TEMPLATES", (former,)):
        client = SplunkESClientAPI(config=config)

    # Assert
    assert client.logging_template == LOGGING_QUERY_TEMPLATE  # noqa: S101
    warnings = [str(c.args[0]) for c in client.logger.warning.call_args_list]
    assert any("former built-in search" in w for w in warnings)  # noqa: S101
