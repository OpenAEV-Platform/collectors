"""Traces: one per matched alert, dated with the alert's own date, with its metadata."""

from unittest.mock import MagicMock

from src.collector.internals.oaev_uploaders import TraceUploader
from src.collector.models.expectations import ExpectationResult, ExpectationTrace

ALERT = {
    "alert_name": "oaev_discovery_implant_child",
    "alert_link": "https://console.example/alert?alertId=de_1",
    "alert_date": "2026-12-07T14:47:29+00:00",
    "metadata": {"matched_on": "parent_process_name", "detection_id": "de_1"},
}


def result(*alerts: dict) -> ExpectationResult:
    return ExpectationResult(
        expectation_id="exp-1", is_valid=True, matched_alerts=list(alerts)
    )


def test_a_trace_carries_the_alerts_own_date_and_metadata() -> None:
    trace = ExpectationTrace.from_result(result(ALERT), "collector", "Google SecOps")
    assert trace.inject_expectation_trace_date == "2026-12-07T14:47:29Z"
    payload = trace.to_api_dict()
    assert payload["inject_expectation_trace_metadata"] == ALERT["metadata"]
    assert payload["inject_expectation_trace_alert_name"] == ALERT["alert_name"]


def test_a_trace_without_metadata_sends_none() -> None:
    alert = {k: v for k, v in ALERT.items() if k != "metadata"}
    payload = ExpectationTrace.from_result(
        result(alert), "collector", "Google SecOps"
    ).to_api_dict()
    assert "inject_expectation_trace_metadata" not in payload


def test_one_trace_per_matched_alert() -> None:
    second = {**ALERT, "alert_link": "https://console.example/alert?alertId=de_2"}
    uploader = TraceUploader(MagicMock(), "collector", "Google SecOps")
    traces, skipped = uploader.trace_prepare_bulk_data([result(ALERT, second)])
    assert skipped == 0
    assert [t.inject_expectation_trace_alert_link for t in traces] == [
        ALERT["alert_link"],
        second["alert_link"],
    ]
