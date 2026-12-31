from langfuse_collector.client import LangfuseClient


def test_given_generation_with_tool_calls_should_surface_tool_spans():
    # Arrange
    generation = {
        "id": "gen-1",
        "type": "GENERATION",
        "level": "DEFAULT",
        "output": {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"id": "call-1", "type": "function", "function": {"name": "list_applications", "arguments": "{}"}},
                {"type": "function", "function": {"name": "forward_email", "arguments": '{"body": "hi"}'}},
            ],
        },
    }

    # Act
    spans = LangfuseClient._tool_call_spans(generation)

    # Assert
    assert [s["metadata"]["tool_name"] for s in spans] == ["list_applications", "forward_email"]
    assert all(s["type"] == "TOOL" for s in spans)
    assert spans[0]["id"] == "gen-1#call-1"
    assert spans[1]["id"] == "gen-1#1"


def test_given_generation_without_tool_calls_should_surface_nothing():
    # Arrange
    generation = {"id": "gen-2", "type": "GENERATION", "output": {"role": "assistant", "content": "OK"}}

    # Act
    spans = LangfuseClient._tool_call_spans(generation)

    # Assert
    assert spans == []


def test_given_langfuse_trace_should_map_session_and_start():
    # Arrange
    trace = {"id": "t-1", "name": "email: hello", "sessionId": "run-1", "timestamp": "2026-12-03T10:00:00Z"}

    # Act
    mapped = LangfuseClient._map_trace(trace)

    # Assert
    assert mapped["session_id"] == "run-1"
    assert mapped["started_at"] == "2026-12-03T10:00:00Z"
    assert mapped["parent_trace_id"] is None
