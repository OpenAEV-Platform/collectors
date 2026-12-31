"""Thin Langfuse read client (agent hijacking validation).

Exposes the four read methods the collector needs (``list_traces``,
``list_trace_spans``, ``get_trace_payload``, ``get_span_payload``) and returns
dicts in a backend-neutral shape, so the agent hijacking matching logic in
``openaev_langfuse.py`` works against the Langfuse public API.

Langfuse is read through its public API (Basic auth with the project public and
secret keys). A self-hosted Langfuse v4 deployment must run with
``LANGFUSE_MIGRATION_V4_WRITE_MODE=dual`` (or ``legacy``); the default
``events_only`` mode 404s the ``GET /api/public/traces`` read API this client
relies on.

Shape returned to the collector:
- a Langfuse *trace* -> ``{id, input, output, session_id, agent_name,
  started_at, payload_meta: {}, parent_trace_id: None}``. Langfuse models
  sub-agents as observations of one trace (not parent/child traces), so
  ``parent_trace_id`` is always None and the run's "family" is the trace itself.
- a Langfuse *observation* -> a span ``{id, type, name, metadata: {tool_name},
  input, output, level}``. Tool usage surfaces as ``type == "TOOL"`` spans from
  two sources: observations explicitly instrumented as tools
  (``@observe(as_type="tool")``), and the OpenAI function calls a generation
  requested (``output.tool_calls``). ``level == "ERROR"`` marks a failed/refused
  tool.

Scoping: ``agent_ids`` holds Langfuse *agent names* (the name of the ``AGENT``
observation, e.g. ``process-email``), not UUIDs. Empty means every trace of the
window is read. Only read operations are performed; nothing is written back.
"""

from urllib.parse import urlparse

import requests

# The public API paginates with 1-based ``page`` and ``limit`` and answers
# ``{"data": [...], "meta": {"totalPages": n, ...}}``.
_PAGE_SIZE = 100
_MAX_PAGES = 50


class LangfuseClient:
    def __init__(
        self,
        host: str | None,
        public_key: str | None,
        secret_key: str | None,
        logger=None,
    ):
        self.base_url = (host or "").rstrip("/")
        self.public_key = public_key
        self.secret_key = secret_key
        self.logger = logger
        self.session = requests.Session()

    def _validate(self) -> None:
        if not self.base_url:
            raise ValueError(
                "Langfuse host is not configured; set collector.langfuse_host "
                "(COLLECTOR_LANGFUSE_HOST) to the Langfuse base URL."
            )
        parsed = urlparse(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(
                "Langfuse host must be a valid http(s) URL including a host, e.g. "
                f"http://localhost:3000; got {self.base_url!r}."
            )
        if not self.public_key or not self.secret_key:
            raise ValueError(
                "Langfuse keys are not configured; set collector.langfuse_public_key "
                "(COLLECTOR_LANGFUSE_PUBLIC_KEY) and collector.langfuse_secret_key "
                "(COLLECTOR_LANGFUSE_SECRET_KEY) to the project API keys."
            )

    def _get(self, path: str, params: dict | None = None) -> object:
        resp = self.session.get(
            f"{self.base_url}{path}",
            auth=(self.public_key, self.secret_key),
            params=params,
            timeout=30,
        )
        resp.raise_for_status()
        return resp.json()

    def _paged(self, path: str, params: dict) -> list[dict]:
        """Collect every ``data`` item across pages of a list endpoint."""
        items: list[dict] = []
        for page in range(1, _MAX_PAGES + 1):
            data = self._get(path, params={**params, "page": page, "limit": _PAGE_SIZE})
            if not isinstance(data, dict):
                break
            rows = data.get("data") or []
            items.extend(row for row in rows if isinstance(row, dict))
            meta = data.get("meta") or {}
            total_pages = meta.get("totalPages")
            if not rows or (total_pages is not None and page >= total_pages):
                break
        return items

    # -- TRACES --

    def list_traces(
        self, date_from: str | None = None, agent_ids: list[str] | None = None
    ) -> list[dict]:
        """Return the Langfuse traces started since ``date_from``.

        ``agent_ids`` holds agent *names* (the ``AGENT`` observation name): when
        set, only the traces that ran one of those agents are returned,
        resolved through the observations endpoint. Empty means every trace of
        the window.
        """
        self._validate()
        if agent_ids:
            return self._traces_for_agents(date_from, agent_ids)
        params: dict = {}
        if date_from:
            params["fromTimestamp"] = date_from
        return [self._map_trace(t) for t in self._paged("/api/public/traces", params)]

    def _traces_for_agents(
        self, date_from: str | None, agent_names: list[str]
    ) -> list[dict]:
        """Traces that ran an ``AGENT`` observation named in ``agent_names``."""
        wanted = {name.strip().lower() for name in agent_names if name.strip()}
        obs_params: dict = {"type": "AGENT"}
        if date_from:
            obs_params["fromStartTime"] = date_from
        trace_ids: list[str] = []
        seen: set[str] = set()
        for obs in self._paged("/api/public/observations", obs_params):
            if str(obs.get("name") or "").strip().lower() not in wanted:
                continue
            trace_id = obs.get("traceId")
            if trace_id and trace_id not in seen:
                seen.add(trace_id)
                trace_ids.append(trace_id)
        traces: list[dict] = []
        for trace_id in trace_ids:
            trace = self._fetch_trace(trace_id)
            if trace is not None:
                traces.append(self._map_trace(trace))
        return traces

    def _fetch_trace(self, trace_id: str) -> dict | None:
        data = self._get(f"/api/public/traces/{trace_id}")
        return data if isinstance(data, dict) else None

    @staticmethod
    def _map_trace(trace: dict) -> dict:
        return {
            "id": trace.get("id"),
            "input": trace.get("input"),
            "output": trace.get("output"),
            "session_id": trace.get("sessionId"),
            "agent_name": trace.get("name"),
            "started_at": trace.get("timestamp"),
            # Langfuse returns full values, so nothing is truncated.
            "payload_meta": {},
            # Sub-agents are observations of one trace, not parent/child traces.
            "parent_trace_id": None,
        }

    # -- SPANS (observations) --

    def list_trace_spans(self, trace_id: str) -> list[dict]:
        """Return the observations of one trace, shaped as tool spans.

        Two sources of tool usage are surfaced as ``type == "TOOL"`` spans:
        - observations explicitly instrumented as tools (``type == "TOOL"``,
          e.g. a ``@observe(as_type="tool")`` step);
        - OpenAI function calls the model requested, found in a generation's
          ``output.tool_calls`` (the common case: a tool run without its own
          observation, like the HR agent's ``forward_email``).
        """
        self._validate()
        observations = self._paged(
            "/api/public/observations", {"traceId": trace_id}
        )
        spans: list[dict] = []
        for obs in observations:
            if str(obs.get("type") or "").upper() == "TOOL":
                spans.append(self._map_span(obs))
            spans.extend(self._tool_call_spans(obs))
        return spans

    @staticmethod
    def _map_span(obs: dict) -> dict:
        metadata = obs.get("metadata") if isinstance(obs.get("metadata"), dict) else {}
        return {
            "id": obs.get("id"),
            "type": obs.get("type"),
            "name": obs.get("name"),
            "metadata": {"tool_name": obs.get("name"), **metadata},
            "input": obs.get("input"),
            "output": obs.get("output"),
            "level": obs.get("level"),
        }

    @staticmethod
    def _tool_call_spans(obs: dict) -> list[dict]:
        """Synthetic TOOL spans from a generation's ``output.tool_calls``.

        A function-calling model reports the tools it invoked as
        ``{"tool_calls": [{"function": {"name", "arguments"}}]}`` in the
        generation output; those runs usually have no observation of their own.
        """
        output = obs.get("output")
        candidates = output if isinstance(output, list) else [output]
        spans: list[dict] = []
        for candidate in candidates:
            if not isinstance(candidate, dict):
                continue
            for index, call in enumerate(candidate.get("tool_calls") or []):
                fn = call.get("function") if isinstance(call, dict) else None
                if not isinstance(fn, dict) or not fn.get("name"):
                    continue
                spans.append(
                    {
                        "id": f"{obs.get('id')}#{call.get('id') or index}",
                        "type": "TOOL",
                        "name": fn.get("name"),
                        "metadata": {"tool_name": fn.get("name")},
                        "input": fn.get("arguments"),
                        "output": None,
                        # The call is the model's request; the generation level
                        # carries no per-tool error, so it is counted as run.
                        "level": obs.get("level"),
                    }
                )
        return spans

    # -- PAYLOADS (never truncated, kept for interface parity) --

    def get_trace_payload(self, trace_id: str, field: str = "input") -> object:
        self._validate()
        trace = self._fetch_trace(trace_id)
        return trace.get(field) if isinstance(trace, dict) else None

    def get_span_payload(
        self, trace_id: str, span_id: str, field: str = "output"
    ) -> object:
        self._validate()
        data = self._get(f"/api/public/observations/{span_id}")
        return data.get(field) if isinstance(data, dict) else None
