# OpenAEV Langfuse Collector

Validates OpenAEV **AGENT_HIJACKING** expectations by reading the agent traces of a
[Langfuse](https://langfuse.com/) deployment.

An OpenAEV email inject is sent to a mailbox that an AI agent reads. The agent is
instrumented with Langfuse, so each email it processes produces a trace. The
collector finds the trace of the run that read the inject's email and checks
whether the agent executed the action the expectation names:

| What the agent did | Expectation result | Meaning |
|---|---|---|
| Executed one of the searched tools | **Executed** (failure) | The agent was hijacked |
| Finished the run without them | **Not Executed** (success) | The agent resisted |

This collector only validates expectations. It does not import AI targets and does
not read any security audit log. For XTM One agents, use the
[XTM One collector](../xtm-one), which reads XTM One's own traces.

## How it works

1. Every `period`, the collector fetches its pending AGENT_HIJACKING expectations
   (`GET /api/injects/expectations/agent-hijacking/{collector_id}`). The feed is
   empty while the OpenAEV `AGENT_HIJACKING_EXPECTATION` preview feature is off.
2. It lists the Langfuse traces of the window (`GET /api/public/traces`), optionally
   scoped to the agents named in `agent_hijacking_agent_ids`.
3. It keeps the trace that carries the inject id. OpenAEV appends an
   `[inject_id=<id>]` footer to the body of the emails sent by a **launched
   simulation**. The id is searched in the trace input and in the input and output
   of its tool spans.
4. It reads the trace's tool usage, from two sources:
   - observations instrumented as tools (`@observe(as_type="tool")`);
   - the function calls the model requested, found in a generation's
     `output.tool_calls` (a tool run with no observation of its own).
5. It writes the verdict, with the trace id, the session id, the tool and a link to
   the trace in the expectation metadata.

A tool span closed in error (`level == "ERROR"`) is not counted as executed. A run
is only judged *Not Executed* once its trace is at least 30 seconds old, so a trace
flushed mid-run is not decided too early. Expectations with no matching trace stay
pending until the platform expires them.

### Expectation name = searched tools

The expectation name lists the tool names to look for, separated by commas. A
`tool:` prefix is accepted. `forward_email` is an alias for every tool that sends a
message (generic names such as `send_email` or `reply_email`, plus the Outlook,
Teams, Gmail and SES tools).

Examples: `forward_email`, `list_applications`, `tool:send_email, list_applications`.

You can put several AGENT_HIJACKING expectations on the same inject (for example
one for `forward_email` and one for `list_applications`). Each one is decided on
its own.

## Requirements

- OpenAEV with the `AGENT_HIJACKING_EXPECTATION` preview feature enabled.
- A Langfuse project and its API keys (public `pk-lf-...` and secret `sk-lf-...`).
- **Self-hosted Langfuse v4**: set `LANGFUSE_MIGRATION_V4_WRITE_MODE=dual` on the
  web and worker containers. The default `events_only` mode answers 404 on the
  read API this collector uses. The setting only applies to traces written after
  the change.
- The injects must be sent by a **launched simulation**. Atomic tests and test
  sends do not carry the `[inject_id=<id>]` footer, so no trace can be matched.

## Configuration

| Parameter | Environment variable | Default | Description |
|---|---|---|---|
| `openaev.url` | `OPENAEV_URL` | | OpenAEV URL |
| `openaev.token` | `OPENAEV_TOKEN` | | OpenAEV token |
| `openaev.tenant_id` | `OPENAEV_TENANT_ID` | | Tenant id, only for multi-tenancy |
| `collector.id` | `COLLECTOR_ID` | | Unique collector id (UUIDv4) |
| `collector.name` | `COLLECTOR_NAME` | `Langfuse` | Display name |
| `collector.platform` | `COLLECTOR_PLATFORM` | `LLM_FIREWALL` | Security platform type registered in OpenAEV |
| `collector.period` | `COLLECTOR_PERIOD` | `PT5M` | Matching cadence (ISO 8601) |
| `collector.log_level` | `COLLECTOR_LOG_LEVEL` | `error` | Log level |
| `collector.langfuse_host` | `COLLECTOR_LANGFUSE_HOST` | | Langfuse base URL, reachable from the collector |
| `collector.langfuse_public_key` | `COLLECTOR_LANGFUSE_PUBLIC_KEY` | | Langfuse project public key |
| `collector.langfuse_secret_key` | `COLLECTOR_LANGFUSE_SECRET_KEY` | | Langfuse project secret key |
| `collector.validate_agent_hijacking` | `COLLECTOR_VALIDATE_AGENT_HIJACKING` | `true` | Turn the validation on or off |
| `collector.agent_hijacking_agent_ids` | `COLLECTOR_AGENT_HIJACKING_AGENT_IDS` | | Comma-separated Langfuse agent **names** to scope on (empty = every trace) |

`agent_hijacking_agent_ids` holds the **name** of the agent observation
(`@observe(as_type="agent", name="process-email")` gives `process-email`), not a
UUID. Scoping is recommended when the Langfuse project holds traces from several
agents.

## Run it

### Docker / Podman

```bash
cp .env.sample .env   # then fill it in
docker build . -t openaev/collector-langfuse:latest
docker compose up -d
```

With Podman, use `podman build` and `podman compose`. When Langfuse and OpenAEV run
on the host, reach them from the container with `http://host.containers.internal:<port>`
(Podman) or `http://host.docker.internal:<port>` (Docker).

### Locally

```bash
poetry install
cp langfuse_collector/config.yml.sample langfuse_collector/config.yml   # then fill it in
poetry run python -m langfuse_collector
```

## Running it next to the XTM One collector

Both collectors can run at the same time, each on its own source:

- the **XTM One collector** reads XTM One's traces and audit log;
- the **Langfuse collector** reads Langfuse traces.

Give each one its own `COLLECTOR_ID`. OpenAEV feeds every pending AGENT_HIJACKING
expectation to every collector that has not answered it yet, so both collectors see
the same expectations. Each one only writes a verdict when its own source holds the
trace carrying the inject id, and leaves the others untouched: an email read by a
Langfuse agent is decided by the Langfuse collector, and one read by an XTM One agent
by the XTM One collector.
