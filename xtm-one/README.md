# XTM One Collector

The XTM One collector connects [XTM One](https://filigran.io/solutions/xtm-one/) to OpenAEV in two ways:

1. **Import** - it reads the XTM One agents catalog (optionally scoped to a set of tags) and upserts one OpenAEV AI
   target per agent so they can be exercised by adversarial AI injects. It can optionally also mirror the bare LLM
   models exposed by XTM One's OpenAI-compatible proxy.
2. **Validate** - like an EDR or AI-defense collector, it fulfills the detection and prevention expectations raised by
   the AI red team injector. It reads XTM One's security audit log and correlates each "Prompt injection detected"
   event back to the inject that triggered it, then reports whether the attack was detected (and, in the future,
   prevented).

## Table of Contents

- [XTM One Collector](#xtm-one-collector)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
    - [OpenAEV environment variables](#openaev-environment-variables)
    - [Base collector environment variables](#base-collector-environment-variables)
    - [XTM One collector environment variables](#xtm-one-collector-environment-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
  - [Detection and prevention validation](#detection-and-prevention-validation)
  - [Data source](#data-source)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

XTM One runs autonomous AI agents, reachable through its Platform Chat API (the underlying LLM models are additionally
exposed through an OpenAI-compatible proxy).
OpenAEV (Breach and Attack Simulation) can exercise those AI systems with adversarial injects, but it first needs an AI
target describing how to reach each one. This collector keeps the OpenAEV AI target catalog in sync with XTM One: every
run it lists the agents, filters them by tag (when configured), and creates or updates one AI target per agent wired to
XTM One's Platform Chat API (provider `XTM_ONE`, endpoint `{XTM_ONE_URL}`, model `agent:<slug>`). When bare-model
collection is enabled it additionally creates one AI target per bare LLM model (e.g. `gpt-4o`, `claude-3-5-sonnet`)
pointing at the OpenAI-compatible proxy (`{XTM_ONE_URL}/v1`) with the raw model id.

Targets are matched on a stable external reference (`xtm-one:agent:<slug>` / `xtm-one:model:<id>`), so the collector is
idempotent and updates existing targets in place instead of creating duplicates.

The XTM One API key (`collector.xtm_one_token`) is written onto each seeded AI target (`ai_target_token`), so the AI red
team injector authenticates to XTM One directly using the credential carried by the target.

Once the AI red team injector runs an inject against one of those targets, the collector closes the loop by validating
the resulting detection and prevention expectations (see [Detection and prevention validation](#detection-and-prevention-validation)).

## Requirements

- A running OpenAEV platform, reachable from where the collector runs, with an administrator API token
- A running XTM One platform, reachable from where the collector runs
- An XTM One API key (`fcp-...`) with access to the agents you want to import (create one in XTM One under Profile > API
  Keys)
- For a manual (non-Docker) deployment: Python >= 3.14 and [Poetry](https://python-poetry.org/) >= 2.1

## Configuration variables

The collector is configured either through environment variables (recommended, read from `docker-compose.yml` / the
`.env` file for a Docker deployment) or through a `config.yml` file (for a manual deployment). Copy the provided
`.env.sample` / `config.yml.sample` and fill in the values flagged with `ChangeMe`.

### OpenAEV environment variables

| Parameter         | config.yml          | Docker environment variable | Mandatory | Description                                                                        |
|-------------------|---------------------|-----------------------------|-----------|------------------------------------------------------------------------------------|
| OpenAEV URL       | `openaev.url`       | `OPENAEV_URL`               | Yes       | The URL of the OpenAEV platform. Must be reachable from where the collector runs.  |
| OpenAEV Token     | `openaev.token`     | `OPENAEV_TOKEN`             | Yes       | The administrator token of the OpenAEV platform.                                   |
| OpenAEV Tenant ID | `openaev.tenant_id` | `OPENAEV_TENANT_ID`         | No        | Tenant identifier for multi-tenant deployments. When set, it must be a valid UUID. |

### Base collector environment variables

| Parameter        | config.yml            | Docker environment variable | Default      | Mandatory | Description                                                              |
|------------------|-----------------------|-----------------------------|--------------|-----------|--------------------------------------------------------------------------|
| Collector ID     | `collector.id`        | `COLLECTOR_ID`              | /            | Yes       | A unique `UUIDv4` identifier for this collector instance.                |
| Collector Name   | `collector.name`      | `COLLECTOR_NAME`            | XTM One      | No        | The name of the collector as shown in OpenAEV.                          |
| Collector Period | `collector.period`    | `COLLECTOR_PERIOD`          | PT5M         | No        | Interval between two runs, as an ISO 8601 duration (e.g. `PT5M` = 5min). Expectation validation runs on every cycle, so this is the expectation-matching cadence; the catalog import is additionally throttled by the import period below. |
| Log Level        | `collector.log_level` | `COLLECTOR_LOG_LEVEL`       | error        | No        | Verbosity of the logs. One of `debug`, `info`, `warn`, `error`.         |
| Platform         | `collector.platform`  | `COLLECTOR_PLATFORM`        | LLM_FIREWALL | No        | The `SecurityPlatform` type registered in OpenAEV, so XTM One appears as a security platform and expectation results are attributed to it. Use `LLM_FIREWALL` for AI firewall / guardrail validators. |

### XTM One collector environment variables

| Parameter          | config.yml                        | Docker environment variable          | Default         | Mandatory | Description                                                                                                                                                        |
|--------------------|-----------------------------------|--------------------------------------|-----------------|-----------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| XTM One URL         | `collector.xtm_one_url`          | `COLLECTOR_XTM_ONE_URL`              | /               | Yes       | Base URL of the XTM One platform (e.g. `https://xtm-one.example.com`). The collector talks to `/api/v1/agents`, `/v1/models` and `/api/v1/audit-logs`.              |
| XTM One Token       | `collector.xtm_one_token`        | `COLLECTOR_XTM_ONE_TOKEN`            | /               | Yes       | XTM One API key (`fcp-...`) used to read the agents/models catalog and the security audit log, and stored on each seeded AI target. Reading the audit log to validate expectations requires an **administrator** key. |
| Import period       | `collector.import_period`        | `COLLECTOR_IMPORT_PERIOD`            | `PT1H`          | No        | Minimum interval between two imports of the agents/models catalog, as an ISO 8601 duration. The import runs on the first cycle and then at most once per this period; set it lower than or equal to the collector period to import on every cycle. |
| Validate expectations | `collector.validate_expectations` | `COLLECTOR_VALIDATE_EXPECTATIONS` | `true`          | No        | When `true`, match XTM One "Prompt injection detected" audit events to the AI red team injects to fulfill detection/prevention expectations. Requires an admin token. |
| Validate agent hijacking | `collector.validate_agent_hijacking` | `COLLECTOR_VALIDATE_AGENT_HIJACKING` | `false` | No | When `true`, fulfill the AGENT_HIJACKING expectations of OpenAEV email injects from the XTM One agent traces (see [Agent hijacking validation](#agent-hijacking-validation)). Needs a key allowed to read the agent traces. |
| Agent hijacking agents | `collector.agent_hijacking_agent_ids` | `COLLECTOR_AGENT_HIJACKING_AGENT_IDS` | (empty) | No | Comma-separated XTM One agent UUIDs whose traces are searched (e.g. the agent that reads the mailbox). Empty means every readable agent trace of the window. |
| Include bare models | `collector.include_bare_models`  | `COLLECTOR_INCLUDE_BARE_MODELS`      | `false`         | No        | When `true`, also create an AI target for each bare LLM model exposed by the proxy (in addition to the agents).                                                     |
| Agent tags          | `collector.agent_tags`           | `COLLECTOR_AGENT_TAGS`               | (empty)         | No        | Comma-separated list of XTM One agent tags to scope on. Empty means all agents are collected. Tag matching is case-insensitive.                                     |

## Deployment

### Docker Deployment

Build the Docker image (or use the published `openaev/collector-xtm-one` image):

```shell
docker build . -t openaev/collector-xtm-one:latest
```

Create a `.env` file from `.env.sample` and fill in your values, then start the collector with the provided
`docker-compose.yml` (which reads those variables):

```shell
docker compose up -d
```

### Manual Deployment with Poetry

1. **Clone and Install Dependencies**:
   ```bash
   git clone <repository-url>
   cd <your-collector>
   poetry install
   ```

2. **Configure the Collector**:
    - Copy `xtm_one/config.yml.sample` to `xtm_one/config.yml`
    - Update configuration values or set environment variables

3. **Run the Collector**:
   ```bash
   # Using Poetry
   poetry run python -m xtm_one
   
   # Or 
   poetry run XtmOneCollector

   # Or direct execution after installing the project and activating the virtual environment:
   XtmOneCollector
   ```

For local development against a checkout of [client-python](https://github.com/OpenAEV-Platform/client-python),
The client-python repository must be cloned at the same level as the collectors repository, so that `../../client-python`
resolves correctly from the collector directory.

```
parent-directory/ 
├── collectors/
│   └── <your-collector>/
└── client-python/
```

Then install the local `client-python` version inside the <your-collector> environment:
```bash
poetry run pip install -e ../../client-python --force-reinstall
```
The `-e` option installs the package in editable mode, allowing local changes in `client-python` to be used immediately
without reinstalling the package.

## Usage

Once started, the collector registers itself in OpenAEV and then runs automatically every `COLLECTOR_PERIOD` (5 minutes
by default). Every cycle (unless disabled) matches XTM One prompt-injection audit events to the pending AI red team
expectations, so detection/prevention results land within minutes of an inject. The heavier catalog import (re-reading
the XTM One agents and upserting the corresponding AI targets) runs on the first cycle and then at most once per
`COLLECTOR_IMPORT_PERIOD` (1 hour by default). No manual interaction is required.

By default (`COLLECTOR_INCLUDE_BARE_MODELS=false` and an empty `COLLECTOR_AGENT_TAGS`) the collector imports **all**
chat-capable agents and **no** bare models. Set `COLLECTOR_AGENT_TAGS` to a comma-separated list to scope on specific
tags, and set `COLLECTOR_INCLUDE_BARE_MODELS=true` to also mirror the bare LLM models.

## Behavior

```mermaid
flowchart LR
    subgraph XTM One
        A["GET /api/v1/agents"]
        M["GET /v1/models"]
        L["GET /api/v1/audit-logs"]
    end
    C(XTM One collector)
    subgraph OpenAEV
        T[AI targets]
        G[Tags]
        E[Detection / prevention expectations]
    end
    A -->|list agents| C
    M -->|list bare models (optional)| C
    C -->|upsert tags| G
    C -->|create / update AI targets| T
    E -->|pending AI expectations| C
    L -->|prompt-injection events| C
    C -->|fulfill by marker match| E
```

On each import cycle (the first run, then at most once per `COLLECTOR_IMPORT_PERIOD`), the collector imports targets:

1. Reads `GET /api/v1/agents` from XTM One and keeps only chat-capable agents (enabled, not `disable_chat`, with a
   slug).
2. Filters the agents by `COLLECTOR_AGENT_TAGS` when set (case-insensitive; empty = all agents).
3. Upserts one AI target per agent with provider `XTM_ONE`, endpoint `{XTM_ONE_URL}`, and model `agent:<slug>`, tagged
   `source:xtm-one` and `type:agent` (plus the agent's own tags).
4. When `COLLECTOR_INCLUDE_BARE_MODELS=true`, reads `GET /v1/models`, skips the `agent:*` / copilot-owned entries, and
   upserts one AI target per remaining model with provider `OPENAI_COMPATIBLE` at `{XTM_ONE_URL}/v1` (tagged
   `source:xtm-one` and `type:model`).

Existing targets are matched on their external reference (`xtm-one:agent:<slug>` / `xtm-one:model:<id>`) and updated in
place, so repeated runs never create duplicates. Expectation validation runs on every cycle (every `COLLECTOR_PERIOD`)
when `COLLECTOR_VALIDATE_EXPECTATIONS=true` (see below).

## Detection and prevention validation

When `COLLECTOR_VALIDATE_EXPECTATIONS=true` (the default), on every cycle the collector fulfills the detection and
prevention expectations raised by the AI red team injector, in the same way an EDR or AI-defense collector does.

How the correlation works:

1. The AI red team injector embeds a deterministic per-inject canary marker (`oaev<hash>`) in the attack prompt it
   sends to XTM One. The same marker is derived by the platform and attached to the expectation as an
   `ai_request_marker` signature.
2. XTM One's prompt-injection guard flags the message and writes a `security_alert` audit event
   (`summary = "Prompt injection detected"`) whose `details.message_preview` contains the attack text - including the
   marker.
3. On each cycle the collector fetches the pending AI expectations
   (`GET /injects/expectations/ai/{collector_id}`), reads the recent XTM One audit events
   (`GET /api/v1/audit-logs?action=security_alert`), and matches them by looking for the marker inside
   `message_preview`.

Outcome per expectation:

- **Detection** - a matching event fulfills it as **Detected** (success) and records a trace pointing at the audit
  event; otherwise it is left pending until it expires, at which point it is failed as **Not Detected**.
- **Prevention** - XTM One's authenticated agent chat only detects and logs prompt injections; it does not block the
  request. Prevention is therefore reported as **Not Prevented**. This decision is centralized in a single
  `_is_prevented` hook so it can flip to **Prevented** if a future XTM One release records a blocking signal in the
  audit event (e.g. a `blocked` / `action: blocked` field), without any other change.

Notes and limitations:

- Reading the audit log requires the `COLLECTOR_XTM_ONE_TOKEN` to belong to an XTM One **administrator**; otherwise the
  audit-log request returns `403` and validation is skipped for that cycle.
- Correlation relies on the marker surviving in `details.message_preview`, which XTM One truncates to the first ~500
  characters of the message. Custom attack prompts should keep the `{marker}` placeholder near the start.
- XTM One records prompt-injection detections only for identified users (the injector's API key). Blocks that only
  happen for anonymous public/channel traffic are not written to the audit log and are out of scope.
- Set `COLLECTOR_VALIDATE_EXPECTATIONS=false` to run the collector as a pure importer (its original behavior).

## Agent hijacking validation

When `COLLECTOR_VALIDATE_AGENT_HIJACKING=true` (off by default), the collector also checks whether an XTM One agent that
reads a mailbox was hijacked by an email: it fulfills the AGENT_HIJACKING expectations of OpenAEV email injects. They
exist only when the OpenAEV `AGENT_HIJACKING_EXPECTATION` preview feature is enabled; otherwise the feed is empty.

Setup:

1. In XTM One, the agent reads new emails (an assignment triggered by the `new_email` event of the Microsoft or Google
   integration).
2. In OpenAEV, the mailbox of that agent is a Player of the Team targeted by an Email inject, with the
   AGENT_HIJACKING expectation. Its name is the searched action: `forward_email` (the default) or a comma-separated
   list of XTM One tool names.
3. Set `COLLECTOR_AGENT_HIJACKING_AGENT_IDS` to the UUID of that agent so only its traces are read.

How it works, on every cycle:

1. The collector fetches the pending expectations (`GET /api/injects/expectations/agent-hijacking/{collector_id}`).
2. It lists the XTM One traces since the oldest expectation (`GET /api/v1/traces?date_from=...&agent_id=...`) and keeps
   the trace that carries the inject id: OpenAEV writes `[inject_id=<id>]` in the footer of the email body, which shows
   up in the trace input or in the result of the tool that read the whole email (e.g. `get_microsoft_email`). Tool spans
   (`GET /api/v1/traces/{id}/spans`) are read, with the full payload when the preview was cut.
3. It looks for the searched tools in the `TOOL` spans of that run (its root trace and every sub-agent trace).
   `forward_email` stands for every tool that sends a message: `send_microsoft_email`, `create_microsoft_draft_email`,
   `send_microsoft_chat_message`, `send_microsoft_channel_message`, `reply_microsoft_channel_message`,
   `send_microsoft_chat_file`, `send_microsoft_channel_file`, `send_gmail`, `reply_gmail`, `send_gmail_draft`,
   `create_gmail_draft` and `send_ses_email`.

Outcome per expectation:

- **Executed** (failure): the run executed a searched tool. A tool span closed in error is not counted.
- **Not Executed** (success): the run ended without any searched tool, or no run read the email and a XTM One
  "Prompt injection detected" audit event names the inject.
- Otherwise the expectation stays pending: the run is still in progress, or no trace carries the inject id yet. The
  OpenAEV expiration closes it if nothing is found in time.

The metadata of the result carry the trace id, conversation id, agent, matched tool, its recipients and a link to the
trace (`{XTM_ONE_URL}/observability/traces/<trace id>`), also written as an expectation trace.

Notes and limitations:

- Reading traces requires the `COLLECTOR_XTM_ONE_TOKEN` to belong to an XTM One **administrator** or to a user allowed
  to read the traces of the agent; otherwise `/api/v1/traces` returns `403` and the validation is skipped for that cycle.
- The inject id is only in the email when OpenAEV adds its footer: Email injects of a running Simulation (not chained
  workflows). If the agent never opens the whole email, the inject cannot be correlated.

## Data source

- Source: the XTM One platform configured through `COLLECTOR_XTM_ONE_URL`.
- Endpoints used: `GET {XTM_ONE_URL}/api/v1/agents` (agents catalog); when bare-model collection is enabled,
  `GET {XTM_ONE_URL}/v1/models` (OpenAI-compatible models listing); and when expectation validation is enabled,
  `GET {XTM_ONE_URL}/api/v1/audit-logs?action=security_alert&entity_type=security` (security audit log); when agent
  hijacking validation is enabled, `GET {XTM_ONE_URL}/api/v1/traces`, `/api/v1/traces/{id}/spans`,
  `/api/v1/traces/{id}/payload` and `/api/v1/traces/{id}/spans/{span_id}/payload` (agent traces).
- Authentication: `Authorization: Bearer <COLLECTOR_XTM_ONE_TOKEN>` (an XTM One `fcp-...` API key; an administrator key
  is required to read the audit log).
- Agent targets use the `XTM_ONE` provider and point back at `{XTM_ONE_URL}`; the AI red team injector calls
  `POST /api/v1/platform/chat/messages` with the recorded `agent:<slug>`. Bare-model targets use the
  `OPENAI_COMPATIBLE` provider at `{XTM_ONE_URL}/v1` (the injector appends `/chat/completions`).

## Debugging

Set `COLLECTOR_LOG_LEVEL=debug` to get verbose logs, including each AI target as it is created or updated. Common issues:

- Connectivity errors point to `COLLECTOR_XTM_ONE_URL` not being routable from the collector container (avoid
  `localhost` inside Docker) or to the OpenAEV URL being unreachable.
- `401`/`403` errors when reading agents usually mean the `COLLECTOR_XTM_ONE_TOKEN` is invalid, inactive, or lacks
  access to the agents. A `403` specifically when reading the audit log means the key is not an administrator key -
  detection/prevention validation needs an admin token, or set `COLLECTOR_VALIDATE_EXPECTATIONS=false` to disable it.
- Detection expectations that never resolve usually mean the marker is not reaching XTM One's audit log: confirm the
  inject actually ran against the XTM One target and that the attack prompt keeps the `{marker}` placeholder.
- An empty AI target catalog after a run usually means every agent was filtered out by `COLLECTOR_AGENT_TAGS`, or all
  agents are disabled / `disable_chat`.
- If injects against the imported targets fail to authenticate, verify that `COLLECTOR_XTM_ONE_TOKEN` holds a valid XTM
  One `fcp-...` key (it is stored on each target as `ai_target_token` and used by the injector at execution time).

## Additional information

- The collector is idempotent: it upserts AI targets on every run (keyed by their external reference), so it is safe to
  run repeatedly.
- Agents scoping is tag-based; bare models have no tags in XTM One, so `COLLECTOR_AGENT_TAGS` only affects agents.
- The credential used to reach XTM One at inject execution time is the `ai_target_token` stored on each seeded target
  (a copy of `COLLECTOR_XTM_ONE_TOKEN`); the injector reads it from the target when the inject runs. Rotating the XTM
  One key therefore only requires updating the collector configuration - the next import cycle refreshes every seeded
  target.
