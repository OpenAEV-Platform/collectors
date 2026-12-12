# Contribution Guide: Creating a New Collector for OpenAEV

## Overview
A collector connects a security tool (EDR, XDR, SIEM, etc.) to the OpenAEV platform. On a schedule, it:
- fetches the alerts or events the tool raised;
- matches them against the expectations OpenAEV is waiting for;
- reports whether each attack was detected or prevented.

Each collector runs as a standalone service.

Every collector starts from the [collector template](template/README.md), which splits a collector in two:

- the **generic collector** (`src/collector/`), reused as is: scheduling, fetching the expectations, matching, and uploading results and traces;
- the **source** (`src/source/`), written for each tool: how to fetch its data and how to read it.

This guide explains how a collector works. To create one step by step, see [Creating a new collector](CONTRIBUTING.md#creating-a-new-collector).

## Collector Anatomy

### High-Level Workflow

```mermaid
flowchart TD
    A[Admin configures the collector settings] --> B[Admin starts the collector]
    B --> D[Collector registers with OpenAEV]
    D --> F[Processing cycle starts]
    F --> G[Fetch the collector's pending expectations from OpenAEV]
    G --> H{Supported expectations?}
    H -- No --> I[Sleep for the configured period]
    I --> F
    H -- Yes --> K[Fetch alerts/events from the tool]
    K --> L[Match each alert against each expectation's signatures]
    L --> M[Build a detected/prevented result per expectation]
    M --> N[Upload the results to OpenAEV]
    N --> O[Upload a trace for each matched alert]
    O --> I
```

### Component Architecture

```mermaid
graph TB
    subgraph OpenAEV Platform
        OAEV_API[OpenAEV API]
    end

    subgraph Collector Service
        subgraph "Generic collector (src/collector)"
            COLLECTOR[BaseCollector<br><i>pyoaev CollectorDaemon</i>]
            ENGINE[BasicCollectorEngine<br><i>engines/basic.py</i>]
            HANDLER[SourceHandler<br><i>models/source.py</i>]
            UPLOADERS[ExpectationUploader / TraceUploader<br><i>internals/</i>]
        end
        subgraph "Source (src/source, tool-specific)"
            FETCHER[Data fetcher<br><i>DataFetcherProtocol</i>]
            DATA[Source data<br><i>SourceDataProtocol</i>]
            SIGS[SUPPORTED_SIGNATURES]
        end
        SETTINGS[ConfigLoader<br><i>models/settings</i>]
    end

    subgraph Security Tool
        TOOL_API[Security Tool API]
    end

    COLLECTOR --> SETTINGS
    COLLECTOR --> ENGINE
    ENGINE --> HANDLER
    ENGINE --> UPLOADERS
    HANDLER --> FETCHER
    HANDLER --> DATA
    ENGINE --> SIGS
    FETCHER --> TOOL_API
    FETCHER --> DATA

    COLLECTOR <--> OAEV_API
    ENGINE --> OAEV_API
    UPLOADERS --> OAEV_API
```

- **`BaseCollector`** loads the settings, registers the collector with OpenAEV and runs the engine every period.
- **`BasicCollectorEngine`** runs a processing cycle:
  1. it fetches the expectations and keeps the types it supports;
  2. it optionally splits them into batches;
  3. it calls the source and matches the data with pyoaev's `OpenAEVDetectionHelper`;
  4. it uploads the results, then the traces.
- **`SourceHandler`** is the interface between the engine and the source. `BaseCollector` accepts a custom one (`source_handler_model`), or a custom engine (`engine_model`), for collectors that need different matching or processing.
- **`ExpectationUploader` / `TraceUploader`** extend `ResilientUploader`. Each sends one bulk request and, if that fails, falls back to one request per item.
- The **source** is the only part a typical collector writes:
  - the data fetcher queries the tool;
  - the source data class reads one alert;
  - `SUPPORTED_SIGNATURES` lists the signature types the tool can match, such as `parent_process_name` or `start_date`.

### Sequence Diagram

```mermaid
sequenceDiagram
    participant BaseCollector
    participant OpenAEV API
    participant Engine as BasicCollectorEngine
    participant Source as SourceHandler + source
    participant Tool API

    Note over BaseCollector: Initialization
    BaseCollector->>OpenAEV API: Register collector

    loop Every <period>
        BaseCollector->>Engine: run_engine()
        Engine->>OpenAEV API: Fetch pending expectations
        Engine->>Engine: Keep supported expectation types (optional batches)

        Engine->>Source: get_source_data(data fetcher)
        Source->>Tool API: fetch_data()
        Tool API-->>Source: Alerts/Events
        Source-->>Engine: List of source data

        loop For each expectation and each alert
            Engine->>Source: to_oaev_data(), match the expectation's signatures
            Engine->>Source: is_detected() / is_prevented()
        end

        Engine->>OpenAEV API: Bulk update expectations (one by one if the bulk call fails)
        Engine->>OpenAEV API: Bulk create traces for matched alerts
    end
```

## Inputs
Collectors require configuration to connect to both OpenAEV and the target security tool. Inputs include:

- **OpenAEV connection**: URL, API token, and a tenant ID on multi-tenant platforms.
- **Collector metadata**: a unique collector ID, a name, the period, the log level, etc.
- **Tool-specific settings** (the `source` section): API URL, credentials, search time window, etc.

The collector reads its settings from **one** of these sources: the first one it finds is used, and the others are ignored.
1. `src/.env`
2. `src/config.yml`
3. Environment variables

Example (`src/config.yml`):
```yaml
openaev:
  url: 'http://localhost:8081'
  token: '<your-openaev-token>'

collector:
  id: '<unique-uuid-v4>'
  name: 'My Tool'
  period: 'PT2M'
  log_level: 'info'

source:
  api_url: 'https://my-tool.example'
  time_window: 'PT1H'
  expectation_batch_size: 50
```

The same settings as environment variables: `OPENAEV_URL`, `COLLECTOR_ID`, `SOURCE_API_URL`, and so on.

## Expected Outputs
Collectors must produce:
- **Results**: for each expectation the collector handled, a detected/prevented verdict (`is_success`) and a result text, sent with the expectations' bulk update.
  - An expectation whose processing failed gets no result. Errors are never uploaded as "Not Detected" or "Not Prevented".
- **Traces**: for each expectation met by a matched alert, a link to that alert in the tool (see below).
- **Logs**: informational, debug and error logs for observability.
- **Processing summaries**: counts of received, supported, processed and valid expectations for each cycle.

## What Are Traces?
A **trace** links an expectation (what should be detected or prevented) to the alert or event in the security tool that met it. Traces are the evidence behind a result and are shown in OpenAEV.

A trace includes:
- Expectation ID
- Collector/source ID
- Alert name
- Alert link (URL to the alert in the tool)
- Date/time (ISO format)

The source provides the alert's part through `to_traces_data()`, which returns a `TraceData` with the alert name, link and date. The generic collector turns it into an `ExpectationTrace` (`src/collector/models/expectations.py`) and uploads it:
```python
class ExpectationTrace(BaseModel):
    inject_expectation_trace_expectation: str  # Expectation ID
    inject_expectation_trace_source_id: str    # Collector/source ID
    inject_expectation_trace_alert_name: str   # Name of matched alert
    inject_expectation_trace_alert_link: str   # Link to alert in tool
    inject_expectation_trace_date: str         # ISO date string
```

## Creating a Collector
Follow [Creating a new collector](CONTRIBUTING.md#creating-a-new-collector) in the contributing guide. In short:

1. Copy the template.
2. Write the source:
   - a data fetcher (`fetch_data()`);
   - a source data class (`to_oaev_data()`, `to_traces_data()`, `is_detected()`, `is_prevented()`);
   - `SUPPORTED_SIGNATURES`.
3. Wire the collector entry point and add your settings.
4. Replace the template's names, then test.

To work on the template itself, see [`template/CONTRIBUTING.md`](template/CONTRIBUTING.md).

## Best Practices
- Always validate and sanitize all inputs.
- Never hardcode secrets in code or config samples.
- Keep functions focused and well-named.
- Follow the repo's linting and formatting requirements: run `isort`, `black` and `flake8` from the repository root.
- Document any new configuration options in the sample files and the README.
- Keep the generic collector (`src/collector/`) unchanged when you can. Put tool-specific logic in the source, or in a custom source handler or engine.
- Use semantic versioning for releases.

For a reference, see the [template](template/) and the collectors built from it.
