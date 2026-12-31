# OpenAEV Microsoft Defender Collector

The Microsoft Defender collector validates OpenAEV detection and prevention expectations against
[Microsoft Defender for Endpoint](https://www.microsoft.com/en-us/security/business/endpoint-security/microsoft-defender-endpoint),
Microsoft's endpoint detection and response (EDR) platform. After OpenAEV agents execute attacks, the collector reads the
Defender alerts through Microsoft Graph and correlates them with the related injects to confirm whether the activity was
detected and/or prevented.

## Table of Contents

- [OpenAEV Microsoft Defender Collector](#openaev-microsoft-defender-collector)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
    - [OpenAEV environment variables](#openaev-environment-variables)
    - [Base collector environment variables](#base-collector-environment-variables)
    - [Microsoft Defender collector environment variables](#microsoft-defender-collector-environment-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
    - [How an alert is attributed to an inject](#how-an-alert-is-attributed-to-an-inject)
    - [Advanced hunting usage](#advanced-hunting-usage)
  - [Required permissions and API endpoints](#required-permissions-and-api-endpoints)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

OpenAEV (Breach and Attack Simulation) raises "expectations" each time it executes an inject (a simulated attack) on an
endpoint: a DETECTION expectation (the security product should raise an alert) and/or a PREVENTION expectation (the
security product should block the action). This collector connects to Microsoft Defender for Endpoint through the
Microsoft Graph API, registers a `SecurityPlatform` of type `EDR`, and periodically reconciles those expectations with
the alerts produced by Defender, marking each matched expectation as detected and prevented/not prevented and
attaching a trace that links back to the originating Defender alert.

## Requirements

- OpenAEV Platform >= 1.19.0
- A Microsoft Defender for Endpoint subscription onboarded to the Microsoft 365 Defender portal
- An Entra ID (Azure AD) application registration with the Microsoft Graph `SecurityAlert.Read.All` application
  permission (admin consent granted), and its tenant ID, client ID, and client secret
- For a manual (non-Docker) deployment: Python >= 3.14 and [Poetry](https://python-poetry.org/) >= 2.1

## Configuration variables

The collector is configured either through environment variables (recommended, read from `docker-compose.yml` / the
`.env` file for a Docker deployment) or through a `config.yml` file (for a manual deployment). Copy the provided
`.env.sample` / `config.yml.sample` and fill in the values flagged with `ChangeMe`.

### OpenAEV environment variables

| Parameter         | config.yml          | Docker environment variable | Mandatory | Description                                                                              |
|-------------------|---------------------|-----------------------------|-----------|------------------------------------------------------------------------------------------|
| OpenAEV URL       | `openaev.url`       | `OPENAEV_URL`               | Yes       | The URL of the OpenAEV platform. Must be reachable from where the collector runs.        |
| OpenAEV Token     | `openaev.token`     | `OPENAEV_TOKEN`             | Yes       | The administrator token of the OpenAEV platform.                                         |
| OpenAEV Tenant ID | `openaev.tenant_id` | `OPENAEV_TENANT_ID`         | No        | Tenant identifier for multi-tenant deployments. When set, it must be a valid UUID.       |

### Base collector environment variables

| Parameter        | config.yml            | Docker environment variable | Default            | Mandatory | Description                                                                                  |
|------------------|-----------------------|-----------------------------|--------------------|-----------|----------------------------------------------------------------------------------------------|
| Collector ID     | `collector.id`        | `COLLECTOR_ID`              | /                  | Yes       | A unique `UUIDv4` identifier for this collector instance.                                     |
| Collector Name   | `collector.name`      | `COLLECTOR_NAME`            | Microsoft Defender | No        | The name of the collector as shown in OpenAEV.                                                |
| Collector Period | `collector.period`    | `COLLECTOR_PERIOD`          | PT2M               | No        | Interval between two runs, as an ISO 8601 duration (e.g. `PT2M` = 2 minutes).                  |
| Log Level        | `collector.log_level` | `COLLECTOR_LOG_LEVEL`       | error              | No        | Verbosity of the logs. One of `debug`, `info`, `warn`, `error`.                               |
| Platform         | `collector.platform`  | `COLLECTOR_PLATFORM`        | EDR                | No        | The `SecurityPlatform` type registered in OpenAEV. One of `EDR`, `XDR`, `SIEM`, `SOAR`, `NDR`, `ISPM`. |

### Microsoft Defender collector environment variables

| Parameter     | config.yml                                   | Docker environment variable                  | Default | Mandatory | Description                                                          |
|---------------|----------------------------------------------|----------------------------------------------|---------|-----------|---------------------------------------------------------------------|
| Tenant ID     | `source.tenant_id`     | `SOURCE_TENANT_ID`     | /       | Yes       | The Entra ID (Azure AD) tenant ID of the Defender application.      |
| Client ID     | `source.client_id`     | `SOURCE_CLIENT_ID`     | /       | Yes       | The Entra ID application (client) ID.                               |
| Client Secret | `source.client_secret` | `SOURCE_CLIENT_SECRET` | /       | Yes       | The Entra ID application client secret.                             |
| Use certificate auth | `source.use_certificate_auth` | `SOURCE_USE_CERTIFICATE_AUTH` | False       | No       | Whether to authenticate using a client certificate instead of a client secret.        |
| Client certificate data | `source.client_cert_data` | `SOURCE_CLIENT_CERT_DATA` | / | No | Content of the client certificate (mandatory if certificate auth is used).
| Client certificate thumbprint | `source.client_cert_thumbprint` | `SOURCE_CLIENT_CERT_THUMBPRINT` | / | No | Thumbprint of the client certificate (mandatory if certificate auth is used).
| Base url | `source.base_url` | `SOURCE_BASE_URL` | https://graph.microsoft.com/v1.0 | No | Base url for the Microsoft Graph API
| Filter service source | `source.filter_service_source` | `SOURCE_FILTER_SERVICE_SOURCE` | microsoftDefenderForEndpoint | No | Value used to filter Microsoft Graph security alerts down to Defender for Endpoint alerts
| Rate limit requests per minute | `source.rate_limit_requests_per_minute` | `SOURCE_RATE_LIMIT_REQUESTS_PER_MINUTE` | 150 | No | Maximum number of Microsoft Graph API requests issued per minute (must be >= 1)
| Max fetch retries | `source.max_fetch_retries` | `SOURCE_MAX_FETCH_RETRIES` | 5 | No | Maximum number of retries when fetching data from Microsoft Graph fails transiently
| Retry window | `source.retry_window` | `SOURCE_RETRY_WINDOW` | PT20M | No | Time after the recorded end date after which a processing error is logged as left to the platform expiration (ISO 8601 format) - if the end date is not available, the start date is used with a factor 1.5 on the retry window (until the end date is available). Unmatched expectations stay pending until the platform expires them

## Deployment

### Docker Deployment

Build the Docker image (or use the published `openaev/collector-microsoft-defender` image):

```shell
docker build . -t openaev/collector-microsoft-defender:latest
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
- Copy `config.yml.sample` to `config.yml`
- Update configuration values or set environment variables

3. **Run the Collector**:
   ```bash
   # Using Poetry
   poetry run python -m src
   
   # Or 
   poetry run MicrosoftDefenderCollector

   # Or direct execution after installing the project and activating the virtual environment:
   MicrosoftDefenderCollector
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

> Note (Windows hosts): the Microsoft Graph SDK for Python is a large package and the initial install may take a few
> minutes. If you hit a `Could not install packages due to an OSError`, enable long paths (see
> [Enable Long Paths in Windows](https://learn.microsoft.com/en-us/windows/win32/fileio/maximum-file-path-limitation?tabs=powershell#enable-long-paths-in-windows-10-version-1607-and-later)).

## Usage

Once started, the collector registers itself (and its `SecurityPlatform`) in OpenAEV and then runs automatically every
`COLLECTOR_PERIOD`. No manual interaction is required: as soon as injects produce expectations bound to this collector,
they are reconciled on the next run.

## Behavior

```mermaid
flowchart LR
    subgraph OpenAEV
        E[Detection / Prevention expectations]
        R[Updated expectations + traces]
    end
    subgraph Microsoft Defender
        A[Microsoft Graph alerts]
        H[Microsoft Graph advanced hunting]
    end
    C(Microsoft Defender collector)
    E -->|poll unfilled expectations| C
    A -->|alerts with evidence| C
    C <-->|process trees behind the alerts| H
    C -->|match on the implant of each inject| R
```

On each run, the collector:

1. Fetches the unfilled expectations assigned to this collector from OpenAEV.
2. Reads the Defender alerts updated since the oldest of them, then ties each alert to the implants that raised it (see
   [How an alert is attributed to an inject](#how-an-alert-is-attributed-to-an-inject)).
3. Matches alerts to expectations. The name of the implant (`parent_process_name`) is enough on its own. A process name, a
   command line or a file name needs one more signature. Host names and IP addresses count as one signature together: all
   the injects of an endpoint share them, so they never match without a process, a file or a command line.
4. Updates each matched expectation:
   - DETECTION: marked `Detected` when a matching alert is found, otherwise left pending until the platform expires it.
   - PREVENTION: marked `Prevented` when an alert evidence that itself matches the expectation has a `detectionStatus`
     or `remediationStatus` of `prevented`, `blocked` or `remediated`, otherwise `Not Prevented`. The alert triage
     status (`new`, `inProgress`, `resolved`) is never used: an alert Defender only detected stays `Not Prevented` once
     an analyst or an automated investigation handles it. A blocked status is not always enough: Defender can block the
     implant after the payload ended. OpenAEV reads the result of the main command on the agent, and shows
     `Not Prevented` with its reason when that command ran to completion.
5. Creates an expectation trace for each match, with the title of the alert that proves it, a direct link to it in the
   Defender portal, and in the trace metadata the alert id (`event_id`), the reason of the match (`match_reason`) and the
   time of the evidence (`evidence_time`).

The collector never writes a miss: an expectation with no matching alert stays pending, so a late alert can still be
credited, until the platform expires it.

### How an alert is attributed to an inject

An implant is credited when its process tree produced an evidence of the alert, never because it was running on the same
device while the alert was active. The decision is taken for each evidence, not for the alert: one alert can credit several
injects, and an evidence added to an old or resolved alert is judged on its own time and process. Only the last line of
the table is decided on time, within strict limits.

| Evidence of the alert | How the implant is found |
|-----------------------|--------------------------|
| A process or a file named after the implant | Read in the alert itself. |
| Any other process | Its ancestors, in the alert first, then through advanced hunting. A process is identified by its device, its id and its creation time. Each process chain of the alert is read on its own. |
| The device only (custom detection rules) | The event recorded at the exact time of each device row of the alert, then the ancestors of the process that caused it. |
| A service registered by `services.exe` | The command that created or configured a service of that name in the 30 seconds before. |
| An event recorded without any process, or caused through WMI (`wmiprvse.exe`) | No process leads to the implant. The one that ran in the 5 seconds before is credited, only when no other implant ran on the device in the last 2 minutes. |

When several implants are possible and none is tied to the evidence, nobody is credited and the expectations stay pending.

The inject status is not used: an inject in error can have run part of its payload and raised a real alert. An inject that
stopped at its prerequisite check raises no alert, so nothing credits it.

### Advanced hunting usage

- Lookups are grouped, up to 50 per query, and at most 20 queries run in one cycle, the most recent alerts first.
- Answers are kept 30 minutes between cycles, 4 minutes when the event is not available in hunting yet.
- When Microsoft Graph throttles hunting (HTTP 429), a `Retry-After` of at most 30 seconds is waited for once. A longer one
  is respected by the next cycles, which send no hunting query until it is over.
- Throttling, a failure, a missing permission or the query cap never discards the alerts already read: they are matched on
  their own evidence, and the expectations that needed the missing answer stay pending for the next cycle. The log names
  the alerts concerned and counts the queries, the answers reused and the throttled calls.

## Required permissions and API endpoints

- Required permission: an Entra ID (Azure AD) application with the Microsoft Graph **`SecurityAlert.Read.All`**
  application permission, with admin consent granted.
- Recommended permission: **`ThreatHunting.Read.All`** (application, admin consent). Without it the hunting lookups are
  skipped (one warning per cycle) and only an alert whose own evidence names the implant is matched: custom detections,
  service creations and child tools are not.
- API endpoints used:
  - `POST https://login.microsoftonline.com/<tenant_id>/oauth2/v2.0/token` (OAuth2 client-credentials authentication)
  - `GET /security/alerts_v2` (Microsoft Graph Security Alerts v2)
  - `POST /security/runHuntingQuery` (advanced hunting on `AlertEvidence` and the device event tables, only for alerts
    whose own evidence does not name an implant for each process, and for antivirus alerts with no prevented evidence)
- Reference: [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference) and
  [alerts v2](https://learn.microsoft.com/en-us/graph/api/resources/security-alert).

## Debugging

Set `COLLECTOR_LOG_LEVEL=debug` to get verbose logs, including expectation polling, the number of alerts returned by the
graph query, and the matching decisions. A common cause of "nothing detected" is a missing admin consent on `SecurityAlert.Read.All` or a wrong tenant ID / client secret.

## Additional information

- An alert is read whatever its triage status and creation date, as long as it was updated since the oldest pending
  expectation. For an alert active for a long time, the 6 hours before its latest activity are read.
- Microsoft Graph can serve the evidence of a Defender Antivirus block as `detected` only. When an alert whose
  `detectionSource` is `antivirus` carries no prevented evidence, the collector reads the `Blocked` or `Prevented`
  process and file rows of that alert in the `AlertEvidence` hunting table. Each row counts as one prevented evidence
  and must match the expectation by itself, or through its own ancestors when it is a process.
- The required Microsoft permissions and endpoints reflect the current implementation. Microsoft may change its API over
  time, so always confirm against the official documentation before deploying.
