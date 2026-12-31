# OpenAEV Microsoft Defender Collector

The Microsoft Defender collector validates OpenAEV detection and prevention expectations against
[Microsoft Defender for Endpoint](https://www.microsoft.com/en-us/security/business/endpoint-security/microsoft-defender-endpoint),
Microsoft's endpoint detection and response (EDR) platform. After OpenAEV agents execute attacks, the collector runs a
Microsoft Graph Advanced Hunting query and correlates the resulting alerts with the related injects to confirm whether
the activity was detected and/or prevented.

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
        A[Microsoft Graph Advanced Hunting]
    end
    C(Microsoft Defender collector)
    E -->|poll unfilled expectations| C
    C -->|run KQL hunting query, last 45 min| A
    A -->|alerts with evidence| C
    C -->|match on process signatures| R
```

On each run, the collector:

1. Fetches the unfilled expectations assigned to this collector from OpenAEV.
2. Runs a Microsoft Graph Advanced Hunting (`runHuntingQuery`) KQL query that joins alert evidence with the device
   process tree and keeps only alerts whose process tree contains an `oaev-implant-*` ancestor, looking back 45 minutes.
3. Matches alerts to expectations using these signatures: `parent_process_name` (fuzzy, score 95), `process_name`
   (simple), `command_line` (fuzzy, score 60), `file_name` (fuzzy, score 80), `hostname` (fuzzy, score 80), and
   `ipv4_address` / `ipv6_address` (fuzzy, score 80). Values are compared in lowercase because the query lowercases file
   names.
4. Updates each matched expectation:
   - DETECTION: marked `Detected` when a matching alert is found, otherwise left pending until the platform expires it.
   - PREVENTION: marked `Prevented` when an alert evidence that itself matches the expectation has a `detectionStatus`
     or `remediationStatus` of `prevented`, `blocked` or `remediated`, otherwise `Not Prevented`. The alert triage
     status (`new`, `inProgress`, `resolved`) is never used: an alert Defender only detected stays `Not Prevented` once
     an analyst or an automated investigation handles it. A blocked status is not always enough: Defender can block the
     implant after the payload ended. OpenAEV reads the result of the main command on the agent, and shows
     `Not Prevented` with its reason when that command ran to completion.
5. Creates an expectation trace for each match, including the alert title and a direct link to the alert in the Defender
   portal (`https://security.microsoft.com/alerts/<AlertId>`).

The collector never writes a miss: an expectation with no matching alert stays pending, so a late alert can still be
credited, until the platform expires it.

## Required permissions and API endpoints

- Required permission: an Entra ID (Azure AD) application with the Microsoft Graph **`SecurityAlert.Read.All`**
  application permission, with admin consent granted.
- Optional permission: **`ThreatHunting.Read.All`** (application, admin consent) enables the drill-down below; without
  it the drill-down is skipped (one warning per fetch) and matching works on the alert evidences alone.
- API endpoints used:
  - `POST https://login.microsoftonline.com/<tenant_id>/oauth2/v2.0/token` (OAuth2 client-credentials authentication)
  - `GET /security/alerts_v2` (Microsoft Graph Security Alerts v2)
  - `POST /security/runHuntingQuery` (advanced hunting drill-down, only for alerts whose process evidences name a child
    tool and no implant, alerts with device evidence only such as custom detections, or antivirus alerts with no
    prevented evidence)
- Reference: [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference) and
  [alerts v2](https://learn.microsoft.com/en-us/graph/api/resources/security-alert).

## Debugging

Set `COLLECTOR_LOG_LEVEL=debug` to get verbose logs, including expectation polling, the number of alerts returned by the
graph query, and the matching decisions. A common cause of "nothing detected" is a missing admin consent on `SecurityAlert.Read.All` or a wrong tenant ID / client secret.

## Additional information

- The collector only reads recent activity (a 45-minute sliding window); it is designed to validate expectations shortly
  after an inject runs, not to back-fill historical data.
- Only `File` and `Process` evidence types are considered when correlating alerts with the implant process tree.
- Process evidences of one alert are chained by device, `processId` / `parentProcessId` and the parent creation time:
  a child tool (`reg.exe`, `cmd.exe`) whose ancestor is the implant matches the implant's `parent_process_name`. A file
  evidence whose name or path contains the implant name counts as a process-name hit. When an alert carries only
  child-tool process evidence, the collector reads its ancestry with one advanced hunting query on `DeviceProcessEvents`
  (same device and process id, a 4-minute window around the process creation, at most 50 queries per fetch). A failed
  drill-down postpones the expectations to the next cycle, never a "Not Detected" verdict. Hostname and IP addresses
  alone never match.
- An alert with device evidence only (a custom detection rule maps device, user or mailbox entities, never a process)
  is drilled down by device and time: one advanced hunting query on `DeviceProcessEvents` for its `mdeDeviceId`, in its
  `firstActivityDateTime` .. `lastActivityDateTime` window widened by 2 minutes on each side (at most the 6 hours before
  the last activity). The query reduces the file, parent and grandparent columns to one row per OpenAEV implant name,
  ordered by that implant's latest activity, and keeps at most 500 names (a cap reached is logged with the alert id).
  The implant name of the expected inject must be in those rows: the host and the time alone never match. Identical
  queries run once per fetch and share the 50-query cap.
- Microsoft Graph can serve the evidence of a Defender Antivirus block as `detected` only. When an alert whose
  `detectionSource` is `antivirus` carries no prevented evidence, the collector reads the `Blocked` or `Prevented`
  process and file rows of that alert in the `AlertEvidence` hunting table. Each row counts as one prevented evidence
  and must match the expectation by itself.
- The required Microsoft permissions and endpoints reflect the current implementation. Microsoft may change its API over
  time, so always confirm against the official documentation before deploying.
