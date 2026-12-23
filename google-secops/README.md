# OpenAEV Google SecOps Collector

Answers OpenAEV **Detection** expectations from Google SecOps (Chronicle) detections: rule detections (custom, curated, composite) and alerts other tools forward into Google SecOps.

Status: in progress. This version scaffolds the collector: it starts, registers with OpenAEV, and runs an empty cycle. Searches and matching come in the next changes.

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `OPENAEV_URL` | yes | | OpenAEV platform URL |
| `OPENAEV_TOKEN` | yes | | OpenAEV token |
| `COLLECTOR_ID` | yes | | Unique id of this collector instance, e.g. `google-secops--<uuid>` |
| `COLLECTOR_NAME` | no | `Google SecOps` | Name shown in OpenAEV |
| `COLLECTOR_PERIOD` | no | `PT2M` | Time between two cycles (ISO 8601) |
| `COLLECTOR_LOG_LEVEL` | no | `error` | `debug`, `info`, `warning`, `error` or `critical` |
| `GOOGLE_SECOPS_PROJECT_ID` | yes | | Google Cloud project (number or id) of the instance |
| `GOOGLE_SECOPS_CUSTOMER_ID` | yes | | Google SecOps instance id |
| `GOOGLE_SECOPS_REGION` | no | `us` | Region of the instance |
| `GOOGLE_SECOPS_CONSOLE_URL` | yes | | Console URL, for links back to detections |
| `GOOGLE_SECOPS_SERVICE_ACCOUNT_KEY` | one of the two | | Service account key (JSON), never logged |
| `GOOGLE_SECOPS_IMPERSONATE_SERVICE_ACCOUNT` | one of the two | | Service account to impersonate with the ambient Google credentials |
| `GOOGLE_SECOPS_TIME_WINDOW` | no | `PT1H` | Margin around an attack's dates when matching on IP address or host |
| `GOOGLE_SECOPS_DETECTION_WAIT` | no | `PT2H` | Wait before an expectation with no detection is marked Not Detected |
| `GOOGLE_SECOPS_EXPECTATION_BATCH_SIZE` | no | `50` | Expectations searched together in one search |
| `GOOGLE_SECOPS_MAX_SEARCHES_PER_CYCLE` | no | `20` | Searches per cycle, to stay within the instance's quota |

Settings are read from `.env`, then `config.yml`, then the environment (see `.env.sample` and `config.yml.sample`).

## Run

```bash
poetry install
poetry run GoogleSecOpsCollector
```

```bash
docker build -t openaev/collector-google-secops .
docker run --env-file .env openaev/collector-google-secops
```

## Tests

```bash
poetry install --with test
poetry run pytest
```
