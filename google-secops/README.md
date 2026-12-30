# OpenAEV Google SecOps Collector

Answers OpenAEV **Detection** expectations from Google SecOps (Chronicle) detections: rule detections (custom, curated, composite) and alerts other tools forward into Google SecOps.

Prevention expectations are never answered: Google SecOps detects, it does not block.

## How it works

Each cycle, the collector takes the pending Detection expectations, the oldest attacks first, in batches of `GOOGLE_SECOPS_EXPECTATION_BATCH_SIZE`, and runs one Google SecOps detection search per batch (`v1 :search`), at most `GOOGLE_SECOPS_MAX_SEARCHES_PER_CYCLE` per cycle. The batches left wait for the next cycle.

A detection matches an expectation when one of its events carries:

1. the attack's OpenAEV identifier, `oaev-implant-<inject>-agent-<agent>`, whole, in a process path or command line; or
2. without any OpenAEV identifier, the attack's source or target IP address or its target host, at an event time between the attack's start minus `GOOGLE_SECOPS_TIME_WINDOW` and its end plus that margin.

A detection carrying another attack's identifier never matches on address or host.

| Outcome | When |
|---|---|
| Detected | A detection matches. One trace per detection: the rule name, the detection's time, a link to the alert, and what matched. |
| Not Detected | The search was complete, nothing matched, and the attack ended more than `GOOGLE_SECOPS_DETECTION_WAIT` ago. |
| Pending | Otherwise, and whenever a search fails, is refused, is rate-limited or returns fewer rows than announced: a failed look is never a miss. The log says why. |

## Access

The collector signs in with a service account: its key (`GOOGLE_SECOPS_SERVICE_ACCOUNT_KEY`), or by impersonating it (`GOOGLE_SECOPS_IMPERSONATE_SERVICE_ACCOUNT`) with the credentials of the environment it runs in. It only reads.

Google's IAM documentation lists the search permission in the Chronicle API Viewer role (`roles/chronicle.viewer`). Before its first cycle, the collector checks its access with a one-minute search and logs the permission Google SecOps reports as missing; it writes no result until the check passes.

Google SecOps records the collector's searches in its Data Access audit logs once they are enabled for the Chronicle API.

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
