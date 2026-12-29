# Contributing to the template collector

The template is the starting point for new OpenAEV collectors. It is not deployed
anywhere: its image is built and tested by CI but never published.

This guide is for working on the template itself: its generic collector code, its
placeholder source, its tests and its documentation.

- To **create a new collector** from the template, follow
  [Creating a new collector](../CONTRIBUTING.md#creating-a-new-collector) in the
  repository's contributing guide.
- For **titles, labels and signed commits**, follow the
  [repository conventions](../CONTRIBUTING.md#commit-pull-request--issue-conventions).

## Setup

You need Python 3.14+ and Poetry 2.3.2+.

```shell
cd template
poetry install --with dev,test
```

The template has two dependency groups and no extras:

| Group  | Contents                                                     |
|--------|--------------------------------------------------------------|
| `dev`  | black, isort, flake8, mypy, ruff, pre-commit, pip-audit      |
| `test` | pytest, polyfactory                                          |

`pyoaev` is pinned to a released version in `pyproject.toml`.

`poetry install` writes a `poetry.lock` file. The repository's `.gitignore` excludes
it, so do not commit it. The Docker build does not use it either: it resolves the
dependencies from `pyproject.toml`.

### Developing against a local client-python

To use a local checkout of [client-python](https://github.com/OpenAEV-Platform/client-python)
(`pyoaev`), clone it next to the collectors repository:

```
parent-directory/
├── client-python/
└── collectors/
    └── template/
```

Then, from `template/`, replace the released package with the checkout:

```shell
poetry run pip install -e ../../client-python --force-reinstall
```

- pip then warns that the template requires the pinned `pyoaev` version. That is
  expected.
- Changes in `client-python` are used immediately, without reinstalling.
- `poetry install` puts the pinned release back. Run the `pip install -e` command
  again after each `poetry install`.

## Running the template

1. Configure it. The collector reads its settings from **one** of these sources: the
   first one it finds is used, and the others are ignored.
   1. `src/.env`
   2. `src/config.yml`
   3. Environment variables

   For example, copy `config.yml.sample` to `src/config.yml` and fill in the OpenAEV
   URL, an admin token and a collector ID (a UUIDv4).
2. Run it:
   ```shell
   poetry run python -m src
   # or
   poetry run TemplateCollector
   ```

> [!WARNING]
> The placeholder source returns random data and marks expectations as detected or
> prevented at random. The collector still writes these results to the pending
> expectations of the platform it connects to. Run it against a test platform only.

## Code organization

The template separates a **generic collector**, meant to be reused as is, from a
**source**, which a new collector replaces with the code for its own tool.

```
src/
├── __main__.py                 # Entry point: imports main() from template_collector.py
├── template_collector.py       # Builds the Source and starts a BaseCollector
├── source/                     # Placeholder source, replaced by each new collector
│   ├── template_data_fetcher.py    # Data fetcher (DataFetcherProtocol)
│   ├── template_source_data.py     # Source data (SourceDataProtocol)
│   └── template_signatures.py      # SUPPORTED_SIGNATURES
├── collector/                  # Generic collector, shared by every collector built from the template
│   ├── collector.py            # BaseCollector (a pyoaev CollectorDaemon)
│   ├── engines/basic.py        # BasicCollectorEngine: fetches, matches and uploads
│   ├── helpers/                # Shared helpers for collectors (empty for now)
│   ├── internals/              # ResilientUploader, and the expectation and trace uploaders
│   ├── models/                 # Source, SourceHandler, OAEVData, TraceData, exceptions
│   ├── protocols/              # Protocols for the data fetcher, source data, source handler and engine
│   └── types/                  # Type aliases (SourceConfig, ExpectationsList, ...)
├── models/settings/            # Settings (pydantic-settings)
│   ├── base_settings.py        # ConfigBaseSettings: base class of the settings models
│   ├── config_loader.py        # ConfigLoader: reads src/.env, src/config.yml or the environment
│   ├── collector_configs.py    # openaev.* and collector.* settings
│   └── source_configs.py       # source.* settings, passed to the data fetcher
├── img/template-logo.png       # Collector icon
└── py.typed                    # Marks the package as typed
```

How the pieces fit:

1. `template_collector.py` builds a `Source` from the data fetcher, the source data
   model and the supported signatures. It passes that `Source` to `BaseCollector`.
2. `BaseCollector` loads the settings, registers the collector with OpenAEV and
   creates the engine. The default engine is `BasicCollectorEngine`, and the default
   `SourceHandler` connects the engine to the source.
3. On each cycle, the engine:
   1. fetches the pending expectations;
   2. calls the data fetcher;
   3. matches each item against each expectation's signatures with pyoaev's detection
      helper;
   4. uploads the results, then the traces.
4. Uploads go through `ResilientUploader`. It sends one bulk request and, if that
   fails, falls back to one request per item.

`BaseCollector` also accepts `source_handler_model` and `engine_model`, for collectors
that need a custom source handler or engine. Both must follow the protocols in
`src/collector/protocols/`.

The tests mirror this layout:
- `tests/collector/` covers the generic collector.
- `tests/test_template_collector.py` covers the entry point.

## Tests and checks

From `template/`:

```shell
poetry run pytest
```

CI runs the same tests with coverage through the repository's test script. To run it
exactly as CI does, from the repository root:

```shell
./run_test.sh template
```

CI also checks the formatting of the whole repository. Run these checks **from the
repository root**: isort sorts the template's imports differently when it runs from
inside `template/`.

```shell
isort --profile black --check template
black --check template
flake8 --ignore=E,W template
```

To fix the formatting, run `isort --profile black template` and `black template`.
The tools are installed in the template's Poetry environment. To run them from the
repository root, prefix each command with `poetry --project template run`, for
example `poetry --project template run black --check template`.

`mypy` and `ruff` are configured in `pyproject.toml`, but CI does not run them, and
they currently report errors on the template. Don't add new ones in the code you
change.

## Building the Docker image

The template image is not published, so build it locally:

```shell
docker build -t collector-template:dev .
docker run --rm --env-file .env collector-template:dev
```

Create the `.env` file from `.env.sample`. `docker-compose.yml` references the
`openaev/collector-template:rolling` image, which does not exist, so use
`docker run` with the local image instead.

### Using a specific client-python version

The `PYOAEV_GIT_REF_OVERRIDE` build argument installs `pyoaev` from the
client-python Git repository instead of the version pinned in `pyproject.toml`. It
accepts a branch, a tag or a commit. Use it to try a client-python fix that is not
released yet, or to check the template against another release:

```shell
docker build -t collector-template:dev --build-arg PYOAEV_GIT_REF_OVERRIDE=3.261126.1 .
```

This only changes that image. The pinned version in `pyproject.toml` stays as it is.

## Changing the template

- **Generic collector (`src/collector/`)**
  - Collectors created from the template copy this code. A change here only reaches
    collectors created afterwards; existing collectors keep their own copy.
  - Keep this code independent of any particular tool.
  - Add tests under `tests/collector/`.
- **Placeholder source (`src/source/`, `src/template_collector.py`)**
  - Keep it minimal and runnable: it shows new collectors what to implement.
- **Settings**
  - A setting added to `src/models/settings/source_configs.py` is read as
    `source.<name>` in `config.yml` and as `SOURCE_<NAME>` from the environment.
  - Add it to `config.yml.sample`, `.env.sample`, the `environment` list of
    `docker-compose.yml` and the configuration table in `README.md`.
  - Keep `expectation_batch_size`: the engine uses it.
- **Documentation**
  - `README.md` is for people building a collector from the template.
  - This file is for people changing the template.
  - Update both when a change affects them.

## Submitting a change

Create a branch named after the change type and the issue:

```shell
git switch -c fix/1234-short-description
```

Run the tests and the formatting checks, then open a pull request. Its title follows
the [repository conventions](../CONTRIBUTING.md#commit-pull-request--issue-conventions),
for example `fix(template): handle empty source data (#1234)`. Every pull request
must be linked to an issue, and every commit must be signed.
