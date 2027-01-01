# Contributing

Thank you for considering making a contribution to this project. Any contribution
that helps us improve is valuable and much appreciated.

Do not hesitate to reach out by [email](mailto:contact@filigran.io) or on our
[Slack channel](https://community.filigran.io).

## How can you contribute?

Many contributions don't imply coding. Contributions can range from a suggestion
for improving documentation, requesting a new feature, reporting a bug, to
developing features or fixing bugs yourself.

* To report a bug or request a feature, open an issue using the provided
  templates.
* You can look through opened issues and help triage them (ask for more
  information, suggest workarounds, suggest labels, etc.).
* If you are interested in contributing code, fork the repository, create a
  branch, and open a pull request.

## Creating a new collector

Start from the [collector template](template/README.md). It gives every collector
the same structure:

- a **generic collector**, reused as is, which fetches the expectations from
  OpenAEV, matches them and uploads the results and traces;
- a **source**, which you write for your security tool.

For a typical collector, you only write the source and adjust the settings.

### 1. Copy the template

Copy only the template's tracked files, so that no local environment or
configuration comes along:

```shell
mkdir my-tool
git archive HEAD:template | tar -x -C my-tool
```

Choose the directory name carefully:
- CI builds, tests and publishes every top-level directory that has a
  `pyproject.toml`.
- The published image is named `openaev/collector-<directory>`.

### 2. Write the source

Replace the placeholder files in `src/source/` with your own. You need three things:

| File (template name)       | What it provides                                                                 |
|----------------------------|----------------------------------------------------------------------------------|
| `template_data_fetcher.py` | A data fetcher: `__init__(source_config)` and `fetch_data()`, which queries your tool and returns a list of source data. |
| `template_source_data.py`  | A source data class for one alert or event: `to_oaev_data()`, `to_traces_data()`, `is_detected()`, `is_prevented()` and `__str__()`. |
| `template_signatures.py`   | `SUPPORTED_SIGNATURES`: the signature types your tool can match, such as `parent_process_name` or `start_date`. |

The protocols these must follow are in `src/collector/protocols/`.
- `to_oaev_data()` returns the alert's values keyed by signature type.
- `to_traces_data()` returns the alert's name, link and date, which become the
  trace shown in OpenAEV.

### 3. Wire the collector

1. Rename `src/template_collector.py` to `src/<tool>_collector.py`.
2. In it, give `BaseCollector` your collector's name, and build the `Source` from
   your three elements.
3. Update the import in `src/__main__.py`.

### 4. Add your settings

Add your tool's settings, such as its URL and API key, to
`src/models/settings/source_configs.py`.
- Each one is read as `source.<name>` in `config.yml` and as `SOURCE_<NAME>` from the
  environment.
- The data fetcher receives them as `source_config`.
- Keep `expectation_batch_size`.
- List every setting in `config.yml.sample`, `.env.sample`, the `environment`
  section of `docker-compose.yml` and the configuration table of `README.md`.

### 5. Replace the template's names

| File                                       | What to change                                                     |
|--------------------------------------------|--------------------------------------------------------------------|
| `pyproject.toml`                           | `name`, `description`, the URLs, the script name (`TemplateCollector`), `icon-path` |
| `manifest-metadata.json`                   | Every field: title, slug, descriptions, `source_code`, `container_image`, ... |
| `docker-compose.yml`                       | The service name and the image                                     |
| `config.yml.sample`, `.env.sample`         | The collector name and the example settings                        |
| `src/models/settings/config_loader.py`     | The default collector ID (`template--...`)                         |
| `src/models/settings/collector_configs.py` | The default icon path                                              |
| `src/img/template-logo.png`                | Your tool's logo, under a new name                                 |
| `README.md`                                | Rewrite it for your collector: settings, behavior, troubleshooting  |
| `CONTRIBUTING.md`                          | Rewrite it for your collector, or remove it                        |
| `tests/test_template_collector.py`         | Rename it, and test your collector's entry point                   |

To find what is left:

```shell
grep -rni template my-tool --exclude-dir=.venv
```

### 6. Test it

- Keep the tests under `tests/collector/` passing: they cover the generic collector.
- Add tests for your source.
- Then run the collector against a test OpenAEV platform. See the next section for
  the commands.

### 7. Register it in the OpenAEV catalog

OpenAEV deploys collectors from its catalog,
[`catalog-integrators.json`](https://github.com/OpenAEV-Platform/openaev/blob/main/openaev-api/src/main/resources/catalog/catalog-integrators.json)
in the openaev repository.
- CI checks that each collector's settings match its catalog entry, which it finds
  through the `slug` in `manifest-metadata.json`.
- A collector with no entry fails that check, so add the entry in openaev and merge
  it before the collector.

## Working on a collector

Each collector has its own Poetry environment. You need Python 3.14+ and
Poetry 2.3.2+.

```shell
cd my-tool
poetry install --with dev,test
poetry run pytest
```

Some collectors have no `test` group: use `poetry install --with dev` for those.

To run a collector, copy its `config.yml.sample` to `src/config.yml`, or set its
environment variables, then run:

```shell
poetry run python -m src
```

### Tests and formatting, as in CI

From the repository root:

```shell
./run_test.sh my-tool                  # the collector's tests, as CI runs them
isort --profile black --check my-tool  # import order
black --check my-tool                  # formatting
flake8 --ignore=E,W my-tool            # lint
```

Run the formatting checks from the repository root, because CI runs them there.
To fix the formatting, run `isort --profile black my-tool` and `black my-tool`.

### Using an unreleased pyoaev

Collectors pin a released `pyoaev` in their `pyproject.toml`. To work against a
local checkout of [client-python](https://github.com/OpenAEV-Platform/client-python):

1. Clone it next to this repository, as `client-python`.
2. From the collector's directory, replace the released package with the checkout:
   ```shell
   poetry run pip install -e ../../client-python --force-reinstall
   ```

A later `poetry install` puts the pinned release back, so run the command again after
it.

To build an image with a specific client-python branch, tag or commit, pass the
`PYOAEV_GIT_REF_OVERRIDE` build argument:

```shell
docker build -t collector:test --build-arg PYOAEV_GIT_REF_OVERRIDE=<branch, tag or commit> .
```

This works for collectors whose Dockerfile declares that argument, such as the
template's.

`poetry install` creates a `poetry.lock` file. The repository's `.gitignore`
excludes these files, so do not commit them.

### Submitting the change

Create a branch named after the change type and the issue, for example
`git switch -c feat/1234-my-tool-collector`. Then open a pull request that follows
the conventions below.

<!-- filigran-conventions:start -->
## Commit, pull request & issue conventions

To keep the backlog consistent and searchable across all Filigran projects, this
repository follows a shared title and label convention. The full taxonomy lives
in [`.github/LABELS.md`](.github/LABELS.md). In short:

* **Titles** — All commit, pull request and issue titles follow the
  [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)
  specification with a GitHub issue reference. PR title format (enforced by CI):
  ```
  type(scope?)!?: description (#123)
  ```
  - **type**: one of `feat`, `fix`, `chore`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `revert`
  - **scope**: optional — use the collector name or affected area (e.g. `crowdstrike`)
  - **description**: must start with a lowercase letter, no trailing period; preserve acronyms and proper nouns
  - **`(#123)`**: required — the linked issue number at the end
  - Examples: `feat(crowdstrike): add endpoint security import (#42)`, `fix: resolve config loading issue (#99)`

* **No more bracket prefixes** — The old `[backend]` / `[frontend]` /
  `[component]` prefixes are **discontinued**; use a Conventional Commits scope
  instead (e.g. `fix(backend): ...`).

* **GitHub reference** — Pull request titles **must** end with the related issue
  reference, e.g. `(#1234)` (the PR title becomes the squash-merge commit). Every
  pull request must be linked to an issue. Enforcement is preventive and applied
  at the organization level; **Renovate** pull requests are exempt.

* **Signed commits** — All commits must be signed. See the
  [GitHub documentation on signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).

* **Labels** — Every **issue** carries one primary type label matching its title
  prefix (`feature` for `feat:`, `bug` for `fix:`, `documentation` for `docs:`)
  plus optional area labels, and its GitHub **Type** (Feature / Bug / Task) set
  to match. **Pull requests carry a restricted label set** — exactly one
  ownership label (`filigran team` or `community`), optionally `vibe-coded` (an
  AI-assisted change the author reviews first), and the automatic language /
  `dependencies` labels. Type, area/scope and workflow labels are issue-only. Do
  not use the deprecated `enhancement` / `feature request` labels — use
  `feature`. See [`.github/LABELS.md`](.github/LABELS.md) for the shared palette
  ([`.github/labels.yml`](.github/labels.yml)).
<!-- filigran-conventions:end -->

## How can you get in touch for other questions?

If you need support or wish to engage a discussion about the project, feel free
to join us on our [Slack channel](https://community.filigran.io). You can also
send us an [email](mailto:contact@filigran.io).
