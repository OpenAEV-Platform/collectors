"""Google SecOps settings: required variables, defaults, and secrets kept out of logs."""

from datetime import timedelta

import pytest
from pydantic import ValidationError

from src.models.settings.source_configs import _ConfigLoaderSource

REQUIRED = {
    "GOOGLE_SECOPS_PROJECT_ID": "424430341464",
    "GOOGLE_SECOPS_CUSTOMER_ID": "239a4b6a-a8f6-4819-95d7-5a94557b0cd4",
    "GOOGLE_SECOPS_CONSOLE_URL": "https://example.backstory.chronicle.security",
}


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for name in list(REQUIRED) + [
        "GOOGLE_SECOPS_REGION",
        "GOOGLE_SECOPS_SERVICE_ACCOUNT_KEY",
        "GOOGLE_SECOPS_IMPERSONATE_SERVICE_ACCOUNT",
    ]:
        monkeypatch.delenv(name, raising=False)
    for name, value in REQUIRED.items():
        monkeypatch.setenv(name, value)
    return monkeypatch


def test_defaults(env: pytest.MonkeyPatch) -> None:
    config = _ConfigLoaderSource()
    assert config.project_id == REQUIRED["GOOGLE_SECOPS_PROJECT_ID"]
    assert config.customer_id == REQUIRED["GOOGLE_SECOPS_CUSTOMER_ID"]
    assert config.region == "us"
    assert str(config.console_url).startswith("https://example.backstory")
    assert config.time_window == timedelta(hours=1)
    assert config.detection_wait == timedelta(hours=2)
    assert config.expectation_batch_size == 50
    assert config.max_searches_per_cycle == 20
    assert config.service_account_key is None
    assert config.impersonate_service_account is None


@pytest.mark.parametrize("missing", list(REQUIRED))
def test_required_setting_missing(env: pytest.MonkeyPatch, missing: str) -> None:
    env.delenv(missing)
    with pytest.raises(ValidationError):
        _ConfigLoaderSource()


@pytest.mark.parametrize(
    "name,value",
    [
        ("GOOGLE_SECOPS_EXPECTATION_BATCH_SIZE", "0"),
        ("GOOGLE_SECOPS_MAX_SEARCHES_PER_CYCLE", "0"),
        ("GOOGLE_SECOPS_CONSOLE_URL", "not a url"),
        ("GOOGLE_SECOPS_TIME_WINDOW", "one hour"),
    ],
)
def test_value_outside_schema(env: pytest.MonkeyPatch, name: str, value: str) -> None:
    env.setenv(name, value)
    with pytest.raises(ValidationError):
        _ConfigLoaderSource()


def test_key_is_never_shown(env: pytest.MonkeyPatch) -> None:
    env.setenv("GOOGLE_SECOPS_SERVICE_ACCOUNT_KEY", '{"private_key": "s3cr3t"}')
    config = _ConfigLoaderSource()
    assert "s3cr3t" not in repr(config)
    assert "s3cr3t" not in str(config.model_dump())
    assert config.service_account_key is not None
    assert "s3cr3t" in config.service_account_key.get_secret_value()
