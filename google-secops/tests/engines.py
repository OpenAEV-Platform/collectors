"""An engine wired to the fake Google SecOps, for the engine and scenario tests."""

from datetime import UTC, datetime
from typing import Any
from unittest.mock import MagicMock

from src.collector.engines import basic
from src.collector.engines.secops import SecOpsCollectorEngine
from src.collector.models.source import SourceHandler
from src.source.secops_client import SecOpsClient
from src.source.secops_search import SecOpsSearch
from tests.factories import INSTANCE, SourceConfigFactory
from tests.fake_secops import FakeSecOps, session_with

NOW = datetime(2026, 12, 7, 18, 0, tzinfo=UTC)


def engine_for(fake: FakeSecOps, **settings: Any) -> SecOpsCollectorEngine:
    """An engine searching the fake, configured with these settings."""
    client = SecOpsClient(
        session_with(fake),
        project_id="424430341464",
        region="us",
        customer_id=INSTANCE.rsplit("/", 1)[-1],
        sleep=lambda _: None,
    )
    source = MagicMock(spec=basic.Source)
    source.relevant_signatures_types = []
    engine = SecOpsCollectorEngine(
        name="Google SecOps",
        collector_id="google-secops--test",
        source=source,
        source_handler=MagicMock(spec_set=SourceHandler),
        oaev_api=MagicMock(spec_set=basic.OpenAEV),
        search=SecOpsSearch(client, sleep=lambda _: None),
        now=lambda: NOW,
    )
    engine.configure_engine(SourceConfigFactory.build(**settings))
    return engine
