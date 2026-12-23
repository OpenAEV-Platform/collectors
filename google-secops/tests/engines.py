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

NOW = datetime(2026, 12, 7, 15, 30, tzinfo=UTC)
"""Within the default two-hour wait after the factories' attack, which ends at 14:48."""


def engine_for(
    fake: FakeSecOps, *, now: datetime = NOW, probed: bool = True, **settings: Any
) -> SecOpsCollectorEngine:
    """An engine searching the fake at ``now``, configured with these settings.

    ``probed`` starts it with its access already checked, so that only the cycle's own searches reach the fake.
    """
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
        now=lambda: now,
    )
    engine.configure_engine(SourceConfigFactory.build(**settings))
    engine.probe_ok = probed
    return engine
