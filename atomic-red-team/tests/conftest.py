"""Fixtures shared by the Atomic Red Team collector tests."""

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from atomic_red_team import openaev_atomic_red_team
from atomic_red_team.openaev_atomic_red_team import OpenAEVAtomicRedTeam

# Atomics copied verbatim from the upstream index at commit a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6.
FIXTURE = Path(__file__).parent / "fixtures" / "atomics.yaml"


@pytest.fixture
def collector():
    """Instantiate the collector against a stubbed daemon base class."""
    configuration = MagicMock()
    configuration.get.side_effect = {"collector_id": "collector-id"}.get

    def fake_daemon_init(self, *args, **kwargs):
        self._configuration = configuration
        self.logger = MagicMock()

    with patch.object(
        openaev_atomic_red_team.CollectorDaemon, "__init__", fake_daemon_init
    ):
        instance = OpenAEVAtomicRedTeam(configuration=configuration)
    instance.session = MagicMock()
    instance.session.get.return_value.text = FIXTURE.read_text()
    instance.api = MagicMock()
    instance.api.tag.upsert.side_effect = lambda tag: {"tag_id": tag["tag_name"]}
    return instance
