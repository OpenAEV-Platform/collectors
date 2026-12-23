"""Shared fixtures: the fake Google SecOps and a session that talks to it."""

import pytest
import requests

from tests.fake_secops import FakeSecOps, session_with


@pytest.fixture
def fake_secops() -> FakeSecOps:
    """A fake Google SecOps answering one detection by default."""
    return FakeSecOps()


@pytest.fixture
def secops_session(fake_secops: FakeSecOps) -> requests.Session:
    """A requests session routed to the fake Google SecOps."""
    return session_with(fake_secops)
