"""Tests of the platforms the Atomic Red Team collector imports each payload with."""

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml
from atomic_red_team import openaev_atomic_red_team
from atomic_red_team.openaev_atomic_red_team import (
    OpenAEVAtomicRedTeam,
    resolve_platforms,
)

# Atomics copied verbatim from the upstream index at commit a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6.
FIXTURE = Path(__file__).parent / "fixtures" / "atomics.yaml"

REPORTED = [
    "7693ccaa-8d64-4043-92a5-a2eb70359535",
    "b404caaa-12ce-43c7-9214-62a531c044f7",
]
COMMAND_PROMPT_FOR_AWS = "99b38f24-5acc-4aa3-85e5-b7f97a5d37ac"
# PowerShell atomics that really run on Linux or macOS (ESXi PowerCLI, rclone, AWS).
CROSS_PLATFORM_POWERSHELL = {
    "a3cc9c95-c160-4b86-af6f-84fba87bfd30": ["Linux", "MacOS", "Windows"],
    "87a4a141-c2bb-49d1-a604-8679082d8b91": ["Linux", "MacOS", "Windows"],
    "062f92c9-28b1-4391-a5f8-9d8ca6852091": ["Linux"],
    "091a6290-cd29-41cb-81ea-b12f133c66cb": ["Linux"],
    "aa8b9bcc-46fa-4a59-9237-73c7b93a980c": ["Linux", "MacOS", "Windows"],
    "89a83c3e-0b39-4c80-99f5-c2aa084098bd": ["Linux", "MacOS", "Windows"],
    "a4b74723-5cee-4300-91c3-5e34166909b4": ["Linux", "MacOS"],
}
BASH_CONTROL = "784e4011-bd1a-4ecd-a63a-8feb278512e6"
WINDOWS_POWERSHELL_CONTROL = "6afe288a-8a8b-4d33-a629-8d03ba9dad3a"
EXPECTED_PLATFORMS = {
    **dict.fromkeys(REPORTED, ["Windows"]),
    COMMAND_PROMPT_FOR_AWS: ["Windows"],
    **CROSS_PLATFORM_POWERSHELL,
    BASH_CONTROL: ["Linux", "MacOS"],
    WINDOWS_POWERSHELL_CONTROL: ["Windows"],
}


def _atomic(atomic_id):
    """Return the fixture atomic with this id."""
    index = yaml.safe_load(FIXTURE.read_text())
    for techniques in index.values():
        for technique in techniques.values():
            for atomic_test in technique["atomic_tests"]:
                if atomic_test["auto_generated_guid"] == atomic_id:
                    return atomic_test
    raise KeyError(atomic_id)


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


def _sync(collector):
    """Run one sync over the fixture and return the upserted payloads by atomic id."""
    collector._process_message()
    return {
        call.args[0]["payload_external_id"]: call.args[0]
        for call in collector.api.payload.upsert.call_args_list
    }


def test_rfc_oaev_0010_tst_001_reported_atomics_are_windows_only(collector):
    # Act
    payloads = _sync(collector)

    # Assert
    for atomic_id in REPORTED:
        assert payloads[atomic_id]["payload_platforms"] == ["Windows"]
        assert resolve_platforms(_atomic(atomic_id), MagicMock()) == ["Windows"]


def test_rfc_oaev_0010_tst_002_command_prompt_is_windows_only():
    # Arrange
    atomic_test = _atomic(COMMAND_PROMPT_FOR_AWS)

    # Act
    platforms = resolve_platforms(atomic_test, MagicMock())

    # Assert
    assert atomic_test["supported_platforms"] == ["iaas:aws"]
    assert platforms == ["Windows"]


def test_rfc_oaev_0010_tst_003_cross_platform_powershell_keeps_platforms():
    # Arrange
    expected = {**CROSS_PLATFORM_POWERSHELL, BASH_CONTROL: ["Linux", "MacOS"]}

    # Act
    resolved = {
        atomic_id: resolve_platforms(_atomic(atomic_id), MagicMock())
        for atomic_id in expected
    }

    # Assert
    assert resolved == expected


def test_rfc_oaev_0010_tst_004_override_wins_and_empty_override_is_refused():
    # Arrange
    logger = MagicMock()
    marker_matched, unmatched = REPORTED[0], "a4b74723-5cee-4300-91c3-5e34166909b4"
    overrides = {
        marker_matched: ["Windows", "Linux"],
        unmatched: ["Windows"],
        REPORTED[1]: [],
        BASH_CONTROL: [],
    }

    # Act
    with patch.dict(openaev_atomic_red_team.PLATFORM_OVERRIDES, overrides):
        resolved = {
            atomic_id: resolve_platforms(_atomic(atomic_id), logger)
            for atomic_id in overrides
        }

    # Assert
    assert resolved == {
        marker_matched: ["Linux", "Windows"],
        unmatched: ["Windows"],
        REPORTED[1]: ["Windows"],
        BASH_CONTROL: ["Linux", "MacOS"],
    }
    assert [call.args[0] for call in logger.error.call_args_list] == [
        f"Ignoring the empty platform override of atomic {REPORTED[1]}"
        " Decrypt Eicar File and Write to File",
        f"Ignoring the empty platform override of atomic {BASH_CONTROL}"
        " Clear and Disable Bash History Logging",
    ]


def _download_prerequisites(payload):
    """Return the download steps the collector generates for the resource files of a payload."""
    return [
        prerequisite
        for prerequisite in payload["payload_prerequisites"]
        if "redcanaryco/atomic-red-team/raw/master" in prerequisite["get_command"]
        and prerequisite["description"] == ""
    ]


def test_rfc_oaev_0010_tst_005_sync_payloads_tags_prerequisites_and_log(collector):
    # Act
    payloads = _sync(collector)

    # Assert
    assert {
        atomic_id: payload["payload_platforms"]
        for atomic_id, payload in payloads.items()
    } == EXPECTED_PLATFORMS
    for atomic_id, payload in payloads.items():
        platform_tags = [
            tag for tag in payload["payload_tags"] if tag.startswith("platform:")
        ]
        assert platform_tags == [
            f"platform:{platform.lower()}" for platform in EXPECTED_PLATFORMS[atomic_id]
        ]
    download_executors = {
        atomic_id: {step["executor"] for step in _download_prerequisites(payload)}
        for atomic_id, payload in payloads.items()
        if _download_prerequisites(payload)
    }
    assert download_executors == {
        WINDOWS_POWERSHELL_CONTROL: {"psh"},
        "aa8b9bcc-46fa-4a59-9237-73c7b93a980c": {"psh"},
    }
    info_lines = [call.args[0] for call in collector.logger.info.call_args_list]
    assert (
        "PowerShell payloads imported for a platform other than Windows: "
        "a3cc9c95-c160-4b86-af6f-84fba87bfd30 AWS Run Command (and Control), "
        "87a4a141-c2bb-49d1-a604-8679082d8b91 Lambda Function Hijack, "
        "062f92c9-28b1-4391-a5f8-9d8ca6852091 ESXi - Change VIB acceptance level to CommunitySupported via PowerCLI, "
        "091a6290-cd29-41cb-81ea-b12f133c66cb ESXi - Disable Account Lockout Policy via PowerCLI, "
        "aa8b9bcc-46fa-4a59-9237-73c7b93a980c AWS - Enumerate common cloud services, "
        "89a83c3e-0b39-4c80-99f5-c2aa084098bd Web Server Wordlist Scan, "
        "a4b74723-5cee-4300-91c3-5e34166909b4 Exfiltrate data with rclone to cloud Storage - AWS S3"
    ) in info_lines
    assert (
        "Payloads restricted to Windows by a Windows-only construct: "
        "7693ccaa-8d64-4043-92a5-a2eb70359535 Decode Eicar File and Write to File, "
        "b404caaa-12ce-43c7-9214-62a531c044f7 Decrypt Eicar File and Write to File"
    ) in info_lines


def test_rfc_oaev_0010_tst_005_download_prerequisite_follows_resolved_platforms(
    collector,
):
    # Arrange
    aws_discovery = "aa8b9bcc-46fa-4a59-9237-73c7b93a980c"

    # Act
    with patch.dict(
        openaev_atomic_red_team.PLATFORM_OVERRIDES, {aws_discovery: ["Linux"]}
    ):
        payloads = _sync(collector)

    # Assert
    assert payloads[aws_discovery]["payload_platforms"] == ["Linux"]
    assert {
        step["executor"] for step in _download_prerequisites(payloads[aws_discovery])
    } == {"bash"}
