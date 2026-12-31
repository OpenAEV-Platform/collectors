"""Every scoring defect reported on this collector, as one table of cases.

A case is an endpoint as Defender saw it, and the injects that must be credited
and must not be. The cases go through the real engine, handler and fetcher. A
change that breaks one brings back a defect somebody already reported: add a
case, do not change one.
"""

import unittest
from dataclasses import dataclass, field
from datetime import timedelta

from tests.functional.source.fake_defender import (
    DETECTION,
    DEVICE,
    PREVENTION,
    Collector,
    FakeDefender,
    Process,
    alert,
    at,
    created_row,
    device_evidence,
    evidence_row,
    registry_evidence,
)

A = "oaev-implant-aaaaaaaa-0000-0000-0000-000000000001-agent-01.exe"
B = "oaev-implant-bbbbbbbb-0000-0000-0000-000000000002-agent-01.exe"
C = "oaev-implant-cccccccc-0000-0000-0000-000000000003-agent-01.exe"

AGENT = Process("powershell.exe", 900, at("09:59:00"))
WININIT = Process("wininit.exe", 700, at("06:00:00"))
SERVICES = Process("services.exe", 800, at("06:00:01"), WININIT)
SERVICE_KEY = r"SYSTEM\ControlSet001\Services\{}"


def implant(name: str, pid: int, clock: str) -> Process:
    return Process(name, pid, at(clock), AGENT)


def service_alert(name: str, clock: str) -> dict:
    """ "Suspicious service registration": services.exe and the registry key."""
    return alert(
        "service",
        [
            device_evidence(),
            SERVICES.evidence(),
            registry_evidence(SERVICE_KEY.format(name)),
        ],
        at(clock),
    )


def service_row(name: str, clock: str) -> dict:
    return evidence_row(
        "service",
        at(clock),
        "DeviceRegistryEvents",
        SERVICES,
        RegistryKey=rf"HKEY_LOCAL_MACHINE\{SERVICE_KEY.format(name)}",
    )


def sc_create(owner: Process, pid: int, clock: str, name: str) -> Process:
    shell = owner.started("powershell.exe", pid)
    command_line = f'"sc.exe" create {name} binPath= "cmd.exe /c whoami"'
    return Process("sc.exe", pid + 1, at(clock), shell, command_line)


@dataclass
class Case:
    name: str
    defender: FakeDefender
    detected: set[str] = field(default_factory=set)
    not_detected: set[str] = field(default_factory=set)
    prevented: set[str] = field(default_factory=set)
    not_prevented: set[str] = field(default_factory=set)


def cases() -> list[Case]:
    a, b = implant(A, 1000, "11:55:00"), implant(B, 2000, "12:14:00")
    a_child = a.started("powershell.exe", 1001)
    b_child = b.started("powershell.exe", 2001)
    b_grandchild = b_child.started("cmd.exe", 2002)
    b_tool = b_grandchild.started("reg.exe", 2003)
    b_leaf = b_tool.started("whoami.exe", 2004)
    chain = [a, a_child, b, b_child, b_grandchild, b_tool, b_leaf]
    device_only = [device_evidence()]
    stranger = Process("explorer.exe", 5000, at("12:14:00"))
    stranger_child = stranger.started("powershell.exe", 5001)
    recent = Process(
        "powershell.exe", 3001, at("12:14:03"), implant(C, 3000, "12:14:02")
    )
    late_shell = Process("net.exe", 2009, at("12:14:18"), b)

    wmi = Process("WmiPrvSE.exe", 850, at("06:00:05"), SERVICES)
    by_wmi = Process("cmd.exe", 6000, at("12:14:18.700"), wmi)

    def orphan(clock: str) -> dict:
        return evidence_row("custom", at(clock), "DeviceEvents")

    def antivirus(evidence: list[dict]) -> dict:
        return alert("antivirus", evidence, at("12:14:30"), detectionSource="antivirus")

    def blocked_row(process: Process) -> dict:
        return {
            "AlertId": "antivirus",
            "EntityType": "Process",
            "FileName": process.name,
            "ProcessCommandLine": process.name,
            "ProcessId": process.pid,
            "ProcessCreationTime": process.row()["ProcessCreationTime"],
        }

    return [
        # -- must not be credited (collectors#756)
        Case(
            "#756 sighting 1: the implant of A only ran its prerequisite check",
            FakeDefender(
                [alert("custom", device_only, at("12:35:00"), at("11:55:00"))],
                chain,
                [created_row("custom", b_child)],
            ),
            detected={B},
            not_detected={A},
        ),
        Case(
            "#756: the evidences name A while B is active on the device",
            FakeDefender(
                [
                    alert(
                        "edr",
                        [device_evidence(), a.evidence(), a_child.evidence()],
                        a_child.time,
                    )
                ],
                chain,
                [created_row("edr", a_child)],
            ),
            detected={A},
            not_detected={B},
        ),
        Case(
            "#756: the addresses of the device are the only signatures in common",
            FakeDefender([alert("custom", device_only, at("12:14:01"))]),
            not_detected={A, B},
        ),
        Case(
            "#756 sighting 2: an append to a resolved alert, caused by no inject",
            FakeDefender(
                [
                    alert(
                        "custom",
                        device_only,
                        stranger_child.time,
                        at("07:38:00"),
                        status="resolved",
                    )
                ],
                [*chain, stranger, stranger_child],
                [created_row("custom", stranger_child)],
            ),
            not_detected={A, B},
        ),
        Case(
            "#756 sighting 3: B appended to a resolved alert 19 minutes after A ran",
            FakeDefender(
                [
                    alert(
                        "custom",
                        device_only,
                        b_child.time,
                        at("10:00:00") - timedelta(days=3),
                        status="resolved",
                    )
                ],
                chain,
                [created_row("custom", b_child)],
            ),
            detected={B},
            not_detected={A},
        ),
        Case(
            "#756 sighting 4: C raised the alert one second after B, in parallel",
            FakeDefender(
                [alert("custom", device_only, recent.time)],
                [*chain, recent.parent, recent],
                [created_row("custom", recent)],
            ),
            detected={C},
            not_detected={A, B},
        ),
        Case(
            "#756 sighting 5: the alert of B is not the one of A, which ended in error",
            FakeDefender(
                [alert("custom", device_only, b_grandchild.time)],
                chain,
                [created_row("custom", b_grandchild)],
            ),
            detected={B},
            not_detected={A},
        ),
        Case(
            "#756 sighting 5: a real detection of an inject that ended in error",
            FakeDefender(
                [alert("custom", device_only, at("11:55:03"))],
                [
                    *chain,
                    wmic := a_child.started(
                        "WMIC.exe", 1002, "wmic process call create"
                    ),
                ],
                [created_row("custom", wmic)],
            ),
            detected={A},
            not_detected={B},
        ),
        Case(
            "#756: an event without a process while two implants were running",
            FakeDefender(
                [alert("custom", device_only, at("12:14:20"))],
                [*chain, recent.parent, recent, late_shell],
                [orphan("12:14:20")],
            ),
            not_detected={A, B, C},
        ),
        Case(
            "#756: an event without a process, 90 seconds after the only implant",
            FakeDefender(
                [alert("custom", device_only, at("12:15:40"))],
                chain,
                [orphan("12:15:40")],
            ),
            not_detected={A, B},
        ),
        Case(
            "#756: a process id reused by another program",
            FakeDefender(
                [
                    alert(
                        "edr",
                        [
                            device_evidence(),
                            Process(
                                "tool.exe", 1001, at("11:56:30"), stranger
                            ).evidence(),
                        ],
                        at("11:56:30"),
                    )
                ],
                chain,
                [],
            ),
            not_detected={A, B},
        ),
        Case(
            "#756: hunting also returns the row of an alert that was not fetched",
            FakeDefender(
                [alert("custom", device_only, b_child.time)],
                chain,
                [created_row("custom", b_child), created_row("other", a_child)],
            ),
            detected={B},
            not_detected={A},
        ),
        Case(
            "#756: a process started through WMI while two implants were running",
            FakeDefender(
                [alert("custom", device_only, by_wmi.time)],
                [*chain, recent.parent, recent, late_shell, by_wmi],
                [created_row("custom", by_wmi)],
            ),
            not_detected={A, B, C},
        ),
        # -- must be credited
        Case(
            "a process started through WMI, just after the only implant running",
            FakeDefender(
                [alert("custom", device_only, by_wmi.time)],
                [*chain, late_shell, by_wmi],
                [created_row("custom", by_wmi)],
            ),
            detected={B},
            not_detected={A},
        ),
        Case(
            "an event without a process, just after the only implant running",
            FakeDefender(
                [alert("custom", device_only, at("12:14:20"))],
                [*chain, late_shell],
                [orphan("12:14:20")],
            ),
            detected={B},
            not_detected={A},
        ),
        Case(
            "one growing alert holds the rows of two injects",
            FakeDefender(
                [alert("custom", device_only, b_child.time, a_child.time)],
                chain,
                [created_row("custom", a_child), created_row("custom", b_child)],
            ),
            detected={A, B},
        ),
        Case(
            "the implant is five generations above the event",
            FakeDefender(
                [alert("custom", device_only, b_leaf.time)],
                chain,
                [evidence_row("custom", b_leaf.time, "DeviceNetworkEvents", b_leaf)],
            ),
            detected={B},
            not_detected={A},
        ),
        Case(
            "#753 pattern 2: B's process sits in the alert that names A",
            FakeDefender(
                [
                    alert(
                        "edr",
                        [
                            device_evidence(),
                            a.evidence(),
                            a_child.evidence(),
                            b_grandchild.evidence(),
                            b_tool.evidence(),
                        ],
                        b_tool.time,
                    )
                ],
                chain,
            ),
            detected={A, B},
        ),
        Case(
            "#753 pattern 1: a service created by the implant, registered 5 ms later",
            FakeDefender(
                [service_alert("Crowdoor", "11:55:03.005")],
                [*chain, sc_create(a, 1100, "11:55:03", "Crowdoor")],
                [service_row("Crowdoor", "11:55:03.005")],
            ),
            detected={A},
            not_detected={B},
        ),
        Case(
            "#753: two injects create two services in the same second",
            FakeDefender(
                [service_alert("Crowdoor", "12:14:05.105")],
                [
                    *chain,
                    sc_create(b, 2100, "12:14:05", "Crowdoor"),
                    recent.parent,
                    sc_create(recent.parent, 3100, "12:14:05.050", "Crowdoor2"),
                ],
                [service_row("Crowdoor", "12:14:05.105")],
            ),
            detected={B},
            not_detected={A, C},
        ),
        Case(
            "#753: another inject only stopped and deleted a service of that name",
            FakeDefender(
                [service_alert("Crowdoor", "12:14:05.105")],
                [
                    *chain,
                    sc_create(b, 2100, "12:14:05", "Crowdoor"),
                    recent.parent,
                    Process(
                        "sc.exe",
                        3100,
                        at("12:14:05.090"),
                        recent.parent,
                        "sc.exe delete Crowdoor",
                    ),
                ],
                [service_row("Crowdoor", "12:14:05.105")],
            ),
            detected={B},
            not_detected={C},
        ),
        Case(
            "#753 with #756: two injects create the same service at the same time",
            FakeDefender(
                [service_alert("Crowdoor", "12:14:05.105")],
                [
                    *chain,
                    sc_create(b, 2100, "12:14:05", "Crowdoor"),
                    recent.parent,
                    sc_create(recent.parent, 3100, "12:14:05.050", "Crowdoor"),
                ],
                [service_row("Crowdoor", "12:14:05.105")],
            ),
            not_detected={A, B, C},
        ),
        Case(
            "#753 with #756: the service was created by no inject",
            FakeDefender(
                [service_alert("Updater", "12:14:05.105")],
                [
                    *chain,
                    stranger,
                    Process(
                        "sc.exe",
                        5100,
                        at("12:14:05"),
                        stranger,
                        "sc.exe create Updater binPath= updater.exe",
                    ),
                ],
                [service_row("Updater", "12:14:05.105")],
            ),
            not_detected={A, B},
        ),
        # -- prevention (collectors#675, #754)
        Case(
            "#754: Graph says detected, hunting holds the block",
            FakeDefender(
                [antivirus([device_evidence(), b.evidence()])],
                chain,
                blocked_rows=[blocked_row(b)],
            ),
            detected={B},
            not_detected={A},
            prevented={B},
            not_prevented={A},
        ),
        Case(
            "#754: the blocked row has a process id and no name",
            FakeDefender(
                [antivirus([device_evidence(), a.evidence(), b.evidence()])],
                chain,
                blocked_rows=[
                    {**blocked_row(b), "FileName": "", "ProcessCommandLine": ""}
                ],
            ),
            detected={A, B},
            prevented={B},
            not_prevented={A},
        ),
        Case(
            "#754: the blocked process is a child of the implant",
            FakeDefender(
                [antivirus([device_evidence(), b_grandchild.evidence()])],
                chain,
                blocked_rows=[blocked_row(b_grandchild)],
            ),
            detected={B},
            prevented={B},
            not_prevented={A},
        ),
        Case(
            "#754: one alert holds two implants and only one was blocked",
            FakeDefender(
                [antivirus([device_evidence(), a.evidence(), b.evidence()])],
                chain,
                blocked_rows=[blocked_row(b)],
            ),
            detected={A, B},
            prevented={B},
            not_prevented={A},
        ),
        Case(
            "#675 with #753: a blocked chain says nothing about the other one",
            FakeDefender(
                [
                    alert(
                        "edr",
                        [
                            device_evidence(),
                            a_child.started("cmd.exe", 1005).evidence("blocked"),
                            b_grandchild.evidence(),
                        ],
                        b_grandchild.time,
                    )
                ],
                [*chain, a_child.started("cmd.exe", 1005)],
            ),
            detected={A, B},
            prevented={A},
            not_prevented={B},
        ),
        Case(
            "#730: a resolved alert that only detected proves no prevention",
            FakeDefender(
                [
                    alert(
                        "edr",
                        [device_evidence(), b.evidence()],
                        b.time,
                        status="resolved",
                    )
                ],
                chain,
            ),
            detected={B},
            not_prevented={B},
        ),
    ]


class TestScoringRegressions(unittest.TestCase):
    def test_every_reported_case(self):
        for case in cases():
            for kind, credited, refused in (
                (DETECTION, case.detected, case.not_detected),
                (PREVENTION, case.prevented, case.not_prevented),
            ):
                with self.subTest(case.name, kind=kind.__name__):
                    implants = sorted(credited | refused)
                    collector = Collector(case.defender)
                    self.assertEqual(collector.credited(kind, implants), credited)


class TestThrottling(unittest.TestCase):
    """collectors#757: a throttled call costs its own alerts only."""

    def setUp(self):
        a, b = implant(A, 1000, "11:55:00"), implant(B, 2000, "12:14:00")
        child = b.started("powershell.exe", 2001)
        self.defender = FakeDefender(
            [
                alert("named", [device_evidence(), a.evidence()], a.time),
                alert("custom", [device_evidence()], child.time),
            ],
            [a, b, child],
            [created_row("custom", child)],
        )
        self.collector = Collector(self.defender)

    def credited(self) -> set[str]:
        return self.collector.credited(DETECTION, [A, B])

    def test_a_short_wait_is_honoured_once(self):
        self.defender.refusals = [(429, {"Retry-After": "3"})]
        self.assertEqual(self.credited(), {A, B})
        self.assertEqual(len(self.defender.queries), 2)

    def test_the_alerts_already_fetched_are_scored_while_throttled(self):
        self.defender.refusals = [(429, {"Retry-After": "3"})] * 2
        self.assertEqual(self.credited(), {A})
        self.assertEqual(len(self.defender.queries), 2)

    def test_a_long_wait_is_respected_by_the_next_cycles(self):
        clock = [0.0]
        self.collector.engine.source_handler.hunting_memory._clock = lambda: clock[0]
        self.defender.refusals = [(429, {"Retry-After": "600"})]
        self.assertEqual(self.credited(), {A})
        clock[0] = 599
        self.assertEqual(self.credited(), {A})
        self.assertEqual(len(self.defender.queries), 1)
        clock[0] = 601
        self.assertEqual(self.credited(), {A, B})
        self.assertEqual(len(self.defender.queries), 2)

    def test_a_failure_or_a_missing_permission_discards_no_alert(self):
        for status in (403, 500, 503):
            with self.subTest(status=status):
                self.defender.refusals = [(status, {})]
                self.assertEqual(self.credited(), {A})

    def test_answers_are_kept_between_cycles(self):
        self.assertEqual(self.credited(), {A, B})
        asked = len(self.defender.queries)
        self.assertEqual(self.credited(), {A, B})
        self.assertEqual(len(self.defender.queries), asked)

    def test_an_append_to_a_known_alert_is_read(self):
        self.credited()
        late = Process(
            "cmd.exe", 1009, at("12:20:00"), Process(A, 1000, at("11:55:00"))
        )
        self.defender.alerts[1] = alert("custom", [device_evidence()], late.time)
        self.defender.alerts.pop(0)
        self.defender.evidence_rows.append(created_row("custom", late))
        self.assertEqual(self.credited(), {A, B})

    def test_an_event_not_ingested_yet_is_asked_again(self):
        clock = [0.0]
        self.collector.engine.source_handler.hunting_memory._clock = lambda: clock[0]
        complete = self.defender.evidence_rows
        self.defender.evidence_rows = [evidence_row("custom", at("12:14:01.05"))]
        self.assertEqual(self.credited(), {A})
        self.defender.evidence_rows = complete
        clock[0] = 5 * 60
        self.assertEqual(self.credited(), {A, B})

    def test_many_alerts_share_one_query(self):
        """Fifty custom detections cost one query, not fifty."""
        self.defender.alerts = [
            alert(f"custom-{index}", [device_evidence()], at("12:14:01"))
            for index in range(50)
        ]
        self.credited()
        self.assertEqual(len(self.defender.queries), 1)

    def test_the_cap_is_logged_and_keeps_the_most_recent_alerts(self):
        self.defender.alerts = [
            alert(f"old-{index}", [device_evidence()], at("11:00:00"))
            for index in range(60)
        ] + self.defender.alerts
        with (
            unittest.mock.patch("src.source.hunting.MAX_QUERIES_PER_FETCH", 1),
            self.assertLogs("src.source", level="WARNING") as logs,
        ):
            self.assertEqual(self.credited(), {A, B})
        self.assertIn("cap of 1 queries reached", "\n".join(logs.output))
        self.assertIn("their expectations stay pending", "\n".join(logs.output))

    def test_a_rejected_query_is_split_so_the_others_are_answered(self):
        self.defender.alerts += [
            alert(f"custom-{index}", [device_evidence()], at("12:00:00"))
            for index in range(3)
        ]
        self.defender.refusals = [(400, {})]
        self.assertEqual(self.credited(), {A, B})
        self.assertEqual(len(self.defender.queries), 3)


class TestAudit(unittest.TestCase):
    """Each credit names its alert and the reason of the match (collectors#756)."""

    def _trace(self, defender: FakeDefender, kind: type = DETECTION) -> dict:
        from tests.functional.source.fake_defender import expectation

        [trace] = Collector(defender).results([expectation(kind, B)]).values()
        return trace

    def test_an_event_of_the_process_tree(self):
        b = implant(B, 2000, "12:14:00")
        child = b.started("powershell.exe", 2001)
        defender = FakeDefender(
            [alert("custom", [device_evidence()], child.time)],
            [b, child],
            [created_row("custom", child)],
        )
        self.assertEqual(
            self._trace(defender)["metadata"],
            {
                "event_id": "custom",
                "match_reason": (
                    "the implant's process tree produced the event behind the alert"
                ),
                "evidence_time": "2026-11-25T12:14:01.050000+00:00",
            },
        )

    def test_an_alert_naming_the_implant(self):
        b = implant(B, 2000, "12:14:00")
        metadata = self._trace(FakeDefender([alert("edr", [b.evidence()], b.time)]))[
            "metadata"
        ]
        self.assertEqual(metadata["event_id"], "edr")
        self.assertEqual(
            metadata["match_reason"], "an evidence of the alert names the implant"
        )

    def test_a_prevention_names_the_alert_that_blocked(self):
        """The first alert only detected the implant: it is not the proof."""
        b = implant(B, 2000, "12:14:00")
        defender = FakeDefender(
            [
                alert("detected", [b.evidence()], b.time),
                alert("blocked", [b.evidence("blocked")], b.time),
            ]
        )
        trace = self._trace(defender, PREVENTION)
        self.assertEqual(trace["alert_name"], "Alert blocked")
        self.assertEqual(trace["metadata"]["event_id"], "blocked")


class TestQueries(unittest.TestCase):
    def test_a_foreign_value_never_reaches_a_query(self):
        """Names and ids come from the endpoint: only plain ones are looked up."""
        name = 'x" or 1 == 1 //'
        defender = FakeDefender(
            [
                alert(name, [device_evidence()], at("12:14:01")),
                service_alert(name, "12:14:05"),
            ],
            [],
            [service_row(name, "12:14:05")],
        )
        defender.alerts[0]["alertWebUrl"] = "https://security.microsoft.com/alerts"
        foreign = Process("cmd.exe", 1, at("12:14:00"), device=name).evidence()
        defender.alerts.append(alert("edr", [foreign], at("12:14:01")))
        Collector(defender).credited(DETECTION, [A])
        self.assertTrue(defender.queries)
        self.assertNotIn("1 == 1", "".join(defender.queries))

    def test_the_window_of_a_long_lived_alert_is_bounded(self):
        defender = FakeDefender(
            [
                alert(
                    "custom",
                    [device_evidence()],
                    at("12:00:00"),
                    at("12:00:00") - timedelta(days=7),
                )
            ]
        )
        Collector(defender).credited(DETECTION, [A])
        self.assertIn("datetime(2026-11-25T05:58:00", defender.queries[0])
        self.assertIn("datetime(2026-11-25T12:02:00", defender.queries[0])

    def test_a_process_query_is_bounded_by_device_process_and_window(self):
        process = Process(
            "reg.exe", 8100, at("12:00:00"), Process("cmd.exe", 8000, at("11:59:59"))
        )
        defender = FakeDefender([alert("edr", [process.evidence()], process.time)])
        Collector(defender).credited(DETECTION, [A])
        query = defender.queries[0]
        self.assertIn(f'DeviceId == "{DEVICE}" and ProcessId == 8100', query)
        self.assertIn("datetime(2026-11-25T11:58:00", query)
        self.assertIn("datetime(2026-11-25T12:02:00", query)


if __name__ == "__main__":
    unittest.main()
