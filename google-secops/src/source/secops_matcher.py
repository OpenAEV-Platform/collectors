"""Google SecOps detections, and how they match OpenAEV expectations.

A detection maps from a ``searchedResults`` row's ``detectionRecord.collection``: its id, type, time, rule and
the UDM events it embeds. An expectation matches on its identifier, ``oaev-implant-<inject>-agent-<agent>``,
only when an event's process path or command line holds that whole identifier: compared case-insensitively,
bounded on both sides, never fuzzily, so another attack's identifier that looks alike never matches.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from pyoaev.apis.inject_expectation.model import (  # type: ignore[import-untyped]
    DetectionExpectation,
)

from src.source.secops_query import IDENTIFIER_TYPES, signature_values

IMPLANT = re.compile(r"(?<![\w-])oaev-implant-[\w-]+-agent-[\w-]+(?![\w-])", re.I)
PROCESS_SIDES = ("principal", "target")


def _get(data: dict[str, Any], *names: str) -> Any:
    """The first of these keys present: the API answers in camelCase, UDM documents snake_case."""
    for name in names:
        if name in data:
            return data[name]
    return None


def identifier_of(expectation: Any) -> str | None:
    """The OpenAEV identifier a Detection expectation carries, lower-cased, if it has one."""
    if not isinstance(expectation, DetectionExpectation):
        return None
    values = signature_values(expectation, IDENTIFIER_TYPES)
    return values[0].lower() if values else None


def _identifier_texts(event: dict[str, Any]) -> list[str]:
    """The process paths and command lines of an event, where an identifier can show."""
    texts = []
    for side in PROCESS_SIDES:
        process = (event.get(side) or {}).get("process") or {}
        path = _get(process.get("file") or {}, "fullPath", "full_path")
        command_line = _get(process, "commandLine", "command_line")
        texts += [t for t in (path, command_line) if isinstance(t, str)]
    return texts


@dataclass(frozen=True)
class SecOpsDetection:
    """One Google SecOps detection, as the matcher reads it."""

    id: str
    type: str
    detection_time: datetime
    rule_id: str | None
    rule_name: str | None
    alert_state: str | None
    events: list[dict[str, Any]] = field(default_factory=list)
    identifiers: frozenset[str] = frozenset()

    @classmethod
    def from_collection(cls, collection: dict[str, Any]) -> "SecOpsDetection":
        """Map a ``detectionRecord.collection`` of the search results."""
        rule = (collection.get("detection") or [{}])[0]
        events = [
            reference["event"]
            for element in _get(collection, "collectionElements", "collection_elements")
            or []
            for reference in element.get("references") or []
            if "event" in reference
        ]
        identifiers = frozenset(
            match.lower()
            for event in events
            for text in _identifier_texts(event)
            for match in IMPLANT.findall(text)
        )
        return cls(
            id=collection["id"],
            type=collection.get("type", ""),
            detection_time=datetime.fromisoformat(
                _get(collection, "detectionTime", "detection_time")
            ),
            rule_id=_get(rule, "ruleId", "rule_id"),
            rule_name=_get(rule, "ruleName", "rule_name"),
            alert_state=_get(rule, "alertState", "alert_state"),
            events=events,
            identifiers=identifiers,
        )

    @property
    def name(self) -> str:
        """The rule's name, else the detection's type."""
        return self.rule_name or self.type

    def carries(self, expectation: Any) -> bool:
        """Whether one of the events holds the expectation's whole identifier."""
        identifier = identifier_of(expectation)
        return identifier is not None and identifier in self.identifiers

    def foreign_to(self, expectation: Any) -> bool:
        """Whether the detection carries only other attacks' identifiers: it then belongs to them alone."""
        return bool(self.identifiers) and not self.carries(expectation)
