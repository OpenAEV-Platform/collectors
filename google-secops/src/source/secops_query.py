"""The Google SecOps detection query of a batch of expectations.

A batch is searched once: the query takes every detection whose embedded events hold one of the batch's
identifiers, IP addresses or hosts, in the fields the matcher compares. Every value is escaped so that the
query matches it literally, whatever characters it holds.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from pyoaev.apis.inject_expectation.model import (  # type: ignore[import-untyped]
    DetectionExpectation,
)

EVENT = "detection.collection_elements.references.event"

IDENTIFIER_FIELDS = (
    "principal.process.file.full_path",
    "target.process.file.full_path",
    "principal.process.command_line",
    "target.process.command_line",
)
ADDRESS_FIELDS = ("principal.ip", "target.ip")
HOST_FIELDS = (
    "principal.hostname",
    "target.hostname",
    "principal.asset.hostname",
    "target.asset.hostname",
)

IDENTIFIER_TYPES = {"parent_process_name"}
ADDRESS_TYPES = {
    "source_ipv4_address",
    "source_ipv6_address",
    "target_ipv4_address",
    "target_ipv6_address",
}
HOST_TYPES = {"target_hostname_address"}

_REGEX_SPECIAL = set("\\/.^$|?*+()[]{}")


def signature_values(expectation: Any, types: set[str]) -> list[str]:
    """The values of an expectation's signatures of these types."""
    return [
        str(signature.value)
        for signature in getattr(expectation, "inject_expectation_signatures", [])
        if getattr(signature.type, "value", signature.type) in types and signature.value
    ]


def signature_date(expectation: Any, kind: str) -> datetime | None:
    """The expectation's ``start_date`` or ``end_date``, if it has one."""
    values = signature_values(expectation, {kind})
    return datetime.fromisoformat(values[0]) if values else None


@dataclass(frozen=True)
class BatchTargets:
    """What a batch's Detection expectations are looked up by, each value once and in a stable order."""

    identifiers: tuple[str, ...]
    addresses: tuple[str, ...]
    hosts: tuple[str, ...]
    earliest_start: datetime | None

    @classmethod
    def of(cls, expectations: Iterable[Any]) -> "BatchTargets":
        """The targets of the batch's Detection expectations; other expectations add nothing."""
        detections = [e for e in expectations if isinstance(e, DetectionExpectation)]
        starts = [
            start
            for start in (signature_date(e, "start_date") for e in detections)
            if start is not None
        ]
        return cls(
            identifiers=cls._values(detections, IDENTIFIER_TYPES),
            addresses=cls._values(detections, ADDRESS_TYPES),
            hosts=cls._values(detections, HOST_TYPES),
            earliest_start=min(starts) if starts else None,
        )

    @staticmethod
    def _values(expectations: list[Any], types: set[str]) -> tuple[str, ...]:
        return tuple(
            sorted({v for e in expectations for v in signature_values(e, types)})
        )

    @property
    def empty(self) -> bool:
        """Whether there is nothing to search for."""
        return not (self.identifiers or self.addresses or self.hosts)


def _regex(value: str) -> str:
    """A regular expression that matches ``value`` literally, between the query's slashes."""
    return "".join(f"\\{c}" if c in _REGEX_SPECIAL else c for c in value)


def _string(value: str) -> str:
    """A double-quoted query string holding ``value`` literally."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def build_query(targets: BatchTargets) -> str:
    """The detection query of a batch."""
    if targets.empty:
        raise ValueError("A batch with nothing to search for has no query")
    clauses = [
        f"{EVENT}.{field} = /{_regex(identifier)}/ nocase"
        for identifier in targets.identifiers
        for field in IDENTIFIER_FIELDS
    ]
    clauses += [
        f"{EVENT}.{field} = {_string(address)}"
        for address in targets.addresses
        for field in ADDRESS_FIELDS
    ]
    clauses += [
        f"{EVENT}.{field} = {_string(host)} nocase"
        for host in targets.hosts
        for field in HOST_FIELDS
    ]
    return f'detection.id != "" and ({" or ".join(clauses)})'


def time_range(
    targets: BatchTargets, margin: timedelta, now: datetime
) -> tuple[datetime, datetime]:
    """From the batch's earliest start minus the margin, up to now."""
    start = targets.earliest_start or now
    return start - margin, now
