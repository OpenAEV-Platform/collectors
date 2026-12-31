from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from pydantic import AnyHttpUrl, BaseModel, Field, model_validator
from pyoaev.signatures.types import SignatureTypes
from src.collector.models.data import OAEVData, TraceData
from src.source.hunting_queries import IMPLANT_NAME_MARKER, ProcessRef
from src.source.models.evidences import (
    Evidence,
    deviceEvidence,
    fileEvidence,
    processEvidence,
    registryEvidence,
    service_name_of_registry_key,
)

# bound of the walk up a process tree, against a malformed or cyclic evidence list
MAX_PROCESS_CHAIN_DEPTH = 32

ProcessKey = tuple[str | None, int]


@dataclass(frozen=True)
class Attribution:
    """An implant tied to an alert, with the reason written in the trace."""

    implant: str
    reason: str
    evidence_time: datetime | None = None


class Alert(BaseModel):
    id: str
    title: str
    status: Literal["unknown", "new", "inProgress", "resolved", "unknownFutureValue"]
    service_source: str = Field(
        ...,
        alias="serviceSource",
        description="The service or product that created this alert.",
    )
    alert_web_url: AnyHttpUrl = Field(
        ...,
        alias="alertWebUrl",
        description="URL for the Microsoft 365 Defender portal alert page.",
    )
    first_activity_date_time: datetime | None = Field(
        None,
        alias="firstActivityDateTime",
        description="The earliest activity associated with the alert.",
    )
    last_activity_date_time: datetime = Field(
        ...,
        alias="lastActivityDateTime",
        description="The oldest activity associated with the alert.",
    )
    last_update_date_time: datetime = Field(
        ...,
        alias="lastUpdateDateTime",
        description="Time when the alert was last updated at Microsoft 365 Defender.",
    )
    evidence: list[Evidence]
    raw: dict[str, Any] = Field(default_factory=dict)
    # implants tied to the alert through hunting (collectors#611, #753, #756)
    attributions: list[Attribution] = Field(default_factory=list, exclude=True)
    # the same implants, by the root of the process chain they started
    implants_by_process: dict[ProcessRef, set[str]] = Field(
        default_factory=dict, exclude=True
    )
    # process or file evidences Defender blocked while Graph served the alert's
    # own copy as detected, read back through advanced hunting (collectors#754)
    hunting_blocked_evidences: list[processEvidence | fileEvidence] = Field(
        default_factory=list, exclude=True
    )

    @model_validator(mode="before")
    @classmethod
    def save_raw_alert_if_missing_or_empty(cls, data: Any) -> Any:
        if isinstance(data, dict) and not data.get("raw"):
            return {**data, "raw": dict(data)}
        return data

    def _extract_evidences(self) -> defaultdict[SignatureTypes, set[str]]:
        """Cycle through all evidence to extract signature-related elements."""
        evidences_data: defaultdict[SignatureTypes, set[str]] = defaultdict(set)

        for el in [*self.evidence, *self.hunting_blocked_evidences]:
            subdata = el.extract_evidences()
            for key, value in subdata.items():
                evidences_data[key].update(value)

        # a child tool (reg.exe, cmd.exe) inherits the names of its ancestors,
        # so its process evidence matches the implant that started the chain
        inherited = self.chained_process_names() | self.attributed_implants()
        if inherited:
            evidences_data[SignatureTypes.SIG_TYPE_PROCESS_NAME].update(inherited)
            evidences_data[SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME].update(
                inherited
            )

        return evidences_data

    def process_evidences(self) -> list[processEvidence]:
        """The process evidences of the alert."""
        return [el for el in self.evidence if isinstance(el, processEvidence)]

    def add_attribution(
        self, attribution: Attribution, process: ProcessRef | None = None
    ) -> None:
        """Tie an implant to the alert, and to the process chain it started."""
        self.attributions.append(attribution)
        if process is not None:
            self.implants_by_process.setdefault(process, set()).add(attribution.implant)

    def attributed_implants(self) -> set[str]:
        """The implants tied to the alert through hunting."""
        return {attribution.implant for attribution in self.attributions}

    def service_names(self) -> set[str]:
        """The services whose registry key is an evidence of the alert."""
        names = {
            service_name_of_registry_key(el.registry_key)
            for el in self.evidence
            if isinstance(el, registryEvidence)
        }
        return {name for name in names if name}

    @property
    def detection_source(self) -> str:
        """The alert's detection source, lower-cased (Graph's detectionSource)."""
        source = self.raw.get("detectionSource") if self.raw else None
        return str(source).lower() if source else ""

    def has_prevented_evidence(self) -> bool:
        """Whether one of the alert's own evidences says Defender stopped it."""
        return any(el.is_prevented() for el in self.evidence)

    def device_ids(self) -> list[str]:
        """Distinct Defender device ids of the alert's device evidences, in order."""
        ids: list[str] = []
        for el in self.evidence:
            if (
                isinstance(el, deviceEvidence)
                and el.mde_device_id
                and el.mde_device_id not in ids
            ):
                ids.append(el.mde_device_id)
        return ids

    def chained_process_names(self) -> set[str]:
        """Names of every ancestor reachable from a process evidence of the alert.

        Process evidences are chained by device, process id and parent process id;
        when both creation times are known they must agree, so a reused process id
        is never taken for the parent. Each ancestor brings its image name and the
        name of its own parent image.
        """
        by_key = self._process_index()
        names: set[str] = set()
        for process in self.process_evidences():
            names.update(self._ancestor_names(process, by_key))
        return names

    def _process_index(self) -> dict[ProcessKey, list[processEvidence]]:
        by_key: dict[ProcessKey, list[processEvidence]] = defaultdict(list)
        for process in self.process_evidences():
            if process.process_id is not None:
                by_key[(process.mde_device_id, process.process_id)].append(process)
        return by_key

    def _ancestor_names(
        self,
        process: processEvidence,
        by_key: dict[ProcessKey, list[processEvidence]],
    ) -> set[str]:
        """Image names of the ancestors of one process evidence in the alert."""
        names: set[str] = set()
        current = process
        seen: set[int] = {id(current)}
        for _ in range(MAX_PROCESS_CHAIN_DEPTH):
            parent = self._find_parent(current, by_key)
            if parent is None or id(parent) in seen:
                break
            seen.add(id(parent))
            names.update(self._image_names(parent))
            current = parent
        return names

    @staticmethod
    def _image_names(process: processEvidence) -> set[str]:
        names = set()
        if process.image_file and process.image_file.file_name:
            names.add(process.image_file.file_name)
        if (
            process.parent_process_image_file
            and process.parent_process_image_file.file_name
        ):
            names.add(process.parent_process_image_file.file_name)
        return names

    @staticmethod
    def _find_parent(
        process: processEvidence,
        by_key: dict[ProcessKey, list[processEvidence]],
    ) -> processEvidence | None:
        if process.parent_process_id is None:
            return None
        candidates = by_key.get((process.mde_device_id, process.parent_process_id), [])
        if process.parent_process_creation_date_time is not None:
            candidates = [
                candidate
                for candidate in candidates
                if candidate.process_creation_date_time is None
                or candidate.process_creation_date_time
                == process.parent_process_creation_date_time
            ]
        # an ambiguous parent (reused process id, no creation time) is not chained
        if len(candidates) != 1:
            return None
        return candidates[0]

    def _root(
        self,
        process: processEvidence,
        by_key: dict[ProcessKey, list[processEvidence]],
    ) -> processEvidence:
        """The oldest ancestor of one process among the alert's evidences."""
        for _ in range(MAX_PROCESS_CHAIN_DEPTH):
            parent = self._find_parent(process, by_key)
            if parent is None:
                break
            process = parent
        return process

    def _own_copy(self, process: processEvidence) -> processEvidence:
        """The alert's own evidence of a process read back through hunting."""
        for own in self.process_evidences():
            if own.ref is not None and own.ref == process.ref:
                return own
        return process

    def unexplained_roots(self) -> list[processEvidence]:
        """The roots of the process chains where nothing names an implant.

        Decided for each chain: an implant named in one chain of the alert says
        nothing about the others (collectors#753).
        """
        by_key = self._process_index()
        roots: dict[int, processEvidence] = {}
        explained: set[int] = set()
        blocked = [
            self._own_copy(el)
            for el in self.hunting_blocked_evidences
            if isinstance(el, processEvidence) and el.ref is not None
        ]
        for process in [*self.process_evidences(), *blocked]:
            root = self._root(process, by_key)
            roots[id(root)] = root
            if any(
                IMPLANT_NAME_MARKER in name.lower()
                for name in self._image_names(process)
            ):
                explained.add(id(root))
        return [root for key, root in roots.items() if key not in explained]

    def _inherited_names(
        self,
        process: processEvidence,
        by_key: dict[ProcessKey, list[processEvidence]],
    ) -> set[str]:
        """Names of one process and its ancestors, in the alert or in hunting."""
        process = self._own_copy(process)
        names = self._image_names(process) | self._ancestor_names(process, by_key)
        root = self._root(process, by_key).ref
        if root is not None:
            names |= self.implants_by_process.get(root, set())
        return names

    def prevented_evidences_data(
        self,
    ) -> list[defaultdict[SignatureTypes, set[str]]]:
        """Signature data of each evidence Defender blocked or prevented.

        Each entry holds the elements of ONE prevented evidence, so a prevention
        expectation is validated only by a blocked evidence that itself matches
        the expected process or implant (collectors#675): a blocked process
        carries the names of its own ancestors, those in the alert and those read
        through hunting (collectors#611). A block read back through hunting
        follows the same rule (collectors#754): without process identifiers it
        has no ancestor and matches on its own file or command line alone.
        """
        by_key = self._process_index()
        prevented: list[defaultdict[SignatureTypes, set[str]]] = []
        for el in [*self.evidence, *self.hunting_blocked_evidences]:
            if not el.is_prevented():
                continue
            data: defaultdict[SignatureTypes, set[str]] = defaultdict(set)
            for key, value in el.extract_evidences().items():
                data[key].update(value)
            if isinstance(el, processEvidence):
                inherited = self._inherited_names(el, by_key)
                if inherited:
                    data[SignatureTypes.SIG_TYPE_PROCESS_NAME].update(inherited)
                    data[SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME].update(inherited)
            if data:
                prevented.append(data)
        return prevented

    def to_oaev_data(self) -> OAEVData:
        """Serialize the evidence data as an OAEVData object."""
        return self._as_oaev_data(self._extract_evidences())

    @staticmethod
    def _as_oaev_data(data: dict[SignatureTypes, set[str]]) -> OAEVData:
        return OAEVData(
            **{sig_type.value: evidences for sig_type, evidences in data.items()}
        )

    def prevented_evidences_oaev_data(self) -> list[OAEVData]:
        """The OAEVData of each prevented evidence, matched one by one."""
        return [self._as_oaev_data(data) for data in self.prevented_evidences_data()]

    def to_traces_data(self) -> TraceData:
        """Serialize metadata from the alert into a TraceData object."""
        return TraceData(
            alert_name=self.title,
            alert_link=self.alert_web_url,
            alert_date=self.last_activity_date_time,
        )

    def is_prevented(self) -> bool:
        """An alert is never prevented as a whole.

        Its triage status (new, inProgress, resolved) only says whether an
        analyst or an automated investigation handled it, never whether Defender
        blocked the activity (collectors#730). Prevention comes from evidence
        alone, correlated with the expectation one evidence at a time
        (prevented_evidences_oaev_data, collectors#675).
        """
        return False

    def is_detected(self) -> bool:
        """By essence, the element is detected if an alert has been created."""
        return True

    def __str__(self) -> str:
        """Str output for logging purposes."""
        return f"{self.service_source} alert id {self.id}: {self.title}"
