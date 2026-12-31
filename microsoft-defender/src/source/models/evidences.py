import re
from collections import defaultdict
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Literal, Union

from pydantic import BaseModel, Discriminator, Field, Tag
from pydantic.networks import IPvAnyAddress
from pyoaev.signatures.types import SignatureTypes
from src.source.hunting_queries import ProcessRef

# detectionStatus or remediationStatus values that mean Defender stopped the
# activity; the README states the same rule (collectors#730)
PREVENTED_STATUSES = ("prevented", "blocked", "remediated")

SERVICE_REGISTRY_KEY = re.compile(r"\\Services\\([^\\]+)", re.IGNORECASE)


def service_name_of_registry_key(registry_key: str | None) -> str | None:
    """The service a registry key configures, None for any other key."""
    found = SERVICE_REGISTRY_KEY.search(registry_key or "")
    return found.group(1) if found else None


class BaseEvidence(BaseModel):
    remediation_status: (
        Literal[
            "none",
            "remediated",
            "prevented",
            "blocked",
            "notFound",
            "unknownFutureValue",
            "active",
            "pendingApproval",
            "declined",
            "unremediated",
            "running",
            "partiallyRemediated",
        ]
        | None
    ) = Field(
        None,
        alias="remediationStatus",
        description="Status of the remediation action taken.",
    )
    created_date_time: datetime | None = Field(
        None,
        alias="createdDateTime",
        description="Time when Microsoft 365 Defender created the evidence.",
    )

    def is_prevented(self) -> bool:
        return self.remediation_status in PREVENTED_STATUSES

    def extract_evidences(self) -> dict[SignatureTypes, list[str]]:
        return {}


class imageFile(BaseModel):
    file_name: str | None = Field(None, alias="fileName")


class processEvidence(BaseEvidence):
    odata_type: Literal["#microsoft.graph.security.processEvidence"] = Field(
        ..., alias="@odata.type"
    )
    detection_status: (
        Literal["detected", "blocked", "prevented", "unknownFutureValue"] | None
    ) = Field(None, alias="detectionStatus", description="Status of the detection")
    image_file: imageFile | None = Field(None, alias="imageFile")
    parent_process_image_file: imageFile | None = Field(
        None, alias="parentProcessImageFile"
    )
    process_command_line: str | None = Field(None, alias="processCommandLine")
    # identifiers used to chain the process evidences of one alert (collectors#611)
    process_id: int | None = Field(None, alias="processId")
    parent_process_id: int | None = Field(None, alias="parentProcessId")
    process_creation_date_time: datetime | None = Field(
        None, alias="processCreationDateTime"
    )
    parent_process_creation_date_time: datetime | None = Field(
        None, alias="parentProcessCreationDateTime"
    )
    mde_device_id: str | None = Field(None, alias="mdeDeviceId")

    @property
    def ref(self) -> ProcessRef | None:
        """The process on its device, None when an identifier is missing."""
        if (
            self.mde_device_id is None
            or self.process_id is None
            or self.process_creation_date_time is None
        ):
            return None
        return ProcessRef(
            self.mde_device_id, self.process_id, self.process_creation_date_time
        )

    def is_prevented(self) -> bool:
        if self.detection_status in PREVENTED_STATUSES:
            return True
        return super().is_prevented()

    def extract_evidences(self) -> dict[SignatureTypes, list[str]]:
        process_names = []
        command_lines = []

        if self.image_file and self.image_file.file_name:
            process_names.append(self.image_file.file_name)
        if self.parent_process_image_file and self.parent_process_image_file.file_name:
            process_names.append(self.parent_process_image_file.file_name)
        if self.process_command_line:
            command_lines.append(self.process_command_line)

        extract = {}
        if process_names:
            extract[SignatureTypes.SIG_TYPE_PROCESS_NAME] = process_names
            extract[SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME] = process_names
        if command_lines:
            extract[SignatureTypes.SIG_TYPE_COMMAND_LINE] = command_lines

        return extract


class deviceEvidence(BaseEvidence):
    odata_type: Literal["#microsoft.graph.security.deviceEvidence"] = Field(
        ..., alias="@odata.type"
    )
    device_dns_name: str | None = Field(None, alias="deviceDnsName")
    host_name: str | None = Field(None, alias="hostName")
    # device the drill-down by device and time reads (collectors#737)
    mde_device_id: str | None = Field(None, alias="mdeDeviceId")
    last_ip_address: IPvAnyAddress | None = Field(None, alias="lastIpAddress")
    last_external_ip_address: IPvAnyAddress | None = Field(
        None, alias="lastExternalIpAddress"
    )
    ip_interfaces: list[IPvAnyAddress | None] = Field(
        default_factory=list, alias="ipInterfaces"
    )

    def extract_evidences(self) -> dict[SignatureTypes, list[str]]:
        hostnames = []
        ip_addresses = []

        if self.device_dns_name:
            hostnames.append(self.device_dns_name)
        if self.host_name:
            hostnames.append(self.host_name)
        if self.last_ip_address:
            ip_addresses.append(self.last_ip_address)
        if self.last_external_ip_address:
            ip_addresses.append(self.last_external_ip_address)
        if self.ip_interfaces:
            ip_addresses.extend(self.ip_interfaces)

        extract = defaultdict(list)
        if hostnames:
            extract[SignatureTypes.SIG_TYPE_HOSTNAME] = hostnames
            extract[SignatureTypes.SIG_TYPE_TARGET_HOSTNAME_ADDRESS] = hostnames
        for ip_address in ip_addresses:
            if isinstance(ip_address, IPv4Address):
                extract[SignatureTypes.SIG_TYPE_IPV4_ADDRESS].append(str(ip_address))
                extract[SignatureTypes.SIG_TYPE_SOURCE_IPV4_ADDRESS].append(
                    str(ip_address)
                )
                extract[SignatureTypes.SIG_TYPE_TARGET_IPV4_ADDRESS].append(
                    str(ip_address)
                )
            elif isinstance(ip_address, IPv6Address):
                extract[SignatureTypes.SIG_TYPE_IPV6_ADDRESS].append(str(ip_address))
                extract[SignatureTypes.SIG_TYPE_SOURCE_IPV6_ADDRESS].append(
                    str(ip_address)
                )
                extract[SignatureTypes.SIG_TYPE_TARGET_IPV6_ADDRESS].append(
                    str(ip_address)
                )

        return extract


class fileDetails(BaseModel):
    file_name: str | None = Field(None, alias="fileName")
    file_path: str | None = Field(None, alias="filePath")


class fileEvidence(BaseEvidence):
    odata_type: Literal["#microsoft.graph.security.fileEvidence"] = Field(
        ..., alias="@odata.type"
    )
    detection_status: (
        Literal["detected", "blocked", "prevented", "unknownFutureValue"] | None
    ) = Field(None, alias="detectionStatus", description="Status of the detection")
    file_details: fileDetails | None = Field(None, alias="fileDetails")

    def is_prevented(self) -> bool:
        if self.detection_status in PREVENTED_STATUSES:
            return True
        return super().is_prevented()

    def extract_evidences(self) -> dict[SignatureTypes, list[str]]:
        file_names = []

        if self.file_details and self.file_details.file_name:
            file_names.append(self.file_details.file_name)
        if self.file_details and self.file_details.file_path:
            file_names.append(self.file_details.file_path)

        extract = {}
        if file_names:
            extract[SignatureTypes.SIG_TYPE_FILE_NAME] = file_names
            # a file evidence naming the implant counts as a process-name hit:
            # a detection expectation carries no file name signature, and the
            # process name types are matched as a relaxed substring (collectors#611)
            extract[SignatureTypes.SIG_TYPE_PROCESS_NAME] = file_names
            extract[SignatureTypes.SIG_TYPE_PARENT_PROCESS_NAME] = file_names

        return extract


class ipEvidence(BaseEvidence):
    odata_type: Literal["#microsoft.graph.security.ipEvidence"] = Field(
        ..., alias="@odata.type"
    )
    ip_address: IPvAnyAddress | None = Field(None, alias="ipAddress")

    def extract_evidences(self) -> dict[SignatureTypes, list[str]]:
        extract = defaultdict(list)
        if self.ip_address:
            ip_address = str(self.ip_address)
            if isinstance(self.ip_address, IPv4Address):
                extract[SignatureTypes.SIG_TYPE_IPV4_ADDRESS].append(ip_address)
                extract[SignatureTypes.SIG_TYPE_SOURCE_IPV4_ADDRESS].append(ip_address)
                extract[SignatureTypes.SIG_TYPE_TARGET_IPV4_ADDRESS].append(ip_address)
            elif isinstance(self.ip_address, IPv6Address):
                extract[SignatureTypes.SIG_TYPE_IPV6_ADDRESS].append(ip_address)
                extract[SignatureTypes.SIG_TYPE_SOURCE_IPV6_ADDRESS].append(ip_address)
                extract[SignatureTypes.SIG_TYPE_TARGET_IPV6_ADDRESS].append(ip_address)

        return extract


class registryEvidence(BaseEvidence):
    """A registry key, or one of its values."""

    odata_type: Literal[
        "#microsoft.graph.security.registryKeyEvidence",
        "#microsoft.graph.security.registryValueEvidence",
    ] = Field(..., alias="@odata.type")
    registry_key: str | None = Field(None, alias="registryKey")


class genericEvidence(BaseEvidence):
    odata_type: str = Field(..., alias="@odata.type")


def discriminate_evidence_type(model: dict) -> str:
    odata_type = model.get("@odata.type", "")
    if not "." in odata_type:
        return "generic"
    if odata_type.split(".")[-1] in [
        "fileEvidence",
        "deviceEvidence",
        "processEvidence",
        "ipEvidence",
    ]:
        return odata_type
    if odata_type.split(".")[-1] in ["registryKeyEvidence", "registryValueEvidence"]:
        return "registry"
    return "generic"


type Evidence = Annotated[
    Union[
        Annotated[fileEvidence, Tag("#microsoft.graph.security.fileEvidence")],
        Annotated[deviceEvidence, Tag("#microsoft.graph.security.deviceEvidence")],
        Annotated[processEvidence, Tag("#microsoft.graph.security.processEvidence")],
        Annotated[ipEvidence, Tag("#microsoft.graph.security.ipEvidence")],
        Annotated[registryEvidence, Tag("registry")],
        Annotated[genericEvidence, Tag("generic")],
    ],
    Discriminator(discriminate_evidence_type),
]
