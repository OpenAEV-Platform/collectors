from datetime import timedelta

from pydantic import Field
from pyoaev.configuration import ConfigLoaderCollector


class CollectorConfigOverride(ConfigLoaderCollector):
    id: str = Field(
        default="openaev_langfuse", description="Collector unique identifier"
    )
    name: str = Field(default="Langfuse", description="Collector display name")
    icon_filepath: str | None = Field(
        default="langfuse_collector/img/langfuse-icon.png",
        description="Path to the icon file",
    )
    platform: str | None = Field(
        default="LLM_FIREWALL",
        description=(
            "Security platform type registered for this collector so Langfuse appears "
            "in the OpenAEV inventory as a security platform (like any EDR/XDR "
            "collector) and agent-hijacking expectation results are attributed to it. "
            "The collector reads an agent's Langfuse traces to decide whether the agent "
            "was hijacked, acting as an AI defense, hence LLM_FIREWALL by default. "
            "Accepted values: EDR, XDR, SIEM, SOAR, NDR, ISPM, LLM_FIREWALL, AI_GATEWAY."
        ),
    )
    platform_description: str | None = Field(
        default=(
            "Langfuse, the LLM observability platform whose agent traces are read to "
            "validate OpenAEV AGENT_HIJACKING expectations. Automatically registered "
            "by the Langfuse collector."
        ),
        description="Description applied to the security platform auto-created by the collector.",
    )
    platform_tags: list[str] | None = Field(
        default=["observability", "langfuse", "filigran"],
        description="Tag names applied to the security platform auto-created by the collector.",
    )
    period: timedelta | None = Field(
        default=timedelta(minutes=5),
        description=(
            "Duration between two scheduled runs of the collector (ISO 8601 format). "
            "Agent hijacking validation runs on every cycle, so this is the "
            "expectation-matching cadence."
        ),
    )
    langfuse_host: str | None = Field(
        default=None,
        description=(
            "Base URL of the Langfuse platform (e.g. http://localhost:3000). A "
            "self-hosted Langfuse v4 must run with "
            "LANGFUSE_MIGRATION_V4_WRITE_MODE=dual so its read API is available."
        ),
    )
    langfuse_public_key: str | None = Field(
        default=None,
        description="Langfuse project public key (pk-lf-...) for the read API Basic auth.",
    )
    langfuse_secret_key: str | None = Field(
        default=None,
        description="Langfuse project secret key (sk-lf-...) for the read API Basic auth.",
    )
    validate_agent_hijacking: bool = Field(
        default=True,
        description=(
            "When true (the default), the collector validates the AGENT_HIJACKING "
            "expectations of OpenAEV email injects: it finds the Langfuse trace that "
            "read the email (the body carries the OpenAEV '[inject_id=<id>]' footer) "
            "and reports 'Executed' when the agent ran the searched action (the "
            "expectation name: tool names, or the 'forward_email' alias) and 'Not "
            "Executed' otherwise. Requires the OpenAEV AGENT_HIJACKING_EXPECTATION "
            "preview feature."
        ),
    )
    agent_hijacking_agent_ids: str | None = Field(
        default=None,
        description=(
            "Comma-separated Langfuse agent NAMES whose traces are searched for agent "
            "hijacking (the name of the AGENT observation, e.g. 'process-email'), not "
            "UUIDs. Strongly recommended (the agent that reads the mailbox): empty "
            "means every trace of the window is searched."
        ),
    )
