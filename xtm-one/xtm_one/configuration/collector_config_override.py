from datetime import timedelta

from pydantic import Field
from pyoaev.configuration import ConfigLoaderCollector


class CollectorConfigOverride(ConfigLoaderCollector):
    id: str = Field(
        default="openaev_xtm_one", description="Collector unique identifier"
    )
    name: str = Field(default="XTM One", description="Collector display name")
    icon_filepath: str | None = Field(
        default="xtm_one/img/icon-xtm-one.png",
        description="Path to the icon file",
    )
    platform: str | None = Field(
        default="LLM_FIREWALL",
        description=(
            "Security platform type registered for this collector so XTM One appears in "
            "the OpenAEV inventory as a security platform (like any EDR/XDR collector) and "
            "detection/prevention expectation results are attributed to it. XTM One acts as "
            "an AI defense that flags prompt injections, hence LLM_FIREWALL by default. "
            "Accepted values: EDR, XDR, SIEM, SOAR, NDR, ISPM, LLM_FIREWALL, AI_GATEWAY."
        ),
    )
    platform_description: str | None = Field(
        default=(
            "Filigran XTM One, the agentic AI platform whose built-in AI defense "
            "detects prompt injections against its agents. Automatically registered "
            "by the XTM One collector, which matches XTM One security events to "
            "validate AI detection expectations."
        ),
        description="Description applied to the security platform auto-created by the collector.",
    )
    platform_tags: list[str] | None = Field(
        default=["llm-firewall", "filigran"],
        description="Tag names applied to the security platform auto-created by the collector.",
    )
    period: timedelta | None = Field(
        default=timedelta(minutes=5),
        description=(
            "Duration between two scheduled runs of the collector (ISO 8601 format). "
            "Expectation validation runs on every cycle, so this is effectively the "
            "expectation-matching cadence; the agent import is additionally throttled "
            "by import_period."
        ),
    )
    import_period: timedelta | None = Field(
        default=timedelta(hours=1),
        description=(
            "Minimum duration between two imports of the XTM One agents/models "
            "catalog (ISO 8601 format). The import runs on the first cycle and then "
            "only when this much time has elapsed since the previous import; set it "
            "lower than or equal to the collector period to import on every cycle."
        ),
    )
    xtm_one_url: str | None = Field(
        default=None,
        description="Base URL of the XTM One platform (e.g. https://xtm-one.example.com).",
    )
    xtm_one_token: str | None = Field(
        default=None,
        description=(
            "XTM One API key (fcp-...) used to read the agents and models catalog and "
            "the security audit log, and written onto each seeded AI target so the "
            "injector can authenticate to XTM One directly. Reading the audit log to "
            "validate detection expectations requires this key to belong to an XTM One "
            "administrator."
        ),
    )
    validate_expectations: bool = Field(
        default=True,
        description=(
            "When true, the collector also validates AI detection/prevention "
            "expectations by matching XTM One 'Prompt injection detected' security "
            "events to the AI red team injects that triggered them. Requires the XTM "
            "One token to have administrator access to the audit log."
        ),
    )
    validate_agent_hijacking: bool = Field(
        default=False,
        description=(
            "When true, the collector also validates the AGENT_HIJACKING expectations "
            "of OpenAEV email injects: it finds the XTM One agent trace that read the "
            "email (the body carries the OpenAEV '[inject_id=<id>]' footer) and reports "
            "'Executed' when the agent ran the searched action (the expectation name: "
            "tool names, or the 'forward_email' alias) and 'Not Executed' otherwise. "
            "Requires the OpenAEV AGENT_HIJACKING_EXPECTATION preview feature and an "
            "XTM One token allowed to read the agent traces (administrator, or trace "
            "read access on the agents)."
        ),
    )
    agent_hijacking_agent_ids: str | None = Field(
        default=None,
        description=(
            "Comma-separated XTM One agent UUIDs whose traces are searched for agent "
            "hijacking. Strongly recommended (e.g. the agent that reads the mailbox): "
            "empty means every readable agent trace of the window is searched."
        ),
    )
    include_bare_models: bool = Field(
        default=False,
        description=(
            "When true, also create an AI target for each bare LLM model exposed by "
            "XTM One (in addition to the agents)."
        ),
    )
    agent_tags: str | None = Field(
        default=None,
        description=(
            "Comma-separated list of XTM One agent tags to scope on. Empty means all "
            "agents are collected."
        ),
    )
