from datetime import timedelta

from pydantic import Field
from pyoaev.configuration import ConfigLoaderOAEV, Configuration, SettingsLoader
from langfuse_collector.configuration.collector_config_override import (
    CollectorConfigOverride,
)


def _optional_seconds(value: timedelta | None) -> int | None:
    """Convert an optional duration to whole seconds.

    The period field is typed ``timedelta | None``, so an explicit ``null`` in
    the YAML config must not crash the daemon-config build; ``None`` flows
    through and the runtime fallback applies (the daemon default for ``period``).
    """
    return int(value.total_seconds()) if value is not None else None


class ConfigLoader(SettingsLoader):
    openaev: ConfigLoaderOAEV = Field(default_factory=ConfigLoaderOAEV)
    collector: CollectorConfigOverride = Field(default_factory=CollectorConfigOverride)

    def to_daemon_config(self) -> Configuration:
        return Configuration(
            config_hints={
                "openaev_url": {"data": str(self.openaev.url)},
                "openaev_token": {"data": self.openaev.token},
                "openaev_tenant_id": {"data": self.openaev.tenant_id},
                "collector_id": {"data": self.collector.id},
                "collector_name": {"data": self.collector.name},
                "collector_platform": {"data": self.collector.platform},
                "collector_platform_description": {
                    "data": self.collector.platform_description
                },
                "collector_platform_tags": {"data": self.collector.platform_tags},
                "collector_log_level": {"data": self.collector.log_level},
                "collector_period": {
                    "data": _optional_seconds(self.collector.period),
                    "is_number": True,
                },
                "collector_icon_filepath": {"data": self.collector.icon_filepath},
                "langfuse_host": {"data": self.collector.langfuse_host},
                "langfuse_public_key": {"data": self.collector.langfuse_public_key},
                "langfuse_secret_key": {"data": self.collector.langfuse_secret_key},
                "validate_agent_hijacking": {
                    "data": self.collector.validate_agent_hijacking
                },
                "agent_hijacking_agent_ids": {
                    "data": self.collector.agent_hijacking_agent_ids
                },
            },
            config_base_model=self,
        )
