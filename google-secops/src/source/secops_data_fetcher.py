"""Google SecOps data fetcher."""

from src.collector.types.collector import SourceConfig
from src.source.secops_source_data import SecOpsSourceData


class SecOpsDataFetcher:
    """Fetch the Google SecOps detections of a cycle (filled in by the search chunks)."""

    def __init__(self, source_config: SourceConfig) -> None:
        """Keep the source configuration."""
        self.config = source_config

    def fetch_data(self) -> list[SecOpsSourceData]:
        """Return no detection yet: the scaffold runs an empty cycle."""
        return []
