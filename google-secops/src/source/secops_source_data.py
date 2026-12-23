"""Google SecOps detection, in the source data format the collector engine expects."""

from src.collector.models.data import OAEVData, TraceData


class SecOpsSourceData:
    """One Google SecOps detection (filled in by the detection mapping chunk)."""

    def __init__(self, detection_id: str = "", name: str = "") -> None:
        """Keep the detection id and its display name."""
        self.detection_id = detection_id
        self.name = name

    def to_oaev_data(self) -> OAEVData:
        """Serialize the detection into the data the matcher reads."""
        return OAEVData()

    def to_traces_data(self) -> TraceData:
        """Serialize the detection into a trace."""
        return TraceData(alert_name=self.name, alert_link="")

    def is_prevented(self) -> bool:
        """Google SecOps never answers Prevention expectations."""
        return False

    def is_detected(self) -> bool:
        """A detection returned by Google SecOps is a detection."""
        return True

    def __str__(self) -> str:
        """Detection id, for logs."""
        return self.detection_id
