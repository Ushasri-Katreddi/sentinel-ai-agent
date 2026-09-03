from datetime import datetime

from pydantic import BaseModel


class ThreatLog(BaseModel):

    timestamp: datetime

    source_ip: str

    destination_ip: str

    username: str

    event: str

    failed_attempts: int

    country: str

    device: str

    # ========================================================
    # ML NETWORK FLOW
    # ========================================================
    #
    # Contains the 70 features extracted from the
    # EvidenceForge Zeek conn.json record.
    #
    # This field allows the network-flow data to travel:
    #
    # SecurityEvent
    #       ↓
    # ThreatLog
    #       ↓
    # ThreatService
    #       ↓
    # LangGraph
    #       ↓
    # ML Detection Node
    #
    # ========================================================

    network_flow: dict | None = None