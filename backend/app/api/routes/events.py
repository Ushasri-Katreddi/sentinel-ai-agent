"""
Sentinel AI - Security Event Ingestion API

Purpose:
--------
Receives security events from external systems and
passes them into the existing Sentinel analysis pipeline.

Supported ingestion paths:

    1. Standard Sentinel SecurityEvent
            ↓
        POST /events
            ↓
       SecurityEvent
            ↓
        ThreatLog
            ↓
      ThreatService
            ↓
        LangGraph


    2. EvidenceForge Zeek event
            ↓
        POST /events/evidenceforge/zeek
            ↓
      EvidenceForgeAdapter
            ↓
       SecurityEvent
            ↓
        ThreatLog
            ↓
      ThreatService
            ↓
        LangGraph
"""

from fastapi import APIRouter

from app.models.security_event import SecurityEvent
from app.schemas.threat import ThreatLog
from app.schemas.threat_response import ThreatResponse
from app.services.threat_service import ThreatService

from app.ingestion.evidenceforge_adapter import (
    EvidenceForgeAdapter,
)


# ============================================================
# ROUTER
# ============================================================

router = APIRouter(
    prefix="/events",
    tags=["Security Events"],
)


# ============================================================
# STANDARD SECURITY EVENT INGESTION
# ============================================================

@router.post(
    "",
    response_model=ThreatResponse,
)
def ingest_security_event(
    event: SecurityEvent,
):
    """
    Receive an already-normalized Sentinel SecurityEvent
    and send it through the existing Sentinel analysis workflow.
    """

    # ========================================================
    # CONVERT SECURITY EVENT → THREAT LOG
    # ========================================================

    threat_log = ThreatLog(

        # ----------------------------------------------------
        # Basic event information
        # ----------------------------------------------------

        timestamp=event.timestamp,

        source_ip=event.source_ip,

        destination_ip=event.destination_ip,

        username=event.username,

        event=event.event,

        failed_attempts=event.failed_attempts,

        country=event.country,

        device=event.device,

        # ----------------------------------------------------
        # ML network-flow features
        # ----------------------------------------------------
        #
        # If available, this contains the 70 features expected
        # by the Random Forest model.
        #
        # ----------------------------------------------------

        network_flow=event.network_flow,
    )

    # ========================================================
    # RUN SENTINEL WORKFLOW
    # ========================================================

    result = ThreatService.analyze(
        threat_log
    )

    return result


# ============================================================
# EVIDENCEFORGE / ZEEK INGESTION
# ============================================================

@router.post(
    "/evidenceforge/zeek",
    response_model=ThreatResponse,
)
def ingest_evidenceforge_zeek(
    record: dict,
):
    """
    Receive one raw EvidenceForge Zeek connection record.

    The raw Zeek record is first normalized by
    EvidenceForgeAdapter.

    The normalized SecurityEvent is then converted into
    Sentinel's internal ThreatLog format.

    The 70 network-flow features are preserved so that
    the ML Detection node can run the Random Forest model.
    """

    # ========================================================
    # 1. EVIDENCEFORGE → SECURITY EVENT
    # ========================================================

    event = EvidenceForgeAdapter.normalize_conn_event(
        record
    )

    # ========================================================
    # 2. SECURITY EVENT → THREAT LOG
    # ========================================================

    threat_log = ThreatLog(

        # ----------------------------------------------------
        # Basic event information
        # ----------------------------------------------------

        timestamp=event.timestamp,

        source_ip=event.source_ip,

        destination_ip=event.destination_ip,

        username=event.username,

        event=event.event,

        failed_attempts=event.failed_attempts,

        country=event.country,

        device=event.device,

        # ----------------------------------------------------
        # ML network-flow features
        # ----------------------------------------------------
        #
        # EvidenceForgeAdapter has already generated the
        # 70 CIC-IDS-compatible network-flow features.
        #
        # ----------------------------------------------------

        network_flow=event.network_flow,
    )

    # ========================================================
    # 3. RUN SENTINEL WORKFLOW
    # ========================================================

    result = ThreatService.analyze(
        threat_log
    )

    return result